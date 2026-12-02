//! Authenticity of the files published in the threatmodels repository.
//!
//! The `<name>.sig` companion that [`crate::CloudModel`] fetches is an unkeyed
//! SHA-256 of the model, served from the same origin as the model, and the
//! client never recomputes it: it is a change-detection token, not a
//! signature. Anyone who can write the repository (or rewrite the HTTPS
//! response) can publish a model, including the `cli` targets the helper runs
//! as root/SYSTEM.
//!
//! This module adds an Ed25519-signed manifest next to the untouched `.sig`
//! layout, so released clients keep working unchanged:
//!
//! ```text
//! signed/manifest-<scope>.json      {"format":1,"scope","branch","sequence","issued_at","files":{path: sha256}}
//! signed/manifest-<scope>.sig.json  {"format":1,"signatures":[{"key_id","signature","certificate"?}]}
//! ```
//!
//! Two scopes:
//!
//! * `exec` covers `threatmodel-*.json` (their implementation / remediation /
//!   rollback `cli` targets are executed, elevated, by the helper). It MUST be
//!   signed directly by an embedded root key, which is kept offline.
//! * `data` covers every other model and the consent pages. It may also be
//!   signed by a CI signing key, provided the signature entry carries a
//!   certificate for that key signed by an embedded root key and not expired.
//!
//! The signature covers `MANIFEST_DOMAIN || manifest bytes` exactly as served.
//! A manifest is accepted only if its `scope` and `branch` match the request
//! and its `sequence` is not lower than the highest sequence this process has
//! accepted for the scope (nor than the embedded floor): an attacker who
//! replays an older, validly signed manifest cannot roll clients back.
//!
//! Failure policy (enforced by the caller): a file that is not covered by a
//! verified manifest is never loaded; the model keeps its current data, which
//! is either the embedded snapshot or an earlier verified download.

use anyhow::{anyhow, bail, Context, Result};
use ring::digest::{digest, SHA256};
use ring::signature::{UnparsedPublicKey, ED25519};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

/// Supported manifest and signature-envelope format.
pub const MANIFEST_FORMAT: u32 = 1;
/// Domain separation prefix of a manifest signature.
pub const MANIFEST_DOMAIN: &[u8] = b"edamame-models-manifest-v1\n";
/// Domain separation prefix of a signing-key certificate.
pub const CERT_DOMAIN: &[u8] = b"edamame-models-signing-cert-v1\n";

/// Production root public keys (hex-encoded raw Ed25519, 32 bytes each).
///
/// Enabling the `model-signatures` feature with this list empty is a compile
/// error (see below), so a build cannot claim verification without a key to
/// verify against. Two slots: the primary root and a backup root, which lets
/// a compromised or lost root be retired by a release that drops it.
pub const PRODUCTION_ROOT_KEYS: &[&str] = &[
    // Root A (primary), key id 93295ebcb9a6ec08, created 2026-09-29.
    "5b5d49de669207ebf90a8d4cb07a69c61f425515be8e69cef6aec83872fc59c4",
    // Root B (backup), key id 39f35c44b16e9f62, created 2026-09-29.
    "e1fcfd06a9baafc2f4c9cd5ba5d2b8721c1e7e4df5adbb027549f8ff740319cb",
];

/// Lowest manifest sequence accepted, per scope, before any download: a
/// fresh process refuses an older manifest even when it is validly signed,
/// so a replayed old manifest cannot roll it back further than what it
/// ships with. The floor a process enforces then rises with every manifest
/// it accepts ([`ModelAuthenticator::highest_sequence`]); that rise is not
/// persisted, so every start begins again from these constants.
///
/// How they move: at each release, set them to the `sequence` of
/// `signed/manifest-exec.json` and `signed/manifest-data.json` on
/// threatmodels `main` at the commit whose models the release embeds, and
/// copy those four `signed/` files into `tests/fixtures/production/`:
/// `tests/sequence_floors.rs` checks that the production root keys verify
/// them and that their sequences are the floors. Never set a floor above a
/// sequence `main` serves: every verifying client would then refuse every
/// download of that scope and keep its embedded models. `main`'s sequences
/// only grow (a manifest's sequence is the Unix time it was built), so a
/// floor taken from what `main` serves stays safe.
///
/// Set 2026-09-29 to the first signed manifests: exec 1790681588 (root A),
/// data 1790684367 (CI key c00da6eb02879a2d, certified by root A). Raised
/// 2026-12-02 to the manifests `main` served: exec 1794238855 (root A,
/// issued 2026-11-09), data 1796239733 (the same CI key, issued 2026-12-02).
pub const EMBEDDED_SEQUENCE_FLOOR_EXEC: u64 = 1_794_238_855;
pub const EMBEDDED_SEQUENCE_FLOOR_DATA: u64 = 1_796_239_733;

#[cfg(feature = "model-signatures")]
const _: () = assert!(
    !PRODUCTION_ROOT_KEYS.is_empty(),
    "feature `model-signatures` requires PRODUCTION_ROOT_KEYS to hold the real root public keys"
);

/// Whether this build authenticates model downloads: the `model-signatures`
/// feature, as Cargo unified it across the whole build (every crate of a
/// build shares this crate's features). [`ModelAuthenticator::production`]
/// is `Some` exactly when this is true.
pub const SIGNATURES_ENFORCED: bool = cfg!(feature = "model-signatures");

/// The manifest a published file belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ManifestScope {
    /// Threat models: carry scripts the helper executes elevated.
    Exec,
    /// Everything else (lists, params, profiles, consent pages).
    Data,
}

impl ManifestScope {
    /// Scope of a published path (relative to the repository root).
    pub fn for_path(path: &str) -> Self {
        let name = path.rsplit('/').next().unwrap_or(path);
        if name.starts_with("threatmodel-") && name.ends_with(".json") {
            ManifestScope::Exec
        } else {
            ManifestScope::Data
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            ManifestScope::Exec => "exec",
            ManifestScope::Data => "data",
        }
    }

    pub fn manifest_path(self) -> String {
        format!("signed/manifest-{}.json", self.as_str())
    }

    pub fn signature_path(self) -> String {
        format!("signed/manifest-{}.sig.json", self.as_str())
    }

    fn index(self) -> usize {
        match self {
            ManifestScope::Exec => 0,
            ManifestScope::Data => 1,
        }
    }
}

/// An embedded, trusted root public key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustedKey {
    pub key_id: String,
    pub public_key: Vec<u8>,
}

impl TrustedKey {
    pub fn from_public_key(public_key: &[u8]) -> Result<Self> {
        if public_key.len() != 32 {
            bail!(
                "Ed25519 public key must be 32 bytes, got {}",
                public_key.len()
            );
        }
        Ok(Self {
            key_id: key_id(public_key),
            public_key: public_key.to_vec(),
        })
    }

    pub fn from_hex(public_key_hex: &str) -> Result<Self> {
        Self::from_public_key(&hex_decode(public_key_hex)?)
    }
}

/// Key id: first 16 hex chars of SHA-256(raw public key).
pub fn key_id(public_key: &[u8]) -> String {
    hex_encode(digest(&SHA256, public_key).as_ref())[..16].to_string()
}

/// Lowercase hex SHA-256 of `bytes`, as listed in a manifest.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex_encode(digest(&SHA256, bytes).as_ref())
}

#[derive(Debug, Deserialize)]
struct Manifest {
    format: u32,
    scope: String,
    branch: String,
    sequence: u64,
    issued_at: String,
    files: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
struct SignatureEnvelope {
    format: u32,
    signatures: Vec<SignatureEntry>,
}

#[derive(Debug, Deserialize)]
struct SignatureEntry {
    key_id: String,
    signature: String,
    certificate: Option<Certificate>,
}

#[derive(Debug, Deserialize)]
struct Certificate {
    key_id: String,
    public_key: String,
    not_after: u64,
    root_key_id: String,
    root_signature: String,
}

/// Bytes a root key signs to certify a signing key.
pub fn certificate_message(key_id: &str, public_key_hex: &str, not_after: u64) -> Vec<u8> {
    let mut msg = CERT_DOMAIN.to_vec();
    msg.extend_from_slice(format!("{key_id}\n{public_key_hex}\n{not_after}\n").as_bytes());
    msg
}

/// Bytes a manifest signature covers.
pub fn manifest_message(manifest_bytes: &[u8]) -> Vec<u8> {
    let mut msg = MANIFEST_DOMAIN.to_vec();
    msg.extend_from_slice(manifest_bytes);
    msg
}

/// Who signed an accepted manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Signer {
    Root(String),
    Delegated { key_id: String, root_key_id: String },
}

/// A manifest whose signature, scope, branch and sequence were checked.
#[derive(Clone, Debug)]
pub struct VerifiedManifest {
    pub scope: ManifestScope,
    pub sequence: u64,
    pub issued_at: String,
    pub signer: Signer,
    files: BTreeMap<String, String>,
    /// The manifest and its signature envelope as they were checked, when
    /// they were fetched ([`ModelAuthenticator::verify_published_file`]):
    /// what a kept copy of the file needs to be checked again at a later
    /// start ([`crate::verified_copy`]).
    evidence: Option<ManifestEvidence>,
}

/// A manifest and its signature envelope, byte for byte as served.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestEvidence {
    pub manifest: Vec<u8>,
    pub signature: Vec<u8>,
}

impl VerifiedManifest {
    /// The manifest and its envelope as fetched, when this manifest was
    /// fetched rather than given.
    pub fn evidence(&self) -> Option<&ManifestEvidence> {
        self.evidence.as_ref()
    }

    /// Check `bytes` against the manifest entry for `path`. A hash mismatch
    /// is a [`FileHashMismatch`] (reachable through `Error::downcast_ref`),
    /// so a caller can tell which version the manifest names.
    pub fn check_file(&self, path: &str, bytes: &[u8]) -> Result<()> {
        let expected = self.files.get(path).ok_or_else(|| {
            anyhow!(
                "{path} is not listed in the {} manifest",
                self.scope.as_str()
            )
        })?;
        let actual = sha256_hex(bytes);
        if !expected.eq_ignore_ascii_case(&actual) {
            return Err(FileHashMismatch {
                path: path.to_string(),
                scope: self.scope,
                sequence: self.sequence,
                expected: expected.to_ascii_lowercase(),
                actual,
            }
            .into());
        }
        Ok(())
    }
}

/// A published file whose SHA-256 is not the one its (verified) manifest
/// lists. The manifest may simply be older than the file: the publisher
/// lands a file before the signing run updates the manifest, and until it
/// does the manifest still names the previous version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileHashMismatch {
    pub path: String,
    pub scope: ManifestScope,
    /// The manifest's sequence.
    pub sequence: u64,
    /// The SHA-256 the manifest lists for `path`, lower-case hex.
    pub expected: String,
    /// The SHA-256 of the bytes that were checked, lower-case hex.
    pub actual: String,
}

impl FileHashMismatch {
    /// True when the manifest names the version whose SHA-256 is `sha256`:
    /// with the version a client already holds, the file moved on and the
    /// manifest has not caught up yet (pending), rather than the manifest
    /// naming a version the client has never seen.
    pub fn manifest_names_version(&self, sha256: &str) -> bool {
        self.expected.eq_ignore_ascii_case(sha256.trim())
    }
}

impl std::fmt::Display for FileHashMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} does not match the {} manifest (sequence {}): expected sha256 {}, got {}",
            self.path,
            self.scope.as_str(),
            self.sequence,
            self.expected,
            self.actual
        )
    }
}

impl std::error::Error for FileHashMismatch {}

/// Verifies manifests against a set of trusted root keys and tracks the
/// highest accepted sequence per scope (rollback protection).
#[derive(Debug)]
pub struct ModelAuthenticator {
    roots: Vec<TrustedKey>,
    highest_sequence: [AtomicU64; 2],
    /// The floors this authenticator was built with: what a manifest kept on
    /// disk is checked against ([`ModelAuthenticator::verify_stored_file`]),
    /// whatever this process accepted since.
    embedded_floor: [u64; 2],
    now: fn() -> u64,
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl ModelAuthenticator {
    pub fn new(roots: Vec<TrustedKey>, floor_exec: u64, floor_data: u64) -> Self {
        Self {
            roots,
            highest_sequence: [AtomicU64::new(floor_exec), AtomicU64::new(floor_data)],
            embedded_floor: [floor_exec, floor_data],
            now: unix_now,
        }
    }

    /// Override the clock (certificate expiry) -- tests only.
    #[doc(hidden)]
    pub fn with_clock(mut self, now: fn() -> u64) -> Self {
        self.now = now;
        self
    }

    /// The authenticator every [`crate::CloudModel`] uses by default: `Some`
    /// only when the `model-signatures` feature is enabled (which requires
    /// [`PRODUCTION_ROOT_KEYS`] to be non-empty). `None` means downloads are
    /// NOT authenticated; models report [`crate::ModelProvenance::Downloaded`],
    /// never `DownloadedVerified`.
    pub fn production() -> Option<Arc<ModelAuthenticator>> {
        #[cfg(feature = "model-signatures")]
        {
            use std::sync::OnceLock;
            static PRODUCTION: OnceLock<Arc<ModelAuthenticator>> = OnceLock::new();
            Some(
                PRODUCTION
                    .get_or_init(|| {
                        let roots = PRODUCTION_ROOT_KEYS
                            .iter()
                            .map(|k| {
                                TrustedKey::from_hex(k).expect("invalid PRODUCTION_ROOT_KEYS entry")
                            })
                            .collect();
                        Arc::new(ModelAuthenticator::new(
                            roots,
                            EMBEDDED_SEQUENCE_FLOOR_EXEC,
                            EMBEDDED_SEQUENCE_FLOOR_DATA,
                        ))
                    })
                    .clone(),
            )
        }
        #[cfg(not(feature = "model-signatures"))]
        {
            None
        }
    }

    /// Raise the scope's sequence floor, e.g. to the sequence of the manifest
    /// matching the snapshots a binary embeds. Never lowers it.
    pub fn raise_floor(&self, scope: ManifestScope, sequence: u64) {
        self.highest_sequence[scope.index()].fetch_max(sequence, Ordering::AcqRel);
    }

    pub fn highest_sequence(&self, scope: ManifestScope) -> u64 {
        self.highest_sequence[scope.index()].load(Ordering::Acquire)
    }

    fn root(&self, key_id: &str) -> Option<&TrustedKey> {
        self.roots.iter().find(|k| k.key_id == key_id)
    }

    fn signer_of(
        &self,
        scope: ManifestScope,
        message: &[u8],
        envelope: &SignatureEnvelope,
    ) -> Result<Signer> {
        let mut reasons = Vec::new();
        for entry in &envelope.signatures {
            let signature = match hex_decode(&entry.signature) {
                Ok(s) => s,
                Err(e) => {
                    reasons.push(format!("{}: {e}", entry.key_id));
                    continue;
                }
            };
            match &entry.certificate {
                None => {
                    let Some(root) = self.root(&entry.key_id) else {
                        reasons.push(format!("{}: not a trusted root key", entry.key_id));
                        continue;
                    };
                    if UnparsedPublicKey::new(&ED25519, &root.public_key)
                        .verify(message, &signature)
                        .is_ok()
                    {
                        return Ok(Signer::Root(root.key_id.clone()));
                    }
                    reasons.push(format!("{}: bad signature", entry.key_id));
                }
                Some(cert) => {
                    if scope == ManifestScope::Exec {
                        reasons.push(format!(
                            "{}: exec manifests require a root signature, delegated keys are refused",
                            entry.key_id
                        ));
                        continue;
                    }
                    match self.check_certificate(cert, &entry.key_id) {
                        Ok(public_key) => {
                            if UnparsedPublicKey::new(&ED25519, &public_key)
                                .verify(message, &signature)
                                .is_ok()
                            {
                                return Ok(Signer::Delegated {
                                    key_id: cert.key_id.clone(),
                                    root_key_id: cert.root_key_id.clone(),
                                });
                            }
                            reasons.push(format!("{}: bad signature", entry.key_id));
                        }
                        Err(e) => reasons.push(format!("{}: {e}", entry.key_id)),
                    }
                }
            }
        }
        if reasons.is_empty() {
            bail!("signature envelope holds no signature");
        }
        bail!(
            "no valid signature from a trusted key ({})",
            reasons.join("; ")
        )
    }

    fn check_certificate(&self, cert: &Certificate, entry_key_id: &str) -> Result<Vec<u8>> {
        let root = self
            .root(&cert.root_key_id)
            .ok_or_else(|| anyhow!("certificate root {} is not trusted", cert.root_key_id))?;
        let public_key = hex_decode(&cert.public_key)?;
        if public_key.len() != 32 {
            bail!("certified key is not a 32-byte Ed25519 key");
        }
        if key_id(&public_key) != cert.key_id || cert.key_id != entry_key_id {
            bail!("certificate key id does not match the certified key");
        }
        let root_signature = hex_decode(&cert.root_signature)?;
        UnparsedPublicKey::new(&ED25519, &root.public_key)
            .verify(
                &certificate_message(
                    &cert.key_id,
                    &cert.public_key.to_ascii_lowercase(),
                    cert.not_after,
                ),
                &root_signature,
            )
            .map_err(|_| anyhow!("bad certificate signature from root {}", root.key_id))?;
        let now = (self.now)();
        if now > cert.not_after {
            bail!("certificate expired at {} (now {now})", cert.not_after);
        }
        Ok(public_key)
    }

    /// Verify a manifest and its signature envelope for `scope` / `branch`.
    /// On success the scope's sequence floor is raised to the manifest's.
    pub fn verify_manifest(
        &self,
        scope: ManifestScope,
        branch: &str,
        manifest_bytes: &[u8],
        signature_bytes: &[u8],
    ) -> Result<VerifiedManifest> {
        let floor = &self.highest_sequence[scope.index()];
        let verified = self.check_manifest(
            scope,
            branch,
            manifest_bytes,
            signature_bytes,
            floor.load(Ordering::Acquire),
        )?;
        floor.fetch_max(verified.sequence, Ordering::AcqRel);
        Ok(verified)
    }

    /// Check a manifest, its envelope and the file `path` (`bytes`) kept on
    /// disk from an earlier download ([`crate::verified_copy`]): the same
    /// signature, scope and branch checks as a download, and a sequence not
    /// lower than this build's embedded floor. The floor this process raised
    /// since is not applied (copies of several models carry manifests of
    /// different ages, each valid for its own file) and is not raised: a
    /// copy is the start's data, not a newer publication.
    pub fn verify_stored_file(
        &self,
        branch: &str,
        path: &str,
        bytes: &[u8],
        manifest_bytes: &[u8],
        signature_bytes: &[u8],
    ) -> Result<VerifiedManifest> {
        let scope = ManifestScope::for_path(path);
        let verified = self.check_manifest(
            scope,
            branch,
            manifest_bytes,
            signature_bytes,
            self.embedded_floor[scope.index()],
        )?;
        verified.check_file(path, bytes)?;
        Ok(verified)
    }

    fn check_manifest(
        &self,
        scope: ManifestScope,
        branch: &str,
        manifest_bytes: &[u8],
        signature_bytes: &[u8],
        floor: u64,
    ) -> Result<VerifiedManifest> {
        let envelope: SignatureEnvelope =
            serde_json::from_slice(signature_bytes).context("unreadable signature envelope")?;
        if envelope.format != MANIFEST_FORMAT {
            bail!("unsupported signature envelope format {}", envelope.format);
        }
        // Authenticate before parsing anything else from the manifest.
        let signer = self.signer_of(scope, &manifest_message(manifest_bytes), &envelope)?;
        let manifest: Manifest =
            serde_json::from_slice(manifest_bytes).context("unreadable manifest")?;
        if manifest.format != MANIFEST_FORMAT {
            bail!("unsupported manifest format {}", manifest.format);
        }
        if manifest.scope != scope.as_str() {
            bail!(
                "manifest scope {} where {} was requested",
                manifest.scope,
                scope.as_str()
            );
        }
        if manifest.branch != branch {
            bail!(
                "manifest signed for branch {} where {branch} was requested",
                manifest.branch
            );
        }
        if manifest.sequence < floor {
            bail!(
                "manifest sequence {} is older than the accepted {floor} (rollback refused)",
                manifest.sequence
            );
        }
        Ok(VerifiedManifest {
            scope,
            sequence: manifest.sequence,
            issued_at: manifest.issued_at,
            signer,
            files: manifest.files,
            evidence: None,
        })
    }

    /// Fetch the manifest covering `path` from `base_url/branch/` and check
    /// `bytes` against it.
    pub async fn verify_published_file(
        &self,
        client: &reqwest::Client,
        base_url: &str,
        branch: &str,
        path: &str,
        bytes: &[u8],
    ) -> Result<VerifiedManifest> {
        let scope = ManifestScope::for_path(path);
        let manifest = fetch_bytes(
            client,
            &format!("{base_url}/{branch}/{}", scope.manifest_path()),
        )
        .await?;
        let signature = fetch_bytes(
            client,
            &format!("{base_url}/{branch}/{}", scope.signature_path()),
        )
        .await?;
        let mut verified = self.verify_manifest(scope, branch, &manifest, &signature)?;
        verified.check_file(path, bytes)?;
        verified.evidence = Some(ManifestEvidence {
            manifest,
            signature,
        });
        Ok(verified)
    }
}

async fn fetch_bytes(client: &reqwest::Client, url: &str) -> Result<Vec<u8>> {
    let response = crate::fetch_with_retry(client, url)
        .await
        .with_context(|| format!("failed to fetch {url}"))?;
    Ok(response
        .bytes()
        .await
        .with_context(|| format!("failed to read {url}"))?
        .to_vec())
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0xf) as usize] as char);
    }
    out
}

pub fn hex_decode(text: &str) -> Result<Vec<u8>> {
    let text = text.trim();
    if !text.is_ascii() || !text.len().is_multiple_of(2) {
        bail!("odd-length hex string");
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).map_err(|_| anyhow!("invalid hex")))
        .collect()
}
