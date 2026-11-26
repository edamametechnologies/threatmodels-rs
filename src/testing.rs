//! Test signing keys and kept copies, for the tests of the crates that keep
//! models current (a signed manifest cannot be made in a test without a key,
//! and the production keys are offline).
//!
//! Every key here derives from a one-byte seed: anyone can compute it, so
//! none of them is, or may become, a production key. Nothing here changes
//! what a production [`ModelAuthenticator`] trusts: a test builds an
//! authenticator of its own from [`TestSigner::authenticator`] and hands it
//! to the model it tests.

use crate::authenticity::{
    hex_encode, key_id, manifest_message, sha256_hex, ManifestEvidence, ManifestScope,
    ModelAuthenticator, TrustedKey,
};
use crate::verified_copy::{self, VerifiedCopyStore, VerifiedDownload};
use ring::signature::{Ed25519KeyPair, KeyPair};

/// An Ed25519 key derived from a one-byte seed.
pub struct TestSigner {
    pair: Ed25519KeyPair,
}

impl TestSigner {
    pub fn from_seed(seed: u8) -> Self {
        Self {
            pair: Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).expect("test seed"),
        }
    }

    pub fn trusted(&self) -> TrustedKey {
        TrustedKey::from_public_key(self.pair.public_key().as_ref()).expect("test key")
    }

    /// An authenticator that trusts this key as its only root, with the
    /// given floors (exec, data).
    pub fn authenticator(&self, floor_exec: u64, floor_data: u64) -> ModelAuthenticator {
        ModelAuthenticator::new(vec![self.trusted()], floor_exec, floor_data)
    }

    /// A manifest of `scope` for `branch` at `sequence` listing `files`, and
    /// its envelope signed by this key as a root.
    pub fn signed_manifest(
        &self,
        scope: ManifestScope,
        branch: &str,
        sequence: u64,
        files: &[(&str, &[u8])],
    ) -> ManifestEvidence {
        let files: serde_json::Map<String, serde_json::Value> = files
            .iter()
            .map(|(path, bytes)| {
                (
                    path.to_string(),
                    serde_json::Value::String(sha256_hex(bytes)),
                )
            })
            .collect();
        let manifest = serde_json::to_vec_pretty(&serde_json::json!({
            "format": 1,
            "scope": scope.as_str(),
            "branch": branch,
            "sequence": sequence,
            "issued_at": "2026-11-15T00:00:00Z",
            "files": files,
        }))
        .expect("test manifest");
        let signature = serde_json::to_vec_pretty(&serde_json::json!({
            "format": 1,
            "signatures": [{
                "key_id": key_id(self.pair.public_key().as_ref()),
                "signature": hex_encode(self.pair.sign(&manifest_message(&manifest)).as_ref()),
            }],
        }))
        .expect("test envelope");
        ManifestEvidence {
            manifest,
            signature,
        }
    }
}

/// What [`plant_copy`] writes.
pub struct PlantedCopy<'a> {
    pub file_name: &'a str,
    /// The published `.sig` of the version kept.
    pub signature: &'a str,
    /// The embedded snapshot of the build that kept it.
    pub embedded: &'a str,
    /// The model as downloaded.
    pub model: &'a str,
    pub evidence: ManifestEvidence,
}

/// Write a kept copy into `store` as a build whose embedded snapshot is
/// `copy.embedded` keeps a verified download: what a restart finds on disk.
pub fn plant_copy(store: &VerifiedCopyStore, copy: PlantedCopy<'_>) {
    verified_copy::write_record(
        store,
        VerifiedDownload {
            file_name: copy.file_name.to_string(),
            branch: store.branch().to_string(),
            signature: copy.signature.to_string(),
            embedded_sha256: sha256_hex(copy.embedded.as_bytes()),
            model: copy.model.to_string(),
            evidence: copy.evidence,
        },
    )
    .expect("plant a kept copy");
}
