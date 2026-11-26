//! The last verified download of a model, kept across a restart
//! (`verified_copy`): kept when a download verifies, taken at the next start
//! in place of the embedded snapshot after every check again, refused and
//! removed otherwise.
//!
//! Every key here is a TEST key derived from a fixed seed.

use anyhow::{anyhow, Result};
use serde::Deserialize;
use std::collections::HashMap;
use std::sync::Arc;
use threatmodels_rs::authenticity::{ManifestScope, ModelAuthenticator};
use threatmodels_rs::testing::{plant_copy, PlantedCopy, TestSigner};
use threatmodels_rs::{
    CloudModel, CloudSignature, CopyLoad, CopyRefusal, ModelProvenance, UpdateStatus,
    UpdateValidation, VerifiedCopyStore,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use undeadlock::CustomRwLock;

// ---------------------------------------------------------------- model

#[derive(Debug, Clone, Deserialize)]
struct TestModel {
    switch: bool,
    signature: String,
}

impl CloudSignature for TestModel {
    fn get_signature(&self) -> String {
        self.signature.clone()
    }
    fn set_signature(&mut self, signature: String) {
        self.signature = signature;
    }
}

fn parse(data: &str) -> Result<TestModel> {
    serde_json::from_str(data).map_err(|e| anyhow!(e))
}

const FILE: &str = "test-params-db.json";
/// The embedded snapshot: the switch on, dated the 14th.
const EMBEDDED_ON: &str =
    r#"{"switch":true,"signature":"embedded-sig","date":"November 14th 2026"}"#;
/// A later publication turning it off (the rollback path).
const PUBLISHED_OFF: &str =
    r#"{"switch":false,"signature":"published-sig","date":"November 15th 2026"}"#;
/// An earlier publication, validly signed when it was published.
const EARLIER_OFF: &str =
    r#"{"switch":false,"signature":"earlier-sig","date":"November 13th 2026"}"#;
/// Another publication of the embedded snapshot's own day.
const SAME_DAY_OFF: &str =
    r#"{"switch":false,"signature":"same-day-sig","date":"November 14th 2026"}"#;
const UNDATED_ON: &str = r#"{"switch":true,"signature":"embedded-sig"}"#;
const UNDATED_OFF: &str = r#"{"switch":false,"signature":"published-sig"}"#;

fn root() -> TestSigner {
    TestSigner::from_seed(1)
}

fn attacker() -> TestSigner {
    TestSigner::from_seed(9)
}

fn auth() -> ModelAuthenticator {
    root().authenticator(0, 0)
}

fn scratch(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "threatmodels-kept-copies-{}-{}",
        tag,
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn store(tag: &str) -> VerifiedCopyStore {
    VerifiedCopyStore::new(scratch(tag), "main")
}

/// A restart: a fresh model of the same file and embedded snapshot, given
/// the store the earlier run kept its downloads in.
fn restart(
    embedded: &str,
    store: &VerifiedCopyStore,
    auth: Option<ModelAuthenticator>,
) -> CloudModel<TestModel> {
    CloudModel::initialize(FILE.to_string(), embedded, parse)
        .unwrap()
        .with_authenticator(auth.map(Arc::new))
        .with_verified_copy_store(store.clone(), parse)
}

/// The model's own `signature` field: what the publisher serves as its
/// `.sig` (every published model carries its `.sig` inside its text).
fn own_signature(model: &str) -> String {
    parse(model).unwrap().signature
}

fn plant(store: &VerifiedCopyStore, embedded: &str, model: &str, signer: &TestSigner, seq: u64) {
    plant_copy(
        store,
        PlantedCopy {
            file_name: FILE,
            signature: &own_signature(model),
            embedded,
            model,
            evidence: signer.signed_manifest(
                ManifestScope::Data,
                "main",
                seq,
                &[(FILE, model.as_bytes())],
            ),
        },
    );
}

fn kept(store: &VerifiedCopyStore) -> bool {
    store.path_for(FILE).exists()
}

// ---------------------------------------------------------------- origin

type Files = Arc<CustomRwLock<HashMap<String, Vec<u8>>>>;

async fn serve(files: HashMap<String, Vec<u8>>) -> (String, Files) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let files: Files = Arc::new(CustomRwLock::new(files));
    let served = files.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let served = served.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).to_string();
                let path = head.split_whitespace().nth(1).unwrap_or("/").to_string();
                let body = served.read().await.get(&path).cloned();
                let response = match body {
                    Some(body) => {
                        let mut out = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        )
                        .into_bytes();
                        out.extend_from_slice(&body);
                        out
                    }
                    None => {
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_vec()
                    }
                };
                let _ = socket.write_all(&response).await;
                let _ = socket.shutdown().await;
            });
        }
    });
    (base, files)
}

/// `model` published on `branch`, with its `.sig` and a manifest signed by
/// the test root. The `.sig` is the model's own token, as the publisher
/// serves it.
fn published(branch: &str, model: &str, seq: u64) -> HashMap<String, Vec<u8>> {
    let evidence = root().signed_manifest(
        ManifestScope::Data,
        branch,
        seq,
        &[(FILE, model.as_bytes())],
    );
    let mut files = HashMap::new();
    files.insert(format!("/{branch}/{FILE}"), model.as_bytes().to_vec());
    files.insert(
        format!("/{branch}/{}.sig", FILE.trim_end_matches(".json")),
        own_signature(model).into_bytes(),
    );
    files.insert(
        format!("/{branch}/{}", ManifestScope::Data.manifest_path()),
        evidence.manifest,
    );
    files.insert(
        format!("/{branch}/{}", ManifestScope::Data.signature_path()),
        evidence.signature,
    );
    files
}

fn running(base: &str, store: &VerifiedCopyStore) -> CloudModel<TestModel> {
    CloudModel::initialize(FILE.to_string(), EMBEDDED_ON, parse)
        .unwrap()
        .with_base_url(base)
        .with_authenticator(Some(Arc::new(auth())))
        .with_verified_copy_store(store.clone(), parse)
}

fn cleanup(store: &VerifiedCopyStore) {
    let _ = std::fs::remove_dir_all(store.dir());
}

// ================================================================ restart

/// A download that verified is kept, and the next start takes it before any
/// refresh: the first read after the restart is the downloaded value.
#[tokio::test]
async fn a_restart_with_a_verified_download_on_disk_starts_from_the_download() {
    let store = store("restart");
    let (base, _) = serve(published("main", PUBLISHED_OFF, 10)).await;
    let first_run = running(&base, &store);
    assert!(first_run.data.read().await.switch, "the embedded value");
    assert_eq!(first_run.copy_load(), Some(CopyLoad::Absent));
    assert_eq!(
        first_run.update("main", false, parse).await.unwrap(),
        UpdateStatus::Updated
    );
    assert!(kept(&store), "a verified download is kept");

    let restarted = restart(EMBEDDED_ON, &store, Some(auth()));
    assert!(
        !restarted.data.read().await.switch,
        "the first read after the restart is the download, not the embedded value"
    );
    assert_eq!(restarted.provenance(), ModelProvenance::StoredVerified);
    assert_eq!(
        restarted.copy_load(),
        Some(CopyLoad::Loaded { sequence: 10 })
    );
    assert_eq!(
        restarted.get_signature().await,
        "published-sig",
        "the model holds the token inside its signed text: its refresh sees it current"
    );
    // The refresh finds the version it holds.
    let restarted = restarted.with_base_url(&base);
    assert_eq!(
        restarted.update("main", false, parse).await.unwrap(),
        UpdateStatus::NotUpdated
    );
    cleanup(&store);
}

/// The rollback path: a build that embeds the switch on, and a later
/// publication that turns it off. After a restart the published off is what
/// the model holds from its first read.
#[tokio::test]
async fn a_published_off_holds_from_the_start_over_an_embedded_on() {
    let store = store("rollback-path");
    plant(&store, EMBEDDED_ON, PUBLISHED_OFF, &root(), 10);
    let restarted = restart(EMBEDDED_ON, &store, Some(auth()));
    assert!(!restarted.data.read().await.switch);
    assert_eq!(restarted.provenance(), ModelProvenance::StoredVerified);
    cleanup(&store);
}

#[tokio::test]
async fn without_a_kept_copy_a_restart_starts_from_the_embedded_data() {
    let store = store("absent");
    let restarted = restart(EMBEDDED_ON, &store, Some(auth()));
    assert!(restarted.data.read().await.switch);
    assert_eq!(restarted.provenance(), ModelProvenance::Embedded);
    assert_eq!(restarted.copy_load(), Some(CopyLoad::Absent));
    cleanup(&store);
}

// ================================================================ refused

fn refusal(model: &CloudModel<TestModel>) -> CopyRefusal {
    match model.copy_load() {
        Some(CopyLoad::Refused(refusal)) => refusal,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

async fn assert_started_embedded(model: &CloudModel<TestModel>, store: &VerifiedCopyStore) {
    assert!(model.data.read().await.switch, "the embedded value");
    assert_eq!(model.get_signature().await, "embedded-sig");
    assert_eq!(model.provenance(), ModelProvenance::Embedded);
    assert!(!kept(store), "a refused copy is removed");
}

/// A kept copy whose model was edited no longer matches its signed
/// manifest: refused, removed, the embedded data in force.
#[tokio::test]
async fn a_tampered_copy_is_refused_and_removed() {
    let store = store("tampered");
    plant(&store, EMBEDDED_ON, PUBLISHED_OFF, &root(), 10);
    let path = store.path_for(FILE);
    let mut record: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let edited = PUBLISHED_OFF.replace("\"switch\":false", "\"switch\":false ");
    record["model"] = serde_json::Value::String(edited);
    std::fs::write(&path, serde_json::to_vec(&record).unwrap()).unwrap();

    let restarted = restart(EMBEDDED_ON, &store, Some(auth()));
    match refusal(&restarted) {
        CopyRefusal::Unverified(why) => assert!(why.contains("does not match"), "{why}"),
        other => panic!("{other:?}"),
    }
    assert_started_embedded(&restarted, &store).await;
    cleanup(&store);
}

/// A copy whose manifest is signed by a key the build does not trust (an
/// attacker who can write the file plants params of their own).
#[tokio::test]
async fn an_unsigned_copy_is_refused_and_removed() {
    let store = store("unsigned");
    plant(&store, EMBEDDED_ON, PUBLISHED_OFF, &attacker(), 10);
    let restarted = restart(EMBEDDED_ON, &store, Some(auth()));
    match refusal(&restarted) {
        CopyRefusal::Unverified(why) => assert!(why.contains("no valid signature"), "{why}"),
        other => panic!("{other:?}"),
    }
    assert_started_embedded(&restarted, &store).await;

    // A copy with no envelope at all.
    plant(&store, EMBEDDED_ON, PUBLISHED_OFF, &root(), 10);
    let path = store.path_for(FILE);
    let mut record: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    record["manifest_signature"] = serde_json::Value::String(String::new());
    std::fs::write(&path, serde_json::to_vec(&record).unwrap()).unwrap();
    let restarted = restart(EMBEDDED_ON, &store, Some(auth()));
    assert!(matches!(refusal(&restarted), CopyRefusal::Unverified(_)));
    assert_started_embedded(&restarted, &store).await;
    cleanup(&store);
}

/// A build that does not verify downloads never takes a file on disk, even
/// one signed by its own publisher.
#[tokio::test]
async fn a_build_that_does_not_verify_takes_no_kept_copy() {
    let store = store("unverifiable");
    plant(&store, EMBEDDED_ON, PUBLISHED_OFF, &root(), 10);
    let restarted = restart(EMBEDDED_ON, &store, None);
    assert_eq!(refusal(&restarted), CopyRefusal::Unverifiable);
    assert_started_embedded(&restarted, &store).await;
    cleanup(&store);
}

/// Rollback: a validly signed publication older than the build's embedded
/// snapshot, planted with a record that claims this build kept it.
#[tokio::test]
async fn a_stale_copy_is_refused_and_removed() {
    let store = store("stale");
    plant(&store, EMBEDDED_ON, EARLIER_OFF, &root(), 10);
    let restarted = restart(EMBEDDED_ON, &store, Some(auth()));
    assert!(matches!(refusal(&restarted), CopyRefusal::Stale(_)));
    assert_started_embedded(&restarted, &store).await;

    // Two publications of one day cannot be ordered: the copy is not taken.
    plant(&store, EMBEDDED_ON, SAME_DAY_OFF, &root(), 10);
    let restarted = restart(EMBEDDED_ON, &store, Some(auth()));
    assert!(matches!(refusal(&restarted), CopyRefusal::Stale(_)));
    assert_started_embedded(&restarted, &store).await;
    cleanup(&store);
}

/// Nothing orders an undated copy against the embedded snapshot, and
/// nothing the record says of itself is authenticated: refused and removed,
/// also when the record claims this very build kept it, and over an undated
/// embedded snapshot; the model waits for its refresh.
#[tokio::test]
async fn an_undated_copy_is_refused_and_removed() {
    let store = store("undated");
    for (embedded, copy) in [
        (UNDATED_ON, UNDATED_OFF),
        (EMBEDDED_ON, UNDATED_OFF),
        (UNDATED_ON, PUBLISHED_OFF),
    ] {
        plant(&store, embedded, copy, &root(), 10);
        let restarted = restart(embedded, &store, Some(auth()));
        assert!(
            matches!(refusal(&restarted), CopyRefusal::Stale(_)),
            "{embedded} / {copy}"
        );
        assert!(!kept(&store));
        assert!(restarted.data.read().await.switch);
    }
    cleanup(&store);
}

/// A copy whose text carries no change token holds none: its first refresh
/// downloads, whatever the record says it was kept under.
#[tokio::test]
async fn a_copy_without_its_own_token_is_refreshed_at_once() {
    let store = store("no-token");
    let tokenless = r#"{"switch":false,"signature":"","date":"November 15th 2026"}"#;
    plant_copy(
        &store,
        PlantedCopy {
            file_name: FILE,
            signature: &own_signature(PUBLISHED_OFF),
            embedded: EMBEDDED_ON,
            model: tokenless,
            evidence: root().signed_manifest(
                ManifestScope::Data,
                "main",
                10,
                &[(FILE, tokenless.as_bytes())],
            ),
        },
    );
    let (base, _) = serve(published("main", PUBLISHED_OFF, 11)).await;
    let restarted = restart(EMBEDDED_ON, &store, Some(auth())).with_base_url(&base);
    assert_eq!(
        restarted.copy_load(),
        Some(CopyLoad::Loaded { sequence: 10 })
    );
    assert_eq!(restarted.get_signature().await, "");
    assert_eq!(
        restarted.update("main", false, parse).await.unwrap(),
        UpdateStatus::Updated
    );
    cleanup(&store);
}

/// A manifest older than the build's embedded floor is a replay.
#[tokio::test]
async fn a_copy_below_the_embedded_floor_is_refused_and_removed() {
    let store = store("floor");
    plant(&store, EMBEDDED_ON, PUBLISHED_OFF, &root(), 10);
    let restarted = restart(EMBEDDED_ON, &store, Some(root().authenticator(0, 11)));
    match refusal(&restarted) {
        CopyRefusal::Unverified(why) => assert!(why.contains("rollback refused"), "{why}"),
        other => panic!("{other:?}"),
    }
    assert_started_embedded(&restarted, &store).await;
    cleanup(&store);
}

#[tokio::test]
async fn a_corrupt_copy_is_refused_and_removed() {
    let store = store("corrupt");
    std::fs::create_dir_all(store.dir()).unwrap();
    std::fs::write(store.path_for(FILE), b"not a record").unwrap();
    let restarted = restart(EMBEDDED_ON, &store, Some(auth()));
    assert!(matches!(refusal(&restarted), CopyRefusal::Corrupt(_)));
    assert_started_embedded(&restarted, &store).await;

    // A record of another model.
    plant(&store, EMBEDDED_ON, PUBLISHED_OFF, &root(), 10);
    let path = store.path_for(FILE);
    let mut record: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    record["file_name"] = serde_json::Value::String("other-db.json".into());
    std::fs::write(&path, serde_json::to_vec(&record).unwrap()).unwrap();
    let restarted = restart(EMBEDDED_ON, &store, Some(auth()));
    assert!(matches!(refusal(&restarted), CopyRefusal::Corrupt(_)));
    assert_started_embedded(&restarted, &store).await;
    cleanup(&store);
}

#[cfg(unix)]
#[tokio::test]
async fn a_kept_copy_is_the_owners_alone() {
    use std::os::unix::fs::PermissionsExt;
    let store = store("mode");
    plant(&store, EMBEDDED_ON, PUBLISHED_OFF, &root(), 10);
    let mode = std::fs::metadata(store.path_for(FILE))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    cleanup(&store);
}

// ================================================================ keeping

/// A download from another branch than the store's is not kept: its
/// manifest is signed for that branch.
#[tokio::test]
async fn a_download_from_another_branch_is_not_kept() {
    let store = store("branch");
    let (base, _) = serve(published("dev", PUBLISHED_OFF, 10)).await;
    let model = running(&base, &store);
    assert_eq!(
        model.update("dev", false, parse).await.unwrap(),
        UpdateStatus::Updated
    );
    assert!(!kept(&store));
    cleanup(&store);
}

/// A download the validator sends back to the built-in data leaves no copy
/// behind: the next start would otherwise take what this run dropped.
#[tokio::test]
async fn a_download_reverted_to_the_builtin_removes_the_kept_copy() {
    let store = store("reverted");
    let (base, files) = serve(published("main", PUBLISHED_OFF, 10)).await;
    let model = running(&base, &store);
    assert_eq!(
        model.update("main", false, parse).await.unwrap(),
        UpdateStatus::Updated
    );
    assert!(kept(&store));
    let newer = r#"{"switch":true,"signature":"x","date":"November 16th 2026"}"#;
    *files.write().await = published("main", newer, 11);
    let status = model
        .update_with_validation("main", false, parse, |_, _| {
            Ok(UpdateValidation::RejectUseBuiltin)
        })
        .await
        .unwrap();
    assert_eq!(status, UpdateStatus::NotUpdated);
    assert!(!kept(&store));
    cleanup(&store);
}

/// A model initialized before its store was given takes the copy when its
/// owner adopts it, while it still holds its embedded data; one an update
/// reached first keeps what it holds.
#[tokio::test]
async fn a_model_initialized_before_the_store_adopts_its_copy() {
    let store = store("adopt");
    plant(&store, EMBEDDED_ON, PUBLISHED_OFF, &root(), 10);
    let model = CloudModel::initialize(FILE.to_string(), EMBEDDED_ON, parse).unwrap();
    assert_eq!(model.copy_load(), None);
    let auth = auth();
    assert_eq!(
        model
            .adopt_verified_copy_with(&store, Some(&auth), parse)
            .await,
        CopyLoad::Loaded { sequence: 10 }
    );
    assert!(!model.data.read().await.switch);
    assert_eq!(model.provenance(), ModelProvenance::StoredVerified);
    // Decided once.
    assert_eq!(
        model
            .adopt_verified_copy_with(&store, Some(&auth), parse)
            .await,
        CopyLoad::Loaded { sequence: 10 }
    );

    let (base, _) = serve(published("main", PUBLISHED_OFF, 12)).await;
    let updated = CloudModel::initialize(FILE.to_string(), EMBEDDED_ON, parse)
        .unwrap()
        .with_base_url(&base)
        .with_authenticator(Some(Arc::new(root().authenticator(0, 0))));
    assert_eq!(
        updated.update("main", false, parse).await.unwrap(),
        UpdateStatus::Updated
    );
    assert_eq!(
        updated
            .adopt_verified_copy_with(&store, Some(&auth), parse)
            .await,
        CopyLoad::Superseded
    );
    assert_eq!(updated.provenance(), ModelProvenance::DownloadedVerified);
    assert!(kept(&store), "a superseded copy is left in place");
    cleanup(&store);
}
