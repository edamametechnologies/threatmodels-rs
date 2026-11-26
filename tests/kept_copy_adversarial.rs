//! Adversarial tests for the kept copies: a forged change token, a copy kept
//! for another branch in the same directory, a link in place of the record.
//! Test keys only, derived from fixed seeds.

use anyhow::{anyhow, Result};
use serde::Deserialize;
use std::collections::HashMap;
use std::sync::Arc;
use threatmodels_rs::authenticity::{sha256_hex, ManifestScope, ModelAuthenticator};
use threatmodels_rs::testing::{plant_copy, PlantedCopy, TestSigner};
#[cfg(unix)]
use threatmodels_rs::ModelProvenance;
use threatmodels_rs::{
    CloudModel, CloudSignature, CopyLoad, CopyRefusal, UpdateStatus, VerifiedCopyStore,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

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

const FILE: &str = "adversarial-params-db.json";
/// The build's embedded snapshot, dated the 14th, switch on.
const EMBEDDED_ON: &str =
    r#"{"switch":true,"signature":"embedded-sig","date":"November 14th 2026"}"#;
/// A genuine, signed, later publication (the 15th): switch on.
const V2_ON: &str = r#"{"switch":true,"signature":"v2-sig","date":"November 15th 2026"}"#;
/// The current publication (the 16th): switch off.
const V3_OFF: &str = r#"{"switch":false,"signature":"v3-sig","date":"November 16th 2026"}"#;

fn root() -> TestSigner {
    TestSigner::from_seed(1)
}

fn auth() -> ModelAuthenticator {
    root().authenticator(0, 0)
}

fn scratch(tag: &str) -> std::path::PathBuf {
    let dir = std::env::current_dir()
        .unwrap()
        .join("target")
        .join(format!(
            "adversarial-kept-copies-{}-{}",
            tag,
            std::process::id()
        ));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

type Files = Arc<std::sync::Mutex<HashMap<String, Vec<u8>>>>;

async fn serve(files: HashMap<String, Vec<u8>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let files: Files = Arc::new(std::sync::Mutex::new(files));
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let served = files.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).to_string();
                let path = head.split_whitespace().nth(1).unwrap_or("/").to_string();
                let body = served.lock().unwrap().get(&path).cloned();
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
    base
}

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
        sha256_hex(model.as_bytes()).into_bytes(),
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

/// R1. A writer of the store plants a genuine older publication (V2, later
/// than the embedded snapshot, validly signed) and sets the record's
/// change-detection token (`signature`, not covered by any signature) to the
/// `.sig` the origin serves for the CURRENT publication (V3). The secure
/// behaviour: the first refresh after the start replaces the planted copy
/// with the current publication. A model that trusts the record's token
/// believes it is current and never downloads V3 until the next publication.
#[tokio::test]
async fn r1_a_forged_change_token_does_not_pin_an_older_copy_past_the_first_refresh() {
    let dir = scratch("r1");
    let store = VerifiedCopyStore::new(&dir, "main");
    // The origin serves V3, sequence 30.
    let base = serve(published("main", V3_OFF, 30)).await;
    // The planted copy: V2 as it was published (sequence 20), its token
    // forged to the origin's current .sig.
    plant_copy(
        &store,
        PlantedCopy {
            file_name: FILE,
            signature: &sha256_hex(V3_OFF.as_bytes()),
            embedded: EMBEDDED_ON,
            model: V2_ON,
            evidence: root().signed_manifest(
                ManifestScope::Data,
                "main",
                20,
                &[(FILE, V2_ON.as_bytes())],
            ),
        },
    );
    let model = CloudModel::initialize(FILE.to_string(), EMBEDDED_ON, parse)
        .unwrap()
        .with_base_url(&base)
        .with_authenticator(Some(Arc::new(auth())))
        .with_verified_copy_store(store.clone(), parse);
    assert_eq!(model.copy_load(), Some(CopyLoad::Loaded { sequence: 20 }));
    assert!(model.data.read().await.switch, "the planted V2 is in force");
    let status = model.update("main", false, parse).await.unwrap();
    let switch = model.data.read().await.switch;
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(
        status,
        UpdateStatus::Updated,
        "the first refresh must download the current publication; the forged token made it skip"
    );
    assert!(
        !switch,
        "after the first refresh the current publication (V3, off) is in force"
    );
}

/// R2. A record whose branch was written as another branch's (two branches
/// whose directory names collide, `feature/x` and `feature_x`), its manifest
/// signed for that other branch: refused, removed.
#[tokio::test]
async fn r2_a_copy_kept_for_another_branch_in_the_same_directory_is_refused() {
    let dir = scratch("r2");
    let other = VerifiedCopyStore::new(&dir, "feature_x");
    plant_copy(
        &other,
        PlantedCopy {
            file_name: FILE,
            signature: &sha256_hex(V3_OFF.as_bytes()),
            embedded: EMBEDDED_ON,
            model: V3_OFF,
            evidence: root().signed_manifest(
                ManifestScope::Data,
                "feature_x",
                30,
                &[(FILE, V3_OFF.as_bytes())],
            ),
        },
    );
    let store = VerifiedCopyStore::new(&dir, "feature/x");
    let model = CloudModel::initialize(FILE.to_string(), EMBEDDED_ON, parse)
        .unwrap()
        .with_authenticator(Some(Arc::new(auth())))
        .with_verified_copy_store(store.clone(), parse);
    let load = model.copy_load();
    let switch = model.data.read().await.switch;
    let kept = store.path_for(FILE).exists();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        matches!(load, Some(CopyLoad::Refused(CopyRefusal::Corrupt(_)))),
        "{load:?}"
    );
    assert!(switch, "the embedded value");
    assert!(!kept, "removed");
}

/// R3. A symbolic link planted where the record belongs, pointing at a
/// genuine record elsewhere: never followed, removed (the link, not its
/// target).
#[cfg(unix)]
#[tokio::test]
async fn r3_a_link_in_place_of_the_record_is_refused_and_only_the_link_removed() {
    let dir = scratch("r3");
    let elsewhere = scratch("r3-elsewhere");
    let genuine = VerifiedCopyStore::new(&elsewhere, "main");
    plant_copy(
        &genuine,
        PlantedCopy {
            file_name: FILE,
            signature: &sha256_hex(V3_OFF.as_bytes()),
            embedded: EMBEDDED_ON,
            model: V3_OFF,
            evidence: root().signed_manifest(
                ManifestScope::Data,
                "main",
                30,
                &[(FILE, V3_OFF.as_bytes())],
            ),
        },
    );
    let store = VerifiedCopyStore::new(&dir, "main");
    std::fs::create_dir_all(&dir).unwrap();
    std::os::unix::fs::symlink(genuine.path_for(FILE), store.path_for(FILE)).unwrap();
    let model = CloudModel::initialize(FILE.to_string(), EMBEDDED_ON, parse)
        .unwrap()
        .with_authenticator(Some(Arc::new(auth())))
        .with_verified_copy_store(store.clone(), parse);
    let load = model.copy_load();
    let link_left = std::fs::symlink_metadata(store.path_for(FILE)).is_ok();
    let target_left = genuine.path_for(FILE).exists();
    let provenance = model.provenance();
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&elsewhere);
    assert!(
        matches!(load, Some(CopyLoad::Refused(CopyRefusal::Corrupt(_)))),
        "{load:?}"
    );
    assert_eq!(provenance, ModelProvenance::Embedded);
    assert!(!link_left, "the link is removed");
    assert!(target_left, "its target is not");
}
