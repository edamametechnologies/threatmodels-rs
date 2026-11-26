//! The process's store of kept copies ([`threatmodels_rs::verified_copy::install`]):
//! a model initialized after it starts from its kept copy, one initialized
//! before takes it when its owner adopts it. A test binary of its own, so a
//! process of its own: the store is installed once per process.

use anyhow::{anyhow, Result};
use serde::Deserialize;
use std::sync::Arc;
use threatmodels_rs::authenticity::{sha256_hex, ManifestScope};
use threatmodels_rs::testing::{plant_copy, PlantedCopy, TestSigner};
use threatmodels_rs::{
    verified_copy, CloudModel, CloudSignature, CopyLoad, CopyRefusal, VerifiedCopyStore,
};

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

const EMBEDDED_ON: &str =
    r#"{"switch":true,"signature":"embedded-sig","date":"November 14th 2026"}"#;
const PUBLISHED_OFF: &str =
    r#"{"switch":false,"signature":"published-sig","date":"November 15th 2026"}"#;

fn plant(store: &VerifiedCopyStore, file: &str) {
    plant_copy(
        store,
        PlantedCopy {
            file_name: file,
            signature: &sha256_hex(PUBLISHED_OFF.as_bytes()),
            embedded: EMBEDDED_ON,
            model: PUBLISHED_OFF,
            evidence: TestSigner::from_seed(1).signed_manifest(
                ManifestScope::Data,
                "main",
                10,
                &[(file, PUBLISHED_OFF.as_bytes())],
            ),
        },
    );
}

#[tokio::test]
async fn the_installed_store_is_read_at_start_and_adopted_by_earlier_models() {
    let dir = std::env::temp_dir().join(format!("threatmodels-installed-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let store = VerifiedCopyStore::new(&dir, "main");
    plant(&store, "early-db.json");
    plant(&store, "late-db.json");

    // Initialized before the store: nothing read yet.
    let early = CloudModel::initialize("early-db.json".to_string(), EMBEDDED_ON, parse)
        .unwrap()
        .with_authenticator(Some(Arc::new(TestSigner::from_seed(1).authenticator(0, 0))));
    assert_eq!(early.copy_load(), None);
    assert!(early.data.read().await.switch);

    assert!(verified_copy::install(store.clone()));
    assert!(!verified_copy::install(VerifiedCopyStore::new(
        "/elsewhere",
        "main"
    )));
    assert_eq!(verified_copy::installed(), Some(&store));

    // Adopted through the installed store, checked with the model's own
    // authenticator.
    assert_eq!(
        early.adopt_verified_copy(parse).await,
        Some(CopyLoad::Loaded { sequence: 10 })
    );
    assert!(!early.data.read().await.switch);

    // Initialized after: read at its start, with the build's own
    // authenticator. This test build does not verify downloads, so the copy
    // is refused and removed whoever signed it.
    let late = CloudModel::initialize("late-db.json".to_string(), EMBEDDED_ON, parse).unwrap();
    if threatmodels_rs::authenticity::SIGNATURES_ENFORCED {
        assert!(matches!(
            late.copy_load(),
            Some(CopyLoad::Refused(CopyRefusal::Unverified(_)))
        ));
    } else {
        assert_eq!(
            late.copy_load(),
            Some(CopyLoad::Refused(CopyRefusal::Unverifiable))
        );
    }
    assert!(late.data.read().await.switch);
    assert!(!store.path_for("late-db.json").exists());
    let _ = std::fs::remove_dir_all(&dir);
}
