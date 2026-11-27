use anyhow::{anyhow, Context, Result};
use chrono::NaiveDate;
use reqwest::{Client, Response, StatusCode};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, OnceLock};
use tokio::time::Duration;
use tracing::{debug, error, info, trace, warn};
use undeadlock::{CustomDashMap, CustomRwLock};

/// Ed25519-signed manifests authenticating the published models.
pub mod authenticity;
/// Test signing keys and kept copies for the tests of crates that use this
/// one (the non-default `testing` feature, which only test builds turn on)
/// and of this crate's own unit tests. No key here is, or may become, a
/// production key.
#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
pub mod testing;
/// Shared HTTP client construction (workspace TLS trust policy / platform verifier).
pub mod tls;
/// Reading the lists of a published model entry by entry.
pub mod tolerant;
/// The last verified download of each model, kept across a restart.
pub mod verified_copy;

pub use authenticity::{
    FileHashMismatch, ManifestScope, ModelAuthenticator, TrustedKey, VerifiedManifest,
};
pub use verified_copy::{CopyLoad, CopyRefusal, VerifiedCopyStore};

const BASE_URL: &str = "https://raw.githubusercontent.com/edamametechnologies/threatmodels";
static TIMEOUT: Duration = Duration::from_secs(120);
/// How long a download refused for authenticity is not fetched again while
/// the origin keeps publishing it (same `.sig`). Without it, every caller
/// that finds the signature changed would download the model and both
/// manifest files again: the helper does so on each metric order whose
/// model signature differs from its copy, for as long as `main` serves a
/// model its manifest does not cover (an unsigned threat-model merge).
/// The core's own update cycle is 10 minutes too; a manifest signed after
/// its model (the data signing run follows each merge) is picked up at most
/// this late.
const REFUSED_DOWNLOAD_BACKOFF: Duration = Duration::from_secs(10 * 60);

/// Maximum number of retry attempts for transient HTTP errors
const MAX_RETRIES: u32 = 3;
/// Initial delay between retries (doubles with each attempt)
const INITIAL_RETRY_DELAY_MS: u64 = 1000;

/// HTTP status codes that are considered retryable (transient errors)
fn is_retryable_status(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::TOO_MANY_REQUESTS       // 429
            | StatusCode::INTERNAL_SERVER_ERROR // 500
            | StatusCode::BAD_GATEWAY           // 502
            | StatusCode::SERVICE_UNAVAILABLE   // 503
            | StatusCode::GATEWAY_TIMEOUT // 504
    )
}

/// Fetches a URL with retry logic for transient failures.
/// Retries on connection errors, timeouts, and 5xx/429 status codes.
pub(crate) async fn fetch_with_retry(client: &Client, url: &str) -> Result<Response> {
    let mut last_error = None;
    let mut delay_ms = INITIAL_RETRY_DELAY_MS;

    for attempt in 1..=MAX_RETRIES {
        match client.get(url).send().await {
            Ok(response) => {
                if response.status().is_success() {
                    return Ok(response);
                }

                if is_retryable_status(response.status()) && attempt < MAX_RETRIES {
                    warn!(
                        "Retryable HTTP {} from {} (attempt {}/{}), retrying in {}ms...",
                        response.status(),
                        url,
                        attempt,
                        MAX_RETRIES,
                        delay_ms
                    );
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    delay_ms *= 2; // Exponential backoff
                    continue;
                }

                // Non-retryable error or final attempt
                return Err(anyhow!(
                    "Failed to fetch data from: {}. HTTP Status: {}",
                    url,
                    response.status()
                ));
            }
            Err(e) => {
                // Connection errors and timeouts are retryable
                if attempt < MAX_RETRIES {
                    warn!(
                        "Network error fetching {} (attempt {}/{}): {}. Retrying in {}ms...",
                        url, attempt, MAX_RETRIES, e, delay_ms
                    );
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    delay_ms *= 2;
                    last_error = Some(e);
                    continue;
                }
                last_error = Some(e);
            }
        }
    }

    Err(anyhow!(
        "Failed to fetch {} after {} attempts: {}",
        url,
        MAX_RETRIES,
        last_error.map(|e| e.to_string()).unwrap_or_default()
    ))
}

pub trait CloudSignature {
    fn get_signature(&self) -> String;
    fn set_signature(&mut self, signature: String);
}

/// Optional trait for models that have a date field for validation.
/// If implemented, CloudModel will automatically reject downloads that are older than the built-in data.
pub trait CloudDate {
    fn get_date(&self) -> Option<&str>;
}

/// Represents the status of an update operation.
#[derive(Debug, Clone, PartialEq)]
pub enum UpdateStatus {
    Updated,
    NotUpdated,
    FormatError,
    SkippedCustom,
}

/// Outcome of applying custom validation logic during an update.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateValidation {
    /// Accept the downloaded model and persist it.
    Accept,
    /// Reject the downloaded model and revert to the built-in data set.
    RejectUseBuiltin,
    /// Reject the downloaded model but keep the currently loaded data.
    RejectKeepCurrent,
}

/// Where the data a [`CloudModel`] currently holds came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModelProvenance {
    /// The snapshot embedded in the binary.
    Embedded,
    /// Set locally through `set_custom_data` / `overwrite_with_test_data`.
    Custom,
    /// Downloaded without authentication (no [`ModelAuthenticator`]: the
    /// `model-signatures` feature is off). Only the TLS channel vouches for it.
    Downloaded,
    /// Downloaded and matched against an Ed25519-signed manifest.
    DownloadedVerified,
    /// A download that matched its signed manifest, kept from an earlier run
    /// and checked again at this start ([`verified_copy`]).
    StoredVerified,
}

impl ModelProvenance {
    fn to_u8(self) -> u8 {
        match self {
            ModelProvenance::Embedded => 0,
            ModelProvenance::Custom => 1,
            ModelProvenance::Downloaded => 2,
            ModelProvenance::DownloadedVerified => 3,
            ModelProvenance::StoredVerified => 4,
        }
    }

    fn from_u8(value: u8) -> Self {
        match value {
            1 => ModelProvenance::Custom,
            2 => ModelProvenance::Downloaded,
            3 => ModelProvenance::DownloadedVerified,
            4 => ModelProvenance::StoredVerified,
            _ => ModelProvenance::Embedded,
        }
    }

    /// Stable name for status reports: `embedded`, `custom`, `downloaded`,
    /// `downloaded_verified`, `stored_verified`.
    pub fn as_str(self) -> &'static str {
        match self {
            ModelProvenance::Embedded => "embedded",
            ModelProvenance::Custom => "custom",
            ModelProvenance::Downloaded => "downloaded",
            ModelProvenance::DownloadedVerified => "downloaded_verified",
            ModelProvenance::StoredVerified => "stored_verified",
        }
    }
}

/// Authenticity state of one model this process initialized, as
/// [`model_authenticity_states`] reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelAuthenticityState {
    /// Published path, e.g. `threatmodel-macOS.json`.
    pub file_name: String,
    pub scope: ManifestScope,
    /// Downloads of this model are checked against a signed manifest.
    pub authenticity_enforced: bool,
    pub provenance: ModelProvenance,
    /// Why the last download was refused, if it was.
    pub last_authenticity_error: Option<String>,
}

/// What the registry keeps of a model: shared handles on its state, so a
/// status read never takes the model's data lock.
#[derive(Clone)]
struct RegisteredModel {
    authenticity_enforced: bool,
    provenance: Arc<AtomicU8>,
    last_authenticity_error: Arc<CustomRwLock<Option<String>>>,
}

/// Every model [`CloudModel::initialize`]d in this process, by file name
/// (the last one initialized under a name wins: one per published file in
/// production).
fn model_registry() -> &'static CustomDashMap<String, RegisteredModel> {
    static REGISTRY: OnceLock<CustomDashMap<String, RegisteredModel>> = OnceLock::new();
    REGISTRY.get_or_init(|| CustomDashMap::new("threatmodels_model_registry"))
}

/// The authenticity state of every model this process initialized, by file
/// name: where its data came from and why its last download was refused. A
/// model is listed once something touched it (the statics are lazy).
pub async fn model_authenticity_states() -> Vec<ModelAuthenticityState> {
    // Copy the handles out first: no registry reference is held across the
    // awaits below.
    let registered: Vec<(String, RegisteredModel)> = model_registry()
        .iter()
        .map(|entry| (entry.key().clone(), entry.value().clone()))
        .collect();
    let mut states = Vec::with_capacity(registered.len());
    for (file_name, model) in registered {
        states.push(ModelAuthenticityState {
            scope: ManifestScope::for_path(&file_name),
            authenticity_enforced: model.authenticity_enforced,
            provenance: ModelProvenance::from_u8(model.provenance.load(Ordering::Acquire)),
            last_authenticity_error: model.last_authenticity_error.read().await.clone(),
            file_name,
        });
    }
    states.sort_by(|a, b| a.file_name.cmp(&b.file_name));
    states
}

/// A generic model for handling cloud-based data fetching and updating.
#[derive(Debug, Clone)]
pub struct CloudModel<T: CloudSignature + Send + Sync + 'static> {
    pub data: Arc<CustomRwLock<T>>,
    file_name: String,
    is_custom: Arc<AtomicBool>,
    builtin_data: Arc<T>,
    update_in_progress: Arc<AtomicBool>,
    /// An update of this run found the published data: it downloaded and
    /// accepted it, or found the data it holds carrying the published
    /// signature. Never cleared during the run.
    published_confirmed: Arc<AtomicBool>,
    base_url: String,
    authenticator: Option<Arc<ModelAuthenticator>>,
    provenance: Arc<AtomicU8>,
    last_authenticity_error: Arc<CustomRwLock<Option<String>>>,
    /// The `.sig` of the last download refused for authenticity, and when.
    refused_download: Arc<CustomRwLock<Option<RefusedDownload>>>,
    refused_download_backoff: Duration,
    /// SHA-256 of the data this model holds, when it is known: the embedded
    /// snapshot's at start, the verified download's after an update. A
    /// refused download whose manifest still names this version is a
    /// manifest that has not caught up with its file (see `update`).
    held_sha256: Arc<CustomRwLock<Option<String>>>,
    /// The embedded snapshot, as a kept copy is compared with it.
    embedded_version: Arc<verified_copy::EmbeddedVersion>,
    /// Where this model's verified downloads are kept, when the model was
    /// given a store of its own; otherwise the process's ([`verified_copy::installed`]).
    copy_store: Option<VerifiedCopyStore>,
    /// What became of the kept copy at this model's start: set once, by the
    /// start or by [`CloudModel::adopt_verified_copy`], whichever ran.
    copy_load: Arc<OnceLock<CopyLoad>>,
}

/// Run `f`, a file read and a signature check, off the async executor's
/// workers when it runs on a multi-threaded runtime (`block_in_place`); on a
/// current-thread runtime, or outside one, in place. A model's start inside
/// a lazy static (`initialize`) is synchronous wherever it is first touched:
/// the process that keeps its models current touches the ones it knows
/// from a blocking thread (`edamame_foundation::model_copies`).
fn off_the_executor<R>(f: impl FnOnce() -> R) -> R {
    match tokio::runtime::Handle::try_current() {
        Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(f)
        }
        _ => f(),
    }
}

/// A published version whose download did not verify.
#[derive(Debug, Clone)]
struct RefusedDownload {
    signature: String,
    at: std::time::Instant,
}

impl<T> CloudModel<T>
where
    T: CloudSignature + Send + Sync + Clone + 'static,
{
    /// Initializes the CloudModel with built-in data. Only the parsed value
    /// is kept: `builtin` may be a decoded buffer the caller drops afterwards.
    ///
    /// When the process installed a store of verified copies
    /// ([`verified_copy::install`]), the model starts from its kept copy
    /// instead, if that copy passes every check (see [`verified_copy`]); a
    /// refused copy is removed and the model starts from `builtin`.
    pub fn initialize<F>(file_name: String, builtin: &str, parser: F) -> Result<Self>
    where
        F: Fn(&str) -> Result<T>,
    {
        let initial_data = parser(builtin)
            .with_context(|| format!("Failed to parse built-in data for file: {}", file_name))?;

        let builtin_data = Arc::new(initial_data.clone());
        let embedded_version = verified_copy::EmbeddedVersion::of(builtin);

        let mut model = Self {
            data: Arc::new(CustomRwLock::new(initial_data)),
            file_name,
            is_custom: Arc::new(AtomicBool::new(false)),
            builtin_data,
            update_in_progress: Arc::new(AtomicBool::new(false)),
            published_confirmed: Arc::new(AtomicBool::new(false)),
            base_url: BASE_URL.to_string(),
            authenticator: ModelAuthenticator::production(),
            provenance: Arc::new(AtomicU8::new(ModelProvenance::Embedded.to_u8())),
            last_authenticity_error: Arc::new(CustomRwLock::new(None)),
            refused_download: Arc::new(CustomRwLock::new(None)),
            refused_download_backoff: REFUSED_DOWNLOAD_BACKOFF,
            held_sha256: Arc::new(CustomRwLock::new(Some(embedded_version.sha256.clone()))),
            embedded_version: Arc::new(embedded_version),
            copy_store: None,
            copy_load: Arc::new(OnceLock::new()),
        };
        if let Some(store) = verified_copy::installed() {
            model.start_from_kept_copy(store.clone(), &parser);
        }
        model.register();
        Ok(model)
    }

    /// Keep this model's verified downloads in `store` and, unless the
    /// model's start already decided its copy, start from the copy kept
    /// there. A builder: call it before the model is shared.
    pub fn with_verified_copy_store<F>(mut self, store: VerifiedCopyStore, parser: F) -> Self
    where
        F: Fn(&str) -> Result<T>,
    {
        self.copy_store = Some(store.clone());
        if self.copy_load.get().is_none() {
            self.start_from_kept_copy(store, &parser);
        }
        self
    }

    /// The start's reading of the kept copy, before the model is shared.
    fn start_from_kept_copy<F>(&mut self, store: VerifiedCopyStore, parser: &F)
    where
        F: Fn(&str) -> Result<T>,
    {
        let (outcome, loaded) = self.read_kept_copy(&store, self.authenticator.as_deref(), parser);
        if let Some((data, sha256)) = loaded {
            self.data = Arc::new(CustomRwLock::new(data));
            self.held_sha256 = Arc::new(CustomRwLock::new(Some(sha256)));
            self.set_provenance(ModelProvenance::StoredVerified);
        }
        let _ = self.copy_load.set(outcome);
    }

    /// Read, check and parse the copy kept in `store`; a refused copy is
    /// removed. Returns the outcome and, when it was taken, the data with
    /// the SHA-256 of the version it holds.
    fn read_kept_copy<F>(
        &self,
        store: &VerifiedCopyStore,
        authenticator: Option<&ModelAuthenticator>,
        parser: &F,
    ) -> (CopyLoad, Option<(T, String)>)
    where
        F: Fn(&str) -> Result<T>,
    {
        let checked = match verified_copy::read_record(store, &self.file_name) {
            Ok(None) => return (CopyLoad::Absent, None),
            Ok(Some(record)) => verified_copy::check_record(
                record,
                &self.file_name,
                store,
                &self.embedded_version,
                authenticator,
            ),
            Err(refusal) => Err(refusal),
        };
        let loaded = checked.and_then(|copy| {
            // The change token the refresh compares with the origin's `.sig`
            // is the model's own `signature`, inside the bytes the signed
            // manifest covers, as the parser reads it: never anything the
            // record says of itself. A record could otherwise pin an older
            // publication by naming the current `.sig`, and the first
            // refresh would find it current. A model whose text carries no
            // token holds none, so its first refresh downloads.
            let data = parser(&copy.model)
                .map_err(|e| verified_copy::CopyRefusal::Unparsable(format!("{e:#}")))?;
            Ok((
                data,
                authenticity::sha256_hex(copy.model.as_bytes()),
                copy.sequence,
            ))
        });
        match loaded {
            Ok((data, sha256, sequence)) => {
                info!(
                    "Starting '{}' from its verified download kept from an earlier run (manifest sequence {})",
                    self.file_name, sequence
                );
                (CopyLoad::Loaded { sequence }, Some((data, sha256)))
            }
            Err(refusal) => {
                warn!(
                    "Removing the kept copy of '{}' and starting from the embedded data: {}",
                    self.file_name,
                    refusal.reason()
                );
                verified_copy::remove_record(store, &self.file_name);
                (CopyLoad::Refused(refusal), None)
            }
        }
    }

    /// The store this model keeps its verified downloads in: its own, else
    /// the process's.
    fn effective_copy_store(&self) -> Option<VerifiedCopyStore> {
        self.copy_store
            .clone()
            .or_else(|| verified_copy::installed().cloned())
    }

    /// Start from the kept copy now, for a model initialized before the
    /// process installed its store: what [`CloudModel::initialize`] does for
    /// a model initialized after. Takes the copy only while the model still
    /// holds its embedded data and no update runs; a model whose start
    /// already decided its copy is left as it is. Returns the outcome, or
    /// `None` when no store is installed.
    pub async fn adopt_verified_copy<F>(&self, parser: F) -> Option<CopyLoad>
    where
        F: Fn(&str) -> Result<T>,
    {
        let store = self.effective_copy_store()?;
        Some(
            self.adopt_verified_copy_with(&store, self.authenticator.as_deref(), parser)
                .await,
        )
    }

    /// [`CloudModel::adopt_verified_copy`] from `store`, checked with
    /// `authenticator` (tests: a model whose own authenticator is the
    /// production one).
    #[doc(hidden)]
    pub async fn adopt_verified_copy_with<F>(
        &self,
        store: &VerifiedCopyStore,
        authenticator: Option<&ModelAuthenticator>,
        parser: F,
    ) -> CopyLoad
    where
        F: Fn(&str) -> Result<T>,
    {
        if let Some(decided) = self.copy_load.get() {
            return decided.clone();
        }
        if self.is_custom.load(Ordering::Relaxed)
            || self.provenance() != ModelProvenance::Embedded
            || self
                .update_in_progress
                .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_err()
        {
            let _ = self.copy_load.set(CopyLoad::Superseded);
            return self
                .copy_load
                .get()
                .cloned()
                .unwrap_or(CopyLoad::Superseded);
        }
        let (outcome, loaded) =
            off_the_executor(|| self.read_kept_copy(store, authenticator, &parser));
        if let Some((data, sha256)) = loaded {
            *self.data.write().await = data;
            *self.held_sha256.write().await = Some(sha256);
            self.set_provenance(ModelProvenance::StoredVerified);
        }
        let _ = self.copy_load.set(outcome);
        self.update_in_progress.store(false, Ordering::Release);
        self.copy_load.get().cloned().unwrap_or(CopyLoad::Absent)
    }

    /// What became of this model's kept copy at its start; `None` when no
    /// store was installed at its start and none was adopted since.
    pub fn copy_load(&self) -> Option<CopyLoad> {
        self.copy_load.get().cloned()
    }

    /// List this model in [`model_authenticity_states`].
    fn register(&self) {
        model_registry().insert(
            self.file_name.clone(),
            RegisteredModel {
                authenticity_enforced: self.authenticator.is_some(),
                provenance: self.provenance.clone(),
                last_authenticity_error: self.last_authenticity_error.clone(),
            },
        );
    }

    /// Replace the authenticator (tests, or a caller with its own key set).
    /// `None` disables authentication: downloads report
    /// [`ModelProvenance::Downloaded`].
    pub fn with_authenticator(mut self, authenticator: Option<Arc<ModelAuthenticator>>) -> Self {
        self.authenticator = authenticator;
        self.register();
        self
    }

    /// Fetch from another origin than the threatmodels repository (tests).
    #[doc(hidden)]
    pub fn with_base_url(mut self, base_url: &str) -> Self {
        self.base_url = base_url.trim_end_matches('/').to_string();
        self
    }

    /// Override how long a refused download is not fetched again (tests).
    #[doc(hidden)]
    pub fn with_refused_download_backoff(mut self, backoff: Duration) -> Self {
        self.refused_download_backoff = backoff;
        self
    }

    /// Whether downloads are checked against a signed manifest.
    pub fn authenticity_enforced(&self) -> bool {
        self.authenticator.is_some()
    }

    /// Whether an update of this run found the published data: downloaded
    /// and accepted, or the data held already carrying the published
    /// signature. `false` until then (the embedded snapshot, a kept copy,
    /// a failed or refused update, an update in progress elsewhere).
    pub fn published_confirmed(&self) -> bool {
        self.published_confirmed.load(Ordering::Acquire)
    }

    /// Where the current data came from.
    pub fn provenance(&self) -> ModelProvenance {
        ModelProvenance::from_u8(self.provenance.load(Ordering::Acquire))
    }

    fn set_provenance(&self, provenance: ModelProvenance) {
        self.provenance.store(provenance.to_u8(), Ordering::Release);
    }

    /// Why the last download was refused, if it was.
    pub async fn last_authenticity_error(&self) -> Option<String> {
        self.last_authenticity_error.read().await.clone()
    }

    /// Initializes an empty CloudModel for testing purposes.
    pub fn initialize_empty() -> Self
    where
        T: Default,
    {
        let initial_data = T::default();
        let builtin_data = Arc::new(initial_data.clone());

        Self {
            data: Arc::new(CustomRwLock::new(initial_data)),
            file_name: "test_empty.json".to_string(),
            is_custom: Arc::new(AtomicBool::new(false)),
            builtin_data,
            update_in_progress: Arc::new(AtomicBool::new(false)),
            published_confirmed: Arc::new(AtomicBool::new(false)),
            base_url: BASE_URL.to_string(),
            authenticator: ModelAuthenticator::production(),
            provenance: Arc::new(AtomicU8::new(ModelProvenance::Embedded.to_u8())),
            last_authenticity_error: Arc::new(CustomRwLock::new(None)),
            refused_download: Arc::new(CustomRwLock::new(None)),
            refused_download_backoff: REFUSED_DOWNLOAD_BACKOFF,
            held_sha256: Arc::new(CustomRwLock::new(None)),
            embedded_version: Arc::new(verified_copy::EmbeddedVersion {
                sha256: String::new(),
                date: None,
            }),
            copy_store: None,
            copy_load: Arc::new(OnceLock::new()),
        }
    }

    /// Sets custom data, replacing the current data.
    pub async fn set_custom_data(&self, data: T) {
        *self.data.write().await = data;
        self.is_custom.store(true, Ordering::Relaxed);
        self.set_provenance(ModelProvenance::Custom);
        info!(
            "Set custom data for file: '{}'. Updates will be skipped.",
            self.file_name
        );
    }

    /// Resets the data to the original built-in data.
    pub async fn reset_to_default(&self) {
        if self.is_custom.load(Ordering::Relaxed) {
            *self.data.write().await = (*self.builtin_data).clone();
            self.is_custom.store(false, Ordering::Relaxed);
            self.set_provenance(ModelProvenance::Embedded);
            info!(
                "Reset data to default for file: '{}'. Updates are now enabled.",
                self.file_name
            );
        } else {
            info!(
                "Data for file '{}' is already default. No reset needed.",
                self.file_name
            );
        }
    }

    /// Checks if the model is currently using custom data.
    pub async fn is_custom(&self) -> bool {
        self.is_custom.load(Ordering::Relaxed)
    }

    /// Overwrites the current data with test data (useful for testing).
    /// This marks the data as custom.
    pub async fn overwrite_with_test_data(&self, data: T) {
        *self.data.write().await = data;
        self.is_custom.store(true, Ordering::Relaxed);
        self.set_provenance(ModelProvenance::Custom);
        info!(
            "Overwrote with test data for file: '{}'. Marked as custom.",
            self.file_name
        );
    }

    /// Constructs the URL to fetch the signature file.
    pub fn get_sig_url(branch: &str, file_name: &str) -> String {
        let file_name = file_name.replace(".json", "");
        format!("{}/{}/{}.sig", BASE_URL, branch, file_name)
    }

    /// Constructs the URL to fetch the data file.
    pub fn get_data_url(branch: &str, file_name: &str) -> String {
        format!("{}/{}/{}", BASE_URL, branch, file_name)
    }

    fn sig_url(&self, branch: &str) -> String {
        format!(
            "{}/{}/{}.sig",
            self.base_url,
            branch,
            self.file_name.replace(".json", "")
        )
    }

    fn data_url(&self, branch: &str) -> String {
        format!("{}/{}/{}", self.base_url, branch, self.file_name)
    }

    /// Retrieves the current signature from the data.
    pub async fn get_signature(&self) -> String {
        let data = self.data.read().await;
        data.get_signature()
    }

    /// Sets a new signature in the data.
    pub async fn set_signature(&self, signature: String) {
        let mut data = self.data.write().await;
        data.set_signature(signature);
    }

    /// Determines if an update is needed by comparing the current signature with the remote one.
    /// Returns `Ok(false)` if the model is using custom data.
    pub async fn needs_update(&self, branch: &str) -> Result<bool> {
        if self.is_custom.load(Ordering::Relaxed) {
            trace!(
                "Skipping needs_update check for '{}' because custom data is active.",
                self.file_name
            );
            return Ok(false);
        }

        let sig_url = self.sig_url(branch);

        let client = tls::client_builder()
            .gzip(true)
            .timeout(TIMEOUT)
            .build()
            .context("Failed to build reqwest client")?;

        let sig_response = fetch_with_retry(&client, &sig_url)
            .await
            .with_context(|| format!("Failed to fetch signature from: {}", sig_url))?;

        let new_signature = sig_response
            .text()
            .await
            .with_context(|| format!("Failed to read signature text from response: {}", sig_url))?;

        trace!("Fetched new signature: {}", new_signature);

        let current_signature = {
            let data = self.data.read().await;
            data.get_signature()
        };

        Ok(new_signature != current_signature)
    }

    /// Updates the data if a new version is available or if forced.
    /// Skips the update if the model is currently using custom data, unless `force` is true.
    pub async fn update<F>(&self, branch: &str, force: bool, parser: F) -> Result<UpdateStatus>
    where
        F: Fn(&str) -> Result<T>,
    {
        self.update_with_validation(branch, force, parser, |_, _| Ok(UpdateValidation::Accept))
            .await
    }

    /// Same as [`CloudModel::update`] but accepts an additional validator that can reject
    /// downloaded data based on arbitrary business rules (e.g. rejecting stale models).
    pub async fn update_with_validation<F, V>(
        &self,
        branch: &str,
        force: bool,
        parser: F,
        validator: V,
    ) -> Result<UpdateStatus>
    where
        F: Fn(&str) -> Result<T>,
        V: Fn(&T, &T) -> Result<UpdateValidation>,
    {
        if self.is_custom.load(Ordering::Relaxed) && !force {
            info!(
                "Skipping update for file: '{}' on branch: '{}' because custom data is active and force=false.",
                self.file_name, branch
            );
            return Ok(UpdateStatus::SkippedCustom);
        }

        if self
            .update_in_progress
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            info!(
                "Skipping update for file: '{}' because another update is already in progress.",
                self.file_name
            );
            return Ok(UpdateStatus::NotUpdated);
        }
        let result = self.perform_update(branch, force, parser, validator).await;

        self.update_in_progress.store(false, Ordering::Release);

        result
    }

    /// Keep a verified download in the model's store, when it has one for
    /// the branch it was downloaded from. A failure is logged: the model
    /// holds the download either way, and the next start falls back to the
    /// embedded data until its refresh.
    async fn keep_verified_download(
        &self,
        branch: &str,
        signature: String,
        model: String,
        evidence: authenticity::ManifestEvidence,
    ) {
        let Some(store) = self.effective_copy_store() else {
            return;
        };
        if store.branch() != branch {
            return;
        }
        if model.len() > verified_copy::MAX_COPY_MODEL_BYTES {
            debug!(
                "The verified download of '{}' is not kept: {} bytes, more than a copy keeps",
                self.file_name,
                model.len()
            );
            return;
        }
        let download = verified_copy::VerifiedDownload {
            file_name: self.file_name.clone(),
            branch: branch.to_string(),
            signature,
            embedded_sha256: self.embedded_version.sha256.clone(),
            model,
            evidence,
        };
        let file_name = self.file_name.clone();
        let kept =
            tokio::task::spawn_blocking(move || verified_copy::write_record(&store, download))
                .await;
        match kept {
            Ok(Ok(())) => debug!("Kept the verified download of '{}'", file_name),
            Ok(Err(e)) => warn!(
                "The verified download of '{}' is not kept for the next start: {}",
                file_name, e
            ),
            Err(e) => warn!(
                "The verified download of '{}' is not kept for the next start: {}",
                file_name, e
            ),
        }
    }

    async fn perform_update<F, V>(
        &self,
        branch: &str,
        force: bool,
        parser: F,
        validator: V,
    ) -> Result<UpdateStatus>
    where
        F: Fn(&str) -> Result<T>,
        V: Fn(&T, &T) -> Result<UpdateValidation>,
    {
        if self.is_custom.load(Ordering::Relaxed) && force {
            info!(
                "Forcing update for file: '{}'. Resetting to default first.",
                self.file_name
            );
            self.reset_to_default().await;
        }

        info!(
            "Starting update check for file: '{}' on branch: '{}'",
            self.file_name, branch
        );

        let client = tls::client_builder()
            .gzip(true)
            .timeout(TIMEOUT)
            .build()
            .context("Failed to build reqwest client")?;

        let sig_url = self.sig_url(branch);

        let sig_response = fetch_with_retry(&client, &sig_url)
            .await
            .with_context(|| format!("Failed to fetch signature from: {}", sig_url))?;

        let new_signature = sig_response
            .text()
            .await
            .with_context(|| format!("Failed to read signature text from response: {}", sig_url))?;

        trace!("Fetched new signature: {}", new_signature);

        let current_signature = {
            let data = self.data.read().await;
            data.get_signature()
        };

        let needs_update = current_signature != new_signature;

        if !needs_update && !force {
            info!(
                "No update required for file: '{}'. Signatures match.",
                self.file_name
            );
            self.published_confirmed.store(true, Ordering::Release);
            return Ok(UpdateStatus::NotUpdated);
        }

        // The version the origin publishes did not verify a moment ago: it
        // would not now either (see REFUSED_DOWNLOAD_BACKOFF).
        if !force && self.authenticator.is_some() {
            if let Some(refused) = self.refused_download.read().await.as_ref() {
                if refused.signature == new_signature
                    && refused.at.elapsed() < self.refused_download_backoff
                {
                    debug!(
                        "Not downloading '{}' again: this version was refused {}s ago",
                        self.file_name,
                        refused.at.elapsed().as_secs()
                    );
                    return Ok(UpdateStatus::NotUpdated);
                }
            }
        }

        let data_url = self.data_url(branch);
        trace!("Fetching data from URL: {}", data_url);

        let response = fetch_with_retry(&client, &data_url)
            .await
            .with_context(|| format!("Failed to fetch data from: {}", data_url))?;

        let json_text = response
            .text()
            .await
            .with_context(|| format!("Failed to read response text from: {}", data_url))?;

        trace!("Received JSON data: {}", json_text);

        // Authenticate before parsing: an unverified download never reaches
        // the parser, the validator or `data`.
        let mut evidence = None;
        let downloaded_provenance = match &self.authenticator {
            None => ModelProvenance::Downloaded,
            Some(authenticator) => match authenticator
                .verify_published_file(
                    &client,
                    &self.base_url,
                    branch,
                    &self.file_name,
                    json_text.as_bytes(),
                )
                .await
            {
                Ok(manifest) => {
                    info!(
                        "Verified '{}' against the {} manifest (sequence {}, signer {:?})",
                        self.file_name,
                        manifest.scope.as_str(),
                        manifest.sequence,
                        manifest.signer
                    );
                    *self.last_authenticity_error.write().await = None;
                    *self.refused_download.write().await = None;
                    *self.held_sha256.write().await =
                        Some(authenticity::sha256_hex(json_text.as_bytes()));
                    evidence = manifest.evidence().cloned();
                    ModelProvenance::DownloadedVerified
                }
                Err(err) => {
                    // The file is refused either way: it is never parsed or
                    // loaded. What differs is the reading. A manifest that
                    // verified and still names the version this model holds
                    // is a manifest the publisher has not updated yet (the
                    // file lands first, the signing run follows): expected
                    // for a while after every publication, and the backoff
                    // below picks the file up once the manifest covers it.
                    // Any other mismatch is a file the manifest does not
                    // explain.
                    let held = self.held_sha256.read().await.clone();
                    let manifest_pending =
                        err.downcast_ref::<FileHashMismatch>()
                            .is_some_and(|mismatch| {
                                held.as_deref()
                                    .is_some_and(|held| mismatch.manifest_names_version(held))
                            });
                    let reason = if manifest_pending {
                        info!(
                            "Not loading '{}' from branch '{}' yet: its manifest still names the version held, the signed manifest is pending ({:#})",
                            self.file_name, branch, err
                        );
                        format!("manifest pending: {err:#}")
                    } else {
                        warn!(
                            "Refusing unverified download of '{}' from branch '{}', keeping current data: {:#}",
                            self.file_name, branch, err
                        );
                        format!("{err:#}")
                    };
                    *self.last_authenticity_error.write().await = Some(reason);
                    *self.refused_download.write().await = Some(RefusedDownload {
                        signature: new_signature.clone(),
                        at: std::time::Instant::now(),
                    });
                    return Ok(UpdateStatus::NotUpdated);
                }
            },
        };

        let parsed = parser(&json_text);
        match parsed {
            Ok(mut new_data) => {
                // Run custom validator first
                let validation_result = validator(self.builtin_data.as_ref(), &new_data)?;

                match validation_result {
                    UpdateValidation::Accept => {
                        new_data.set_signature(new_signature.clone());
                        {
                            let mut data = self.data.write().await;
                            *data = new_data;
                        }
                        self.set_provenance(downloaded_provenance);
                        self.published_confirmed.store(true, Ordering::Release);
                        info!("Successfully updated file: '{}'", self.file_name);
                        if let Some(evidence) = evidence {
                            self.keep_verified_download(branch, new_signature, json_text, evidence)
                                .await;
                        }
                        Ok(UpdateStatus::Updated)
                    }
                    UpdateValidation::RejectUseBuiltin => {
                        warn!(
                            "Validator rejected downloaded data for '{}'. Restoring built-in data.",
                            self.file_name
                        );
                        {
                            let mut data = self.data.write().await;
                            *data = (*self.builtin_data).clone();
                        }
                        self.set_provenance(ModelProvenance::Embedded);
                        // The kept copy is no longer what this model holds.
                        if let Some(store) = self.effective_copy_store() {
                            verified_copy::remove_record(&store, &self.file_name);
                        }
                        Ok(UpdateStatus::NotUpdated)
                    }
                    UpdateValidation::RejectKeepCurrent => {
                        warn!(
                            "Validator rejected downloaded data for '{}'. Keeping current data.",
                            self.file_name
                        );
                        Ok(UpdateStatus::NotUpdated)
                    }
                }
            }
            Err(err) => {
                error!(
                    "Failed to decode JSON data for file: '{}'. Error: {:?}",
                    self.file_name, err
                );
                Ok(UpdateStatus::FormatError)
            }
        }
    }
}

// Specialized implementation for types that implement CloudDate
impl<T> CloudModel<T>
where
    T: CloudSignature + CloudDate + Send + Sync + Clone + 'static,
{
    /// Updates with automatic date validation for models implementing CloudDate.
    /// Rejects downloads older than the built-in data.
    pub async fn update_with_date_check<F>(
        &self,
        branch: &str,
        force: bool,
        parser: F,
    ) -> Result<UpdateStatus>
    where
        F: Fn(&str) -> Result<T>,
    {
        self.update_with_validation(branch, force, parser, |builtin, downloaded| {
            validate_model_dates(builtin, downloaded)
        })
        .await
    }
}

/// Validates dates for models implementing CloudDate
fn validate_model_dates<T>(builtin: &T, downloaded: &T) -> Result<UpdateValidation>
where
    T: CloudDate,
{
    let builtin_date_str = match builtin.get_date() {
        Some(date) => date,
        None => return Ok(UpdateValidation::Accept),
    };

    let downloaded_date_str = match downloaded.get_date() {
        Some(date) => date,
        None => return Ok(UpdateValidation::Accept),
    };

    let builtin_date = match parse_model_date(builtin_date_str) {
        Some(date) => date,
        None => {
            info!(
                "Could not parse built-in date '{}', accepting update",
                builtin_date_str
            );
            return Ok(UpdateValidation::Accept);
        }
    };

    let downloaded_date = match parse_model_date(downloaded_date_str) {
        Some(date) => date,
        None => {
            info!(
                "Could not parse downloaded date '{}', accepting update",
                downloaded_date_str
            );
            return Ok(UpdateValidation::Accept);
        }
    };

    if downloaded_date < builtin_date {
        warn!(
            "Downloaded model has date '{}' which is older than built-in date '{}'. Rejecting update.",
            downloaded_date_str, builtin_date_str
        );
        return Ok(UpdateValidation::RejectUseBuiltin);
    }

    info!(
        "Date validation passed (downloaded: '{}', built-in: '{}')",
        downloaded_date_str, builtin_date_str
    );
    Ok(UpdateValidation::Accept)
}

/// Parse a date string in the format "Month DDth YYYY" (e.g., "November 23th 2025")
fn parse_model_date(date: &str) -> Option<NaiveDate> {
    let parts: Vec<&str> = date.trim().split_whitespace().collect();
    if parts.len() != 3 {
        return None;
    }

    let month = match parts[0].to_lowercase().as_str() {
        "january" => 1,
        "february" => 2,
        "march" => 3,
        "april" => 4,
        "may" => 5,
        "june" => 6,
        "july" => 7,
        "august" => 8,
        "september" => 9,
        "october" => 10,
        "november" => 11,
        "december" => 12,
        _ => return None,
    };

    let day_str = parts[1].trim_end_matches(|c: char| c.is_alphabetic());
    let day: u32 = day_str.parse().ok()?;
    let year: i32 = parts[2].parse().ok()?;

    NaiveDate::from_ymd_opt(year, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Result;
    use serial_test::serial; // Using serial_test just in case network tests interfere

    // Helper struct for testing CloudModel
    #[derive(Debug, Clone, PartialEq)]
    struct TestData {
        content: String,
        signature: String,
    }

    impl CloudSignature for TestData {
        fn get_signature(&self) -> String {
            self.signature.clone()
        }
        fn set_signature(&mut self, signature: String) {
            self.signature = signature;
        }
    }

    // Simple parser for test data (format: "content,signature")
    fn test_parser(data: &str) -> Result<TestData> {
        let parts: Vec<&str> = data.split(',').collect();
        if parts.len() != 2 {
            return Err(anyhow!("Invalid test data format"));
        }
        Ok(TestData {
            content: parts[0].to_string(),
            signature: parts[1].to_string(),
        })
    }

    const TEST_BUILTIN: &str = "builtin_content,builtin_sig";
    const TEST_FILE_NAME: &str = "test_model.json";

    #[tokio::test]
    #[serial]
    async fn test_initialize_and_defaults() {
        let model = CloudModel::initialize(TEST_FILE_NAME.to_string(), TEST_BUILTIN, test_parser)
            .expect("Failed to initialize model");

        let data = model.data.read().await;
        assert_eq!(data.content, "builtin_content");
        assert_eq!(data.signature, "builtin_sig");
        assert!(
            !model.is_custom().await,
            "Model should not be custom initially"
        );
    }

    #[tokio::test]
    #[serial]
    async fn test_set_custom_data() {
        let model = CloudModel::initialize(TEST_FILE_NAME.to_string(), TEST_BUILTIN, test_parser)
            .expect("Failed to initialize model");

        let custom_data = TestData {
            content: "custom_content".to_string(),
            signature: "custom_sig".to_string(),
        };

        model.set_custom_data(custom_data.clone()).await;

        let data = model.data.read().await;
        assert_eq!(data.content, "custom_content");
        assert_eq!(data.signature, "custom_sig");
        assert!(
            model.is_custom().await,
            "Model should be custom after setting custom data"
        );
    }

    #[tokio::test]
    #[serial]
    async fn test_reset_to_default() {
        let model = CloudModel::initialize(TEST_FILE_NAME.to_string(), TEST_BUILTIN, test_parser)
            .expect("Failed to initialize model");

        let custom_data = TestData {
            content: "custom_content".to_string(),
            signature: "custom_sig".to_string(),
        };

        // Set custom data first
        model.set_custom_data(custom_data).await;
        assert!(
            model.is_custom().await,
            "Model should be custom initially in this test"
        );

        // Reset to default
        model.reset_to_default().await;

        let data = model.data.read().await;
        assert_eq!(data.content, "builtin_content");
        assert_eq!(data.signature, "builtin_sig");
        assert!(
            !model.is_custom().await,
            "Model should not be custom after reset"
        );

        // Test resetting when already default
        let initial_sig = data.signature.clone();
        drop(data); // Release read lock
        model.reset_to_default().await; // Should do nothing
        let data_after_reset = model.data.read().await;
        assert_eq!(
            data_after_reset.signature, initial_sig,
            "Resetting default should not change data"
        );
        assert!(!model.is_custom().await, "Model should still not be custom");
    }

    #[tokio::test]
    #[serial]
    async fn test_update_skipped_custom() {
        let model = CloudModel::initialize(TEST_FILE_NAME.to_string(), TEST_BUILTIN, test_parser)
            .expect("Failed to initialize model");

        let custom_data = TestData {
            content: "custom_content".to_string(),
            signature: "custom_sig".to_string(),
        };
        model.set_custom_data(custom_data.clone()).await;

        // Attempt update without force
        let update_status = model.update("main", false, test_parser).await.unwrap();

        assert_eq!(
            update_status,
            UpdateStatus::SkippedCustom,
            "Update should be skipped for custom data without force"
        );

        // Verify data hasn't changed
        let data = model.data.read().await;
        assert_eq!(data.content, "custom_content"); // Should still be custom
    }

    // Note: Testing force update requires a mock HTTP server or careful setup.
    // This test checks the logic flow but doesn't verify the actual network update part.
    #[tokio::test]
    #[serial]
    async fn test_update_force_custom_flow() {
        let model = CloudModel::initialize(TEST_FILE_NAME.to_string(), TEST_BUILTIN, test_parser)
            .expect("Failed to initialize model");

        let custom_data = TestData {
            content: "custom_content".to_string(),
            signature: "custom_sig".to_string(),
        };
        model.set_custom_data(custom_data.clone()).await;

        // Attempt update *with* force. We expect it to fail because the URLs are invalid,
        // but the key is that it should *attempt* the update after resetting.
        let update_result = model.update("main", true, test_parser).await;

        assert!(
            update_result.is_err(),
            "Update should fail due to network error, but it attempted"
        );

        // Verify model was reset to default *before* the failed update attempt
        assert!(
            !model.is_custom().await,
            "Model should have been reset to default during forced update"
        );
        let data = model.data.read().await;
        assert_eq!(data.content, "builtin_content"); // Should be reset
    }

    #[tokio::test]
    #[serial]
    async fn test_needs_update_custom() {
        let model = CloudModel::initialize(TEST_FILE_NAME.to_string(), TEST_BUILTIN, test_parser)
            .expect("Failed to initialize model");

        let custom_data = TestData {
            content: "custom_content".to_string(),
            signature: "custom_sig".to_string(),
        };
        model.set_custom_data(custom_data).await;

        // needs_update should return Ok(false) when custom data is set
        let needs_update_result = model.needs_update("main").await;
        assert!(needs_update_result.is_ok(), "needs_update should succeed");
        assert_eq!(
            needs_update_result.unwrap(),
            false,
            "needs_update should return false for custom data"
        );
    }

    // Test helper struct with CloudDate implementation
    #[derive(Debug, Clone, PartialEq)]
    struct DatedTestData {
        content: String,
        signature: String,
        date: String,
    }

    impl CloudSignature for DatedTestData {
        fn get_signature(&self) -> String {
            self.signature.clone()
        }
        fn set_signature(&mut self, signature: String) {
            self.signature = signature;
        }
    }

    impl CloudDate for DatedTestData {
        fn get_date(&self) -> Option<&str> {
            if self.date.is_empty() {
                None
            } else {
                Some(&self.date)
            }
        }
    }

    // Parser for dated test data (format: "content,signature,date")
    fn dated_test_parser(data: &str) -> Result<DatedTestData> {
        let parts: Vec<&str> = data.split(',').collect();
        if parts.len() != 3 {
            return Err(anyhow!("Invalid dated test data format"));
        }
        Ok(DatedTestData {
            content: parts[0].to_string(),
            signature: parts[1].to_string(),
            date: parts[2].to_string(),
        })
    }

    #[test]
    fn test_parse_model_date_valid() {
        let date1 = parse_model_date("November 23th 2025");
        assert!(date1.is_some());
        assert_eq!(date1.unwrap().to_string(), "2025-11-23");

        let date2 = parse_model_date("January 1st 2024");
        assert!(date2.is_some());
        assert_eq!(date2.unwrap().to_string(), "2024-01-01");

        let date3 = parse_model_date("December 31st 2023");
        assert!(date3.is_some());
        assert_eq!(date3.unwrap().to_string(), "2023-12-31");
    }

    #[test]
    fn test_parse_model_date_invalid() {
        assert!(parse_model_date("Invalid Date").is_none());
        assert!(parse_model_date("November 2025").is_none());
        assert!(parse_model_date("Foo 23th 2025").is_none());
        assert!(parse_model_date("November 32nd 2025").is_none());
        assert!(parse_model_date("").is_none());
    }

    #[test]
    fn test_validate_model_dates_newer() {
        let builtin = DatedTestData {
            content: "old".to_string(),
            signature: "sig1".to_string(),
            date: "November 1st 2025".to_string(),
        };
        let downloaded = DatedTestData {
            content: "new".to_string(),
            signature: "sig2".to_string(),
            date: "November 23th 2025".to_string(),
        };

        let result = validate_model_dates(&builtin, &downloaded).unwrap();
        assert_eq!(result, UpdateValidation::Accept);
    }

    #[test]
    fn test_validate_model_dates_older_rejects() {
        let builtin = DatedTestData {
            content: "new".to_string(),
            signature: "sig1".to_string(),
            date: "November 23th 2025".to_string(),
        };
        let downloaded = DatedTestData {
            content: "old".to_string(),
            signature: "sig2".to_string(),
            date: "November 1st 2025".to_string(),
        };

        let result = validate_model_dates(&builtin, &downloaded).unwrap();
        assert_eq!(result, UpdateValidation::RejectUseBuiltin);
    }

    #[test]
    fn test_validate_model_dates_same() {
        let builtin = DatedTestData {
            content: "content1".to_string(),
            signature: "sig1".to_string(),
            date: "November 23th 2025".to_string(),
        };
        let downloaded = DatedTestData {
            content: "content2".to_string(),
            signature: "sig2".to_string(),
            date: "November 23th 2025".to_string(),
        };

        let result = validate_model_dates(&builtin, &downloaded).unwrap();
        assert_eq!(result, UpdateValidation::Accept);
    }

    #[test]
    fn test_validate_model_dates_no_date() {
        let builtin = DatedTestData {
            content: "content1".to_string(),
            signature: "sig1".to_string(),
            date: "".to_string(),
        };
        let downloaded = DatedTestData {
            content: "content2".to_string(),
            signature: "sig2".to_string(),
            date: "November 23th 2025".to_string(),
        };

        let result = validate_model_dates(&builtin, &downloaded).unwrap();
        assert_eq!(result, UpdateValidation::Accept);
    }

    #[test]
    fn test_validate_model_dates_invalid_format() {
        let builtin = DatedTestData {
            content: "content1".to_string(),
            signature: "sig1".to_string(),
            date: "Invalid Date".to_string(),
        };
        let downloaded = DatedTestData {
            content: "content2".to_string(),
            signature: "sig2".to_string(),
            date: "November 23th 2025".to_string(),
        };

        let result = validate_model_dates(&builtin, &downloaded).unwrap();
        assert_eq!(result, UpdateValidation::Accept);
    }

    #[tokio::test]
    #[serial]
    async fn test_update_with_date_check_initialization() {
        const DATED_BUILTIN: &str = "builtin_content,builtin_sig,November 1st 2025";

        let model = CloudModel::initialize(
            "test_dated_model.json".to_string(),
            DATED_BUILTIN,
            dated_test_parser,
        )
        .expect("Failed to initialize model");

        let data = model.data.read().await;
        assert_eq!(data.content, "builtin_content");
        assert_eq!(data.date, "November 1st 2025");
    }

    #[tokio::test]
    #[serial]
    async fn test_update_with_date_check_rejects_older() {
        const DATED_BUILTIN: &str = "builtin_content,builtin_sig,November 23th 2025";

        let model = CloudModel::initialize(
            "test_dated_model.json".to_string(),
            DATED_BUILTIN,
            dated_test_parser,
        )
        .expect("Failed to initialize model");

        // Simulate validator that would receive older data
        let builtin_data = model.builtin_data.clone();
        let older_data = DatedTestData {
            content: "downloaded".to_string(),
            signature: "new_sig".to_string(),
            date: "November 1st 2025".to_string(),
        };

        let validation_result = validate_model_dates(&*builtin_data, &older_data).unwrap();
        assert_eq!(
            validation_result,
            UpdateValidation::RejectUseBuiltin,
            "Should reject older downloaded model"
        );
    }

    #[tokio::test]
    #[serial]
    async fn test_update_with_date_check_accepts_newer() {
        const DATED_BUILTIN: &str = "builtin_content,builtin_sig,November 1st 2025";

        let model = CloudModel::initialize(
            "test_dated_model.json".to_string(),
            DATED_BUILTIN,
            dated_test_parser,
        )
        .expect("Failed to initialize model");

        // Simulate validator that would receive newer data
        let builtin_data = model.builtin_data.clone();
        let newer_data = DatedTestData {
            content: "downloaded".to_string(),
            signature: "new_sig".to_string(),
            date: "December 1st 2025".to_string(),
        };

        let validation_result = validate_model_dates(&*builtin_data, &newer_data).unwrap();
        assert_eq!(
            validation_result,
            UpdateValidation::Accept,
            "Should accept newer downloaded model"
        );
    }
}
