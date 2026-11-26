//! The last verified download of each model, kept across a restart.
//!
//! A [`crate::CloudModel`] starts from the snapshot embedded in the binary,
//! so a published change (a params switch, a list entry) reaches a process
//! only at its first refresh after the start, seconds or minutes later, and
//! never on a host that cannot reach the origin. With a store installed
//! ([`install`], once per process, by the process that keeps its models
//! current), every download that passed the signed-manifest check is kept on
//! disk with the manifest and the envelope it verified against, and the next
//! start of the model takes it in place of the embedded snapshot after
//! checking all of it again:
//!
//! - the record parses, as read from one open of the file itself (never a
//!   link, never a FIFO: no second read, so what is checked is what is
//!   parsed), and names this model and the store's branch;
//! - this build verifies downloads (it has a [`ModelAuthenticator`]): a build
//!   that does not never takes a file on disk;
//! - the manifest's signature verifies against the build's root keys, its
//!   scope matches and its branch is the store's, its sequence is not below
//!   the build's embedded floor, and it lists the kept file's SHA-256
//!   ([`ModelAuthenticator::verify_stored_file`]);
//! - the copy is not older than the embedded snapshot ([`copy_is_not_older`]):
//!   by the `date` both carry, a later day, or the same day and the same
//!   bytes; a copy or an embedded snapshot without a date is refused;
//! - the model's own parser takes it. The change token the model then holds
//!   (what its refresh compares with the origin's `.sig`) is the model's
//!   own `signature` field, from the signed bytes.
//!
//! A copy that fails any of these is removed and the model starts from its
//! embedded data, logged. The file is written whole (a temporary file renamed
//! over it, the store's directories created owner-only) and never trusted
//! for what it says about itself: the record's own fields beside the signed
//! bytes (the `.sig` it was kept under, the embedded snapshot it was kept
//! over, the time) are written for diagnosis and never read, its branch and
//! file name are only compared with the store's and the model's. Whoever can
//! write it can only replace one signed publication by another that is not
//! older than what the build embeds, until the next refresh, or remove it.

use crate::authenticity::{sha256_hex, ManifestEvidence, ModelAuthenticator};
use chrono::NaiveDate;
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

/// Format of a kept copy's record.
pub const COPY_FORMAT: u32 = 1;

/// A model larger than this is not kept: the copy is a start-time stand-in
/// for the first refresh, and a model of tens of megabytes (the vendor
/// vulnerability list) costs more to write, read and hash at every start
/// than the refresh it stands in for.
pub const MAX_COPY_MODEL_BYTES: usize = 8 * 1024 * 1024;

/// A record larger than this is not read: the model, the manifest and its
/// envelope, with room for the JSON encoding.
const MAX_RECORD_BYTES: u64 = 2 * MAX_COPY_MODEL_BYTES as u64 + 1024 * 1024;

/// Where the kept copies of a process's models live, and the branch they
/// were downloaded from (the manifest is signed for one branch).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedCopyStore {
    dir: PathBuf,
    branch: String,
}

impl VerifiedCopyStore {
    pub fn new(dir: impl Into<PathBuf>, branch: &str) -> Self {
        Self {
            dir: dir.into(),
            branch: branch.to_string(),
        }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn branch(&self) -> &str {
        &self.branch
    }

    /// The record of `file_name` (a published path; any character outside
    /// `[A-Za-z0-9._-]` becomes `_`).
    pub fn path_for(&self, file_name: &str) -> PathBuf {
        let safe: String = file_name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        self.dir.join(format!("{safe}.verified.json"))
    }
}

static INSTALLED: OnceLock<VerifiedCopyStore> = OnceLock::new();

/// Install the process's store. Models initialized from now on take their
/// kept copy at start; a model initialized before takes it when its owner
/// calls [`crate::CloudModel::adopt_verified_copy`]. Every verified download
/// from now on is kept. Once per process: `false` when a store was already
/// installed (the first stays).
pub fn install(store: VerifiedCopyStore) -> bool {
    INSTALLED.set(store).is_ok()
}

/// The process's store, when one was installed.
pub fn installed() -> Option<&'static VerifiedCopyStore> {
    INSTALLED.get()
}

/// What became of a model's kept copy at its start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CopyLoad {
    /// No copy was kept for this model.
    Absent,
    /// The copy was taken in place of the embedded snapshot.
    Loaded { sequence: u64 },
    /// The copy was refused, and removed.
    Refused(CopyRefusal),
    /// The model no longer held its embedded data when its copy could be
    /// read (custom data, or an update, came first): the copy was left.
    Superseded,
}

/// Why a kept copy was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CopyRefusal {
    /// The file could not be read.
    Unreadable(String),
    /// Not a record of this model and branch (or not a record at all).
    Corrupt(String),
    /// This build does not verify downloads: no file on disk is taken.
    Unverifiable,
    /// The manifest, its signature or the file's hash did not verify.
    Unverified(String),
    /// Not provably as new as the embedded snapshot.
    Stale(String),
    /// The model's parser refused it.
    Unparsable(String),
}

impl CopyRefusal {
    pub fn reason(&self) -> String {
        match self {
            Self::Unreadable(why) => format!("unreadable: {why}"),
            Self::Corrupt(why) => format!("corrupt: {why}"),
            Self::Unverifiable => "this build does not verify downloads".to_string(),
            Self::Unverified(why) => format!("unverified: {why}"),
            Self::Stale(why) => format!("stale: {why}"),
            Self::Unparsable(why) => format!("unparsable: {why}"),
        }
    }
}

/// The record kept for one model. Every field is required: a record is
/// written whole by this crate, and one missing a field is not a record.
/// What is read: `format`, `file_name` and `branch` (compared, nothing
/// else), and the signed parts (`model`, `manifest`, `manifest_signature`).
/// `signature`, `embedded_sha256` and `stored_at` are diagnostics, never
/// read.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct CopyRecord {
    pub format: u32,
    pub file_name: String,
    pub branch: String,
    /// The published `.sig` the version was downloaded under. Diagnostic:
    /// the model's token is its own signed `signature` field.
    pub signature: String,
    /// SHA-256 of the embedded snapshot of the build that kept it.
    /// Diagnostic.
    pub embedded_sha256: String,
    /// Unix seconds.
    pub stored_at: u64,
    pub model: String,
    pub manifest: String,
    pub manifest_signature: String,
}

/// A copy that passed every check but the parser.
#[derive(Debug, Clone)]
pub(crate) struct CheckedCopy {
    pub model: String,
    pub sequence: u64,
}

/// What the embedded snapshot a copy is compared with gives.
#[derive(Debug, Clone)]
pub(crate) struct EmbeddedVersion {
    pub sha256: String,
    pub date: Option<NaiveDate>,
}

impl EmbeddedVersion {
    /// A model too large to be kept never compares a copy: its date is not
    /// read (the read parses the whole text).
    pub fn of(text: &str) -> Self {
        Self {
            sha256: sha256_hex(text.as_bytes()),
            date: if text.len() <= MAX_COPY_MODEL_BYTES {
                model_date(text)
            } else {
                None
            },
        }
    }
}

/// The `date` a published model carries ("November 14th 2026": the day its
/// content last changed), when it carries one that parses.
pub(crate) fn model_date(text: &str) -> Option<NaiveDate> {
    #[derive(Deserialize)]
    struct DateHeader {
        date: Option<String>,
    }
    serde_json::from_str::<DateHeader>(text)
        .ok()?
        .date
        .as_deref()
        .and_then(crate::parse_model_date)
}

/// Whether a copy is provably not older than the embedded snapshot.
///
/// By the `date` both carry, which the publisher sets to the day the content
/// changed and which the signed hash covers: a later day is a later
/// publication; the same day is one only when the bytes are the embedded
/// ones (two versions published the same day cannot be ordered, so the copy
/// is not taken and the model waits for its refresh). Without a date on
/// either side nothing orders them, and nothing the record says of itself
/// is authenticated: the copy is refused, the model starts from its
/// embedded data and its refresh brings the published one.
pub(crate) fn copy_is_not_older(
    embedded: &EmbeddedVersion,
    copy_sha256: &str,
    copy_date: Option<NaiveDate>,
) -> Result<(), String> {
    match (embedded.date, copy_date) {
        (Some(embedded_date), Some(copy_date)) => {
            if copy_date > embedded_date {
                Ok(())
            } else if copy_date == embedded_date && copy_sha256 == embedded.sha256 {
                Ok(())
            } else {
                Err(format!(
                    "dated {copy_date}, not later than the embedded snapshot's {embedded_date}"
                ))
            }
        }
        (None, _) => Err("the embedded snapshot carries no date to order a copy by".to_string()),
        (Some(_), None) => Err("the copy carries no date".to_string()),
    }
}

/// Read the record kept for `file_name`. `Ok(None)` when there is none.
pub(crate) fn read_record(
    store: &VerifiedCopyStore,
    file_name: &str,
) -> Result<Option<CopyRecord>, CopyRefusal> {
    let Some(bytes) = read_file_itself(&store.path_for(file_name))? else {
        return Ok(None);
    };
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|e| CopyRefusal::Corrupt(e.to_string()))
}

/// The bytes of the regular file at `path`, from one open of the file
/// itself: a link, a junction or anything but a regular file there is
/// refused, also one put in its place between the look and the open (the
/// open does not follow a link, the type is read from the open handle), and
/// a FIFO does not block the start (the open does not wait). Read once, at
/// most one byte past the record's bound. `Ok(None)` when nothing is there.
fn read_file_itself(path: &Path) -> Result<Option<Vec<u8>>, CopyRefusal> {
    use std::io::Read;
    match std::fs::symlink_metadata(path) {
        Ok(meta) if !meta.file_type().is_file() => {
            return Err(CopyRefusal::Corrupt("not a regular file".to_string()))
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(CopyRefusal::Unreadable(e.to_string())),
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // Open a reparse point as itself (`FILE_FLAG_OPEN_REPARSE_POINT`).
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = match options.open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) if opened_a_link(&e) => {
            return Err(CopyRefusal::Corrupt("not a regular file".to_string()))
        }
        Err(e) => return Err(CopyRefusal::Unreadable(e.to_string())),
    };
    let meta = file
        .metadata()
        .map_err(|e| CopyRefusal::Unreadable(e.to_string()))?;
    if !meta.file_type().is_file() || is_reparse_point(&meta) {
        return Err(CopyRefusal::Corrupt("not a regular file".to_string()));
    }
    if meta.len() > MAX_RECORD_BYTES {
        return Err(CopyRefusal::Corrupt(format!(
            "{} bytes, more than a record holds",
            meta.len()
        )));
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.take(MAX_RECORD_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| CopyRefusal::Unreadable(e.to_string()))?;
    if bytes.len() as u64 > MAX_RECORD_BYTES {
        return Err(CopyRefusal::Corrupt("more than a record holds".to_string()));
    }
    Ok(Some(bytes))
}

/// The open refused the path because it is a link (`O_NOFOLLOW`).
fn opened_a_link(e: &std::io::Error) -> bool {
    #[cfg(unix)]
    {
        e.raw_os_error() == Some(libc::ELOOP)
    }
    #[cfg(not(unix))]
    {
        let _ = e;
        false
    }
}

/// A reparse point (a link, a junction) opened as itself.
fn is_reparse_point(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        // `FILE_ATTRIBUTE_REPARSE_POINT`.
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
        meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    {
        let _ = meta;
        false
    }
}

/// Every check of a kept copy but the parser's (see the module docs).
pub(crate) fn check_record(
    record: CopyRecord,
    file_name: &str,
    store: &VerifiedCopyStore,
    embedded: &EmbeddedVersion,
    authenticator: Option<&ModelAuthenticator>,
) -> Result<CheckedCopy, CopyRefusal> {
    if record.format != COPY_FORMAT {
        return Err(CopyRefusal::Corrupt(format!(
            "format {} where {COPY_FORMAT} is read",
            record.format
        )));
    }
    if record.file_name != file_name {
        return Err(CopyRefusal::Corrupt(format!(
            "a record of {}",
            record.file_name
        )));
    }
    if record.branch != store.branch() {
        return Err(CopyRefusal::Corrupt(format!(
            "downloaded from branch {} where {} is kept",
            record.branch,
            store.branch()
        )));
    }
    let Some(authenticator) = authenticator else {
        return Err(CopyRefusal::Unverifiable);
    };
    let verified = authenticator
        .verify_stored_file(
            store.branch(),
            file_name,
            record.model.as_bytes(),
            record.manifest.as_bytes(),
            record.manifest_signature.as_bytes(),
        )
        .map_err(|e| CopyRefusal::Unverified(format!("{e:#}")))?;
    let copy_sha256 = sha256_hex(record.model.as_bytes());
    copy_is_not_older(embedded, &copy_sha256, model_date(&record.model))
        .map_err(CopyRefusal::Stale)?;
    Ok(CheckedCopy {
        model: record.model,
        sequence: verified.sequence,
    })
}

/// Remove the record kept for `file_name`, if any.
pub(crate) fn remove_record(store: &VerifiedCopyStore, file_name: &str) {
    let path = store.path_for(file_name);
    match std::fs::remove_file(&path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => tracing::warn!(
            "Could not remove the kept copy of '{}' ({}): {}",
            file_name,
            path.display(),
            e
        ),
    }
}

/// The parts of a verified download a record keeps.
#[derive(Debug, Clone)]
pub(crate) struct VerifiedDownload {
    pub file_name: String,
    pub branch: String,
    pub signature: String,
    pub embedded_sha256: String,
    pub model: String,
    pub evidence: ManifestEvidence,
}

/// Why a verified download was not kept.
#[derive(Debug)]
pub(crate) enum NotKept {
    TooLarge(usize),
    NotText,
    Io(std::io::Error),
}

impl std::fmt::Display for NotKept {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLarge(len) => write!(
                f,
                "{len} bytes, more than the {MAX_COPY_MODEL_BYTES} a copy keeps"
            ),
            Self::NotText => write!(f, "the manifest or its envelope is not UTF-8"),
            Self::Io(e) => write!(f, "{e}"),
        }
    }
}

/// The store's directory, created when missing (also when it was removed
/// since the start): owner-only on Unix, each directory created.
fn create_store_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir)
    }
}

/// Keep a verified download: written to a temporary file in the store's
/// directory (created when missing, owner-only on Unix), then renamed over
/// the record, so a reader sees the old record or the new one, never part.
pub(crate) fn write_record(
    store: &VerifiedCopyStore,
    download: VerifiedDownload,
) -> Result<(), NotKept> {
    if download.model.len() > MAX_COPY_MODEL_BYTES {
        return Err(NotKept::TooLarge(download.model.len()));
    }
    let manifest = String::from_utf8(download.evidence.manifest).map_err(|_| NotKept::NotText)?;
    let manifest_signature =
        String::from_utf8(download.evidence.signature).map_err(|_| NotKept::NotText)?;
    let record = CopyRecord {
        format: COPY_FORMAT,
        file_name: download.file_name.clone(),
        branch: download.branch,
        signature: download.signature,
        embedded_sha256: download.embedded_sha256,
        stored_at: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
        model: download.model,
        manifest,
        manifest_signature,
    };
    let bytes = serde_json::to_vec(&record).map_err(|e| NotKept::Io(e.into()))?;
    let path = store.path_for(&download.file_name);
    create_store_dir(store.dir()).map_err(NotKept::Io)?;
    let tmp = path.with_extension(format!("tmp{}", std::process::id()));
    // A temporary file left by a crash (or anything else at that name) is
    // replaced; removing a link removes the link.
    let _ = std::fs::remove_file(&tmp);
    let written = (|| -> std::io::Result<()> {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp, &path)
    })();
    if let Err(e) = written {
        let _ = std::fs::remove_file(&tmp);
        return Err(NotKept::Io(e));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn date(text: &str) -> Option<NaiveDate> {
        crate::parse_model_date(text)
    }

    fn embedded(sha: &str, day: Option<&str>) -> EmbeddedVersion {
        EmbeddedVersion {
            sha256: sha.to_string(),
            date: day.and_then(date),
        }
    }

    /// A copy is taken over the embedded snapshot only when it is provably
    /// not older: a later date, or the same date with the same bytes. Without
    /// a date on either side nothing orders them: refused.
    #[test]
    fn a_copy_is_taken_only_when_provably_not_older_than_the_embedded_snapshot() {
        let e = embedded("aa", Some("November 14th 2026"));
        // Later day: taken.
        assert!(copy_is_not_older(&e, "bb", date("November 15th 2026")).is_ok());
        // Same day, same bytes: taken.
        assert!(copy_is_not_older(&e, "aa", date("November 14th 2026")).is_ok());
        // Same day, other bytes: two publications of one day cannot be
        // ordered.
        assert!(copy_is_not_older(&e, "bb", date("November 14th 2026")).is_err());
        // Earlier day: a rollback.
        assert!(copy_is_not_older(&e, "bb", date("November 13th 2026")).is_err());

        // No date on either side: refused, the same bytes included.
        let undated = embedded("aa", None);
        assert!(copy_is_not_older(&undated, "bb", date("November 15th 2026")).is_err());
        assert!(copy_is_not_older(&undated, "aa", None).is_err());
        assert!(copy_is_not_older(&e, "bb", None).is_err());
        assert!(copy_is_not_older(&e, "aa", None).is_err());
    }

    /// The record is read from the file itself: a FIFO in its place is
    /// refused at once, not read until something writes to it.
    #[cfg(unix)]
    #[test]
    fn a_fifo_in_place_of_the_record_does_not_block_the_start() {
        let dir = std::env::temp_dir().join(format!("kept-copy-fifo-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = VerifiedCopyStore::new(&dir, "main");
        let path = store.path_for("x-db.json");
        let c_path = std::ffi::CString::new(path.to_string_lossy().as_bytes()).unwrap();
        // SAFETY: a valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
        assert!(matches!(
            read_record(&store, "x-db.json"),
            Err(CopyRefusal::Corrupt(_))
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The store's directory is created owner-only, also when it was removed
    /// since the start.
    #[cfg(unix)]
    #[test]
    fn the_store_directory_is_created_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let base = std::env::temp_dir().join(format!("kept-copy-mode-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let dir = base.join("models").join("core").join("main");
        create_store_dir(&dir).unwrap();
        for created in [&dir, &dir.parent().unwrap().to_path_buf()] {
            let mode = std::fs::metadata(created).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o700, "{}", created.display());
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn the_date_is_read_from_the_model_json() {
        assert_eq!(
            model_date(r#"{"a":1,"date":"November 14th 2026","b":[1,2]}"#),
            date("November 14th 2026")
        );
        assert_eq!(model_date(r#"{"a":1}"#), None);
        assert_eq!(model_date(r#"{"date":"not a date"}"#), None);
        assert_eq!(model_date("content,signature"), None);
    }

    #[test]
    fn a_record_path_stays_in_the_store() {
        let store = VerifiedCopyStore::new("/s", "main");
        assert_eq!(
            store.path_for("consent/../x.json"),
            PathBuf::from("/s/consent_.._x.json.verified.json")
        );
        assert_eq!(
            store.path_for("cve-detection-params-db.json"),
            PathBuf::from("/s/cve-detection-params-db.json.verified.json")
        );
    }
}
