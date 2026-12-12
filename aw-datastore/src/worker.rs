use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::path::Path;
use std::thread;
use std::{
    fs::File,
    io::{BufWriter, Write},
};

use chrono::DateTime;
use chrono::Utc;

use rusqlite::Connection;
use rusqlite::DropBehavior;
use rusqlite::OpenFlags;
use rusqlite::OptionalExtension;
use rusqlite::Transaction;
use rusqlite::TransactionBehavior;

use aw_models::native_sync::{exact_timestamp_ns, SyncPublication, SyncReceipt};
use aw_models::Bucket;
use aw_models::Event;
use aw_models::TryVec;

use crate::legacy_import::{default_import_source, LegacyDatastoreImportError};
use crate::privacy_filter::PrivacyFilterEngine;
use crate::request_channel;
use crate::DatastoreError;
use crate::DatastoreInstance;
use crate::DatastoreMethod;

type RequestSender = request_channel::RequestSender<Command, Result<Response, DatastoreError>>;
type RequestReceiver = request_channel::RequestReceiver<Command, Result<Response, DatastoreError>>;

/// Longest a write stays in the open batch before it is committed, including
/// when the worker is idle.
const COMMIT_INTERVAL: std::time::Duration = std::time::Duration::from_secs(15);
const LEGACY_PENDING_KEY: &str = "legacy_import_pending";
const WINDOWS_PYTHON_RECOVERY_KEY: &str = "windows_python_recovery";

// CLOCK_BOOTTIME is monotonic and includes device suspend on Linux/Android.
// std::time::Instant uses CLOCK_MONOTONIC there, which stops during suspend.
// A request on wake therefore commits an overdue batch immediately; the
// channel timeout itself still waits in awake time when no request arrives.
#[cfg(any(target_os = "linux", target_os = "android"))]
struct CommitInstant(rustix::time::Timespec);

#[cfg(any(target_os = "linux", target_os = "android"))]
impl CommitInstant {
    fn now() -> Self {
        Self(rustix::time::clock_gettime(rustix::time::ClockId::Boottime))
    }

    fn elapsed(&self) -> std::time::Duration {
        let now = Self::now();
        (now.0 - self.0)
            .try_into()
            .expect("monotonic boot clock went backwards")
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
use std::time::Instant as CommitInstant;

/// SQLite URI for a side-effect-free open: no `-wal`/`-shm`, no locks that
/// fight a file syncer. `?`/`#`/`%` in the path are encoded so they cannot
/// be parsed as the query string.
///
/// `immutable=1` is load-bearing. It tells SQLite the file cannot change, so
/// the open never creates `-wal`/`-shm` and never takes a lock — which is
/// why a pull can read a peer file in a directory this device does not own.
/// Do not drop it to "see the WAL": that reintroduces sidecars in peers'
/// folders, and a plain `mode=ro` connection then rejects `BEGIN IMMEDIATE`.
/// See [`Datastore::open_read_only`].
///
/// The connection can live across a multi-page pull. Syncthing/Dropbox write
/// a temp file and rename, so an open handle keeps the old inode on POSIX
/// (a consistent snapshot) and blocks the rename on Windows (the syncer
/// retries). Only in-place rewriting (`rsync --inplace`, a naive `cp` over
/// the file) defeats it. Copy-then-open is the belt-and-braces option if
/// that ever bites; not needed now.
///
/// Windows path normalisation (backslash → slash, drive-letter, UNC) is
/// gated on `cfg!(windows)`, not path shape. A backslash is a legal POSIX
/// filename character; rewriting it on Linux/macOS would make the probe
/// target a different file.
fn sqlite_readonly_uri(path: &str) -> String {
    let encoded = path
        .replace('%', "%25")
        .replace('?', "%3F")
        .replace('#', "%23");
    if cfg!(windows) {
        let encoded = encoded.replace('\\', "/");
        let has_drive_letter = encoded.len() >= 2 && encoded.as_bytes().get(1) == Some(&b':');
        let is_unc = encoded.starts_with("//");
        if has_drive_letter {
            return format!("file:///{encoded}?mode=ro&immutable=1");
        }
        if is_unc {
            // SQLite UNC form is file:////server/share/file.db (four slashes).
            return format!("file://{encoded}?mode=ro&immutable=1");
        }
    }
    format!("file:{encoded}?mode=ro&immutable=1")
}

/// Read-only connection that shares the WAL with a writer in this process:
/// plain path (no `immutable`), so SQLite consults `-wal`/`-shm` and every
/// committed transaction is visible.
fn open_reader_connection(path: &str) -> rusqlite::Result<Connection> {
    Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
}

fn open_readonly_connection(path: &str) -> rusqlite::Result<Connection> {
    Connection::open_with_flags(
        sqlite_readonly_uri(path),
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
    )
}

/// `PRAGMA quick_check` on a separate read-only connection.
///
/// Returns the problems found (empty when the database is healthy). A file
/// too damaged to even prepare the statement is reported as a problem rather
/// than an error, so callers can tell "corrupt" from "could not check".
fn quick_check(path: &str) -> rusqlite::Result<Vec<String>> {
    let run = || -> rusqlite::Result<Vec<String>> {
        let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        let mut stmt = conn.prepare("PRAGMA quick_check(20)")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        rows.collect()
    };
    match run() {
        Ok(rows) if rows == ["ok"] => Ok(vec![]),
        Ok(rows) => Ok(rows),
        Err(rusqlite::Error::SqliteFailure(e, msg))
            if matches!(
                e.code,
                rusqlite::ErrorCode::DatabaseCorrupt | rusqlite::ErrorCode::NotADatabase
            ) =>
        {
            Ok(vec![msg.unwrap_or_else(|| e.to_string())])
        }
        Err(e) => Err(e),
    }
}

/// Check the database for corruption without delaying startup.
///
/// A forced kill (e.g. Windows Update rebooting the machine) can leave a
/// damaged database behind. The server then keeps running, slowly and with
/// gaps, and nothing says why (ActivityWatch/aw-server-rust#467). The check
/// reads the whole file, so it runs on its own read-only connection in the
/// background: WAL readers never block the writer.
fn spawn_integrity_check(path: String) {
    let spawned = thread::Builder::new()
        .name("aw-datastore-quick-check".to_string())
        .spawn(move || {
            let start = std::time::Instant::now();
            match quick_check(&path) {
                Ok(problems) if problems.is_empty() => info!(
                    "Database integrity check (quick_check) passed in {:.2?}",
                    start.elapsed()
                ),
                Ok(problems) => error!("Database integrity check failed ({} reported problems); stop the writer and review recovery", problems.len()),
                Err(e) => warn!("Could not run database integrity check: {:?}", e.sqlite_error_code()),
            }
        });
    if let Err(e) = spawned {
        warn!("Could not start database integrity check thread: {e}");
    }
}

/// Fold the WAL back into the main file on a clean close, so a forced kill
/// later has nothing pending to replay.
fn checkpoint_wal(conn: &Connection) {
    let result = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, i64>(1)?,
            row.get::<_, i64>(2)?,
        ))
    });
    match result {
        Ok((0, _, _)) => debug!("Checkpointed WAL on close"),
        Ok((busy, log, done)) => warn!(
            "WAL checkpoint on close incomplete (busy={busy}, log={log}, checkpointed={done})"
        ),
        Err(e) => warn!("WAL checkpoint on close failed: {e}"),
    }
}

/// Read `user_version` without mutating the file.
///
/// A `.dump`-restored database reports 0 because the pragma is not dumped, so
/// a 0 falls back to schema inference; otherwise [`Datastore::open_read_only`]
/// would skip a restored peer as unsupported (ActivityWatch/aw-server-rust#776).
fn probe_user_version(path: &str) -> Result<i32, DatastoreError> {
    let conn = open_readonly_connection(path).map_err(|e| {
        DatastoreError::InternalError(format!("read-only open failed for {path}: {e}"))
    })?;
    let version: i32 = conn
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .map_err(|e| {
            DatastoreError::InternalError(format!("user_version read failed for {path}: {e}"))
        })?;
    if version == 0 {
        Ok(crate::datastore::_infer_db_version(&conn))
    } else {
        Ok(version)
    }
}

#[derive(Clone)]
pub struct Datastore {
    requester: RequestSender,
}

impl fmt::Debug for Datastore {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "Datastore()")
    }
}

/*
 * TODO:
 * - Allow read requests to go straight through a read-only db connection instead of requesting the
 * worker thread for better performance?
 * TODO: Add an separate "Import" request which does an import with an transaction
 */

#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub enum Response {
    Export(File, Option<String>),
    ExportCsv(File),
    NativeExport(Vec<u8>),
    Empty(),
    Bucket(Bucket),
    BucketMap(HashMap<String, Bucket>),
    Event(Event),
    EventList(Vec<Event>),
    FilteredEvents(Vec<Option<Event>>),
    Count(i64),
    KeyValue(String),
    KeyValues(HashMap<String, String>),
    DurableReceipt(DurableReceipt),
    DurableSettingReceipt(DurableSettingReceipt),
    DurableImportReceipt(DurableImportReceipt),
    SyncReceipt(SyncReceipt),
}

/// Результат одной атомарно зафиксированной v1-операции. Идентификаторы
/// представлены строками, чтобы сохранять точность в JavaScript.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct DurableReceipt {
    pub request_id: String,
    pub accepted: usize,
    pub event_ids: Vec<String>,
}

/// Подтверждение изменения настройки. Значение не дублируется в ledger.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct DurableSettingReceipt {
    pub request_id: String,
    pub key: String,
    pub exists: bool,
}

#[derive(Debug)]
pub enum DurableMutation {
    Events(Vec<Event>),
    Heartbeat(Event, f64),
    CreateBucket {
        client: String,
        bucket_type: String,
        data: serde_json::Map<String, serde_json::Value>,
    },
    UpdateBucket {
        client: String,
        bucket_type: String,
        data: serde_json::Map<String, serde_json::Value>,
    },
    DeleteBucket,
    UpdateEvent(Event),
    DeleteEvents(Vec<i64>),
    CompareAndUpdateEvent {
        event: Event,
        expected_event: Event,
    },
    CompareAndDeleteEvent {
        event_id: i64,
        expected_event: Event,
    },
}

/// Неизменяемые проверки durable_write и durable_import внутри writer.
/// Обработчики работают только с переданными данными, без вызова очереди.
#[derive(Clone, Copy)]
pub struct DurablePolicy {
    pub check_mutation: fn(Option<&Bucket>, &DurableMutation) -> Result<(), DatastoreError>,
    pub check_batch: fn(&Bucket, &[Event]) -> Result<(), DatastoreError>,
}

/// Strict import input: unlike legacy TryVec, no invalid event is discarded.
#[derive(Debug)]
pub struct DurableImportBucket {
    pub bucket: Bucket,
    pub events: Vec<Event>,
}

// Даже после импорта с явными ID оставляем SQLite запас для автоматической
// нумерации (более 34 лет при 1000 событий в секунду).
pub(crate) const MAX_IMPORT_EVENT_ID: i64 = i64::MAX - (1 << 40);

// После замены полей событие должно по-прежнему помещаться в native-ответ.
pub(crate) const MAX_NATIVE_EVENT_DATA: usize = (512 - 16) * 1024;

fn check_import_size(event: &Event, capacity: usize) -> Result<(), DatastoreError> {
    let size = serde_json::to_vec(&event.data)
        .map_err(|_| DatastoreError::InvalidEvent("invalid import event".into()))?
        .len();
    if size > capacity {
        return Err(DatastoreError::InvalidEvent(
            "archive metadata limit".into(),
        ));
    }
    if size > MAX_NATIVE_EVENT_DATA {
        return Err(DatastoreError::InvalidEvent(
            "filtered event exceeds limits".into(),
        ));
    }
    Ok(())
}

impl DurableImportBucket {
    /// Validate the typed native import contract for both HTTP and Rust callers.
    pub fn validate(&self) -> Result<(), DatastoreError> {
        let bucket = &self.bucket;
        if !valid_native_key(&bucket.id, 512)
            || !valid_native_key(&bucket.client, 128)
            || !valid_native_key(&bucket._type, 128)
            || bucket.hostname.is_empty()
            || bucket.hostname.len() > 512
            || bucket.hostname.chars().any(char::is_control)
            || bucket.bid.is_some()
            || bucket.events.is_some()
            || bucket.last_updated.is_some()
        {
            return Err(DatastoreError::InvalidEvent("invalid import bucket".into()));
        }
        let mut start = None;
        let mut end = None;
        for event in &self.events {
            if event
                .id
                .is_some_and(|id| !(1..=MAX_IMPORT_EVENT_ID).contains(&id))
            {
                return Err(DatastoreError::InvalidEvent("invalid import event".into()));
            }
            let event_end = native_event_end(event)
                .ok_or_else(|| DatastoreError::InvalidEvent("invalid import event".into()))?;
            start = Some(start.map_or(event.timestamp, |previous: DateTime<Utc>| {
                previous.min(event.timestamp)
            }));
            end = Some(end.map_or(event_end, |previous: DateTime<Utc>| previous.max(event_end)));
        }
        if bucket.metadata.start.is_some() && bucket.metadata.start != start
            || bucket.metadata.end.is_some() && bucket.metadata.end != end
        {
            return Err(DatastoreError::InvalidEvent(
                "invalid import bucket bounds".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct DurableImportReceipt {
    pub request_id: String,
    pub event_ids: BTreeMap<String, Vec<String>>,
}

#[path = "archive_import.rs"]
mod archive_import;

pub struct ArchiveParts(
    Box<dyn Iterator<Item = Result<DurableImportBucket, DatastoreError>> + Send>,
);

impl fmt::Debug for ArchiveParts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ArchiveParts")
    }
}

#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub enum Command {
    ImportArchive(String, (usize, usize), ArchiveParts),
    Export(Option<String>, File),
    NativeExport(Option<String>),
    NativeExportCsv(
        String,
        Option<DateTime<Utc>>,
        Option<DateTime<Utc>>,
        Option<u64>,
    ),
    ExportCsv(
        String,
        Option<DateTime<Utc>>,
        Option<DateTime<Utc>>,
        Option<u64>,
        File,
    ),
    CreateBucket(Bucket),
    DeleteBucket(String),
    GetBucket(String),
    GetBuckets(),
    InsertEvents(String, Vec<Event>),
    FilterEvents(String, Vec<Event>),
    Heartbeat(String, Event, f64),
    InitializeDurable(),
    DurableWrite(String, String, String, DurableMutation),
    GetDurableReceipt(String, String),
    DurableImport(String, String, Vec<DurableImportBucket>),
    DurableSyncPublication(SyncPublication),
    GetDurableImportReceipt(String),
    DurableSettingWrite(String, String, String, Option<String>),
    GetDurableSettingReceipt(String, String),
    GetM6PrivacySnapshot(),
    GetEvent(String, i64),
    GetEvents(
        String,
        Option<DateTime<Utc>>,
        Option<DateTime<Utc>>,
        Option<u64>,
        bool,
    ),
    GetEventPage(
        String,
        Option<DateTime<Utc>>,
        Option<DateTime<Utc>>,
        u64,
        Option<crate::EventCursor>,
    ),
    GetEventCount(String, Option<DateTime<Utc>>, Option<DateTime<Utc>>),
    DeleteEventsById(String, Vec<i64>),
    ForceCommit(),
    GetKeyValues(String),
    GetNativeSettings(),
    GetKeyValue(String),
    SetKeyValue(String, String),
    SetKeyValueAndCommit(String, String),
    SetJsonFieldAndCommit(String, String, serde_json::Value),
    DeleteKeyValue(String),
    RefreshPrivacyFilter(),
    ReloadBuckets(),
    RenameBucket(String, String),
    MigrateHostname(String),
    MigrateTestBucketNames(),
    Close(),
}

impl Command {
    /// The bucket a read command targets, for a reader's cache-miss retry.
    fn read_bucket_id(&self) -> Option<&str> {
        match self {
            Command::GetBucket(id)
            | Command::GetEvent(id, _)
            | Command::GetEvents(id, ..)
            | Command::GetEventPage(id, ..)
            | Command::GetEventCount(id, ..) => Some(id),
            _ => None,
        }
    }
}

/// Key the webui writes via POST /0/settings/privacy_filters.
/// The worker's in-memory PrivacyFilterEngine is the only thing that actually
/// filters inserts/heartbeats, so every write/delete of this key (and startup)
/// must reload the engine. RefreshPrivacyFilter exists for explicit reloads.
const PRIVACY_FILTERS_KEY: &str = "settings.privacy_filters";
const M6_PRIVACY_KEY: &str = "settings.m6.privacy";
const MAX_M6_PRIVACY_BYTES: usize = 256 * 1024;

#[derive(serde::Deserialize, serde::Serialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum M6PrivacyAction {
    Drop,
    Redact,
}

#[derive(serde::Deserialize, serde::Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct M6PrivacyRule {
    enabled: bool,
    action: M6PrivacyAction,
    pattern: String,
    field: String,
    #[serde(
        default,
        deserialize_with = "m6_privacy_present",
        skip_serializing_if = "Option::is_none"
    )]
    bucket_prefix: Option<String>,
    #[serde(
        default,
        deserialize_with = "m6_privacy_present",
        skip_serializing_if = "Option::is_none"
    )]
    replacement: Option<String>,
}

fn m6_privacy_present<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    <String as serde::Deserialize<'de>>::deserialize(deserializer).map(Some)
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct M6PrivacySetting {
    revision: String,
    value: Vec<M6PrivacyRule>,
}

fn _unwrap_empty_response(response: Response) -> Result<(), DatastoreError> {
    match response {
        Response::Empty() => Ok(()),
        _ => panic!("Invalid response"),
    }
}

/// Controls whether/how `Datastore::new*` attempts a legacy (Python
/// aw-server) database import on startup. See `ensure_legacy_import` for the
/// semantics of `force` and `db_path_override`.
#[derive(Clone, Debug, Default)]
pub struct LegacyImportOptions {
    /// Whether a legacy import should be attempted at all.
    pub enabled: bool,
    /// Run the import even if the datastore was not freshly created.
    /// Corresponds to `aw-server --import-legacy`.
    pub force: bool,
    /// Override the default `peewee-sqlite.v2.db` lookup path.
    /// Corresponds to `aw-server --legacy-dbpath <PATH>`.
    pub db_path_override: Option<String>,
}

impl LegacyImportOptions {
    fn absolute_source(&self) -> Result<Option<String>, DatastoreError> {
        self.db_path_override
            .as_deref()
            .map(|path| {
                std::path::absolute(path)
                    .ok()
                    .and_then(|path| path.into_os_string().into_string().ok())
                    .ok_or_else(|| {
                        DatastoreError::InternalError("Invalid legacy source path".into())
                    })
            })
            .transpose()
    }

    fn initial_marker(
        &self,
        discover_default: impl FnOnce() -> Result<Option<String>, LegacyDatastoreImportError>,
    ) -> Result<String, LegacyDatastoreImportError> {
        if let Some(path) = self.db_path_override.as_deref() {
            return Ok(format!("explicit:{path}"));
        }
        Ok(match discover_default()? {
            Some(path) => format!("default:{path}"),
            None => "done".to_owned(),
        })
    }

    fn pending_source(&self, marker: &str, confirmed_absolute: bool) -> Option<String> {
        if !self.enabled {
            return None;
        }
        match self.db_path_override.as_deref() {
            // Старый маркер не содержит пути. Для него требуется явно
            // проверенный оператором источник вместо автоматического поиска.
            Some(path) => {
                let saved = marker.strip_prefix("explicit:");
                let verified_legacy = confirmed_absolute
                    && (marker == "default"
                        || saved.is_some_and(|saved| matches_relative_source(path, saved)));
                (saved == Some(path) || verified_legacy).then(|| path.to_owned())
            }
            None => marker
                .strip_prefix("default:")
                .filter(|path| Path::new(path).is_absolute())
                .map(str::to_owned),
        }
    }
}

fn matches_relative_source(absolute: &str, saved: &str) -> bool {
    let saved = Path::new(saved);
    !saved.as_os_str().is_empty() && !saved.is_absolute() && Path::new(absolute).ends_with(saved)
}

#[test]
fn first_start_without_legacy_source_records_completion() {
    let options = LegacyImportOptions {
        enabled: true,
        ..Default::default()
    };
    let marker = options.initial_marker(|| Ok(None)).unwrap();
    assert_eq!(marker, "done");
    assert_eq!(options.pending_source(&marker, false), None);
}

#[test]
fn legacy_marker_without_source_requires_explicit_path() {
    let mut options = LegacyImportOptions {
        enabled: true,
        ..Default::default()
    };
    assert_eq!(options.pending_source("default", false), None);
    let relative = "verified.sqlite".to_owned();
    options.db_path_override = Some(relative);
    let absolute = options.absolute_source().unwrap().unwrap();
    assert!(Path::new(&absolute).is_absolute());
    options.db_path_override = Some(absolute.clone());
    assert_eq!(options.pending_source("default", false), None);
    assert_eq!(
        options.pending_source("explicit:verified.sqlite", false),
        None
    );
    assert_eq!(
        options.pending_source("default", true).as_deref(),
        Some(absolute.as_str())
    );
    assert_eq!(
        options.pending_source("explicit:verified.sqlite", true),
        Some(absolute)
    );
}

struct DatastoreWorker {
    responder: RequestReceiver,
    durable_policy: Option<DurablePolicy>,
    legacy_import_opts: LegacyImportOptions,
    quit: bool,
    uncommitted_events: usize,
    commit: bool,
    rollback: bool,
    last_heartbeat: HashMap<String, Option<Event>>,
    privacy_engine: PrivacyFilterEngine,
    privacy_integrity_failed: bool,
    read_only: bool,
    /// `FileReader`: a bucket missing from the cache may have been created by
    /// the writer since we loaded it, so reload once before failing.
    reader: bool,
    reader_metadata_version: Option<i64>,
}

impl DatastoreWorker {
    pub fn new(responder: RequestReceiver, legacy_import_opts: LegacyImportOptions) -> Self {
        DatastoreWorker {
            responder,
            durable_policy: None,
            legacy_import_opts,
            quit: false,
            uncommitted_events: 0,
            commit: false,
            rollback: false,
            last_heartbeat: HashMap::new(),
            privacy_engine: PrivacyFilterEngine::new(vec![]),
            privacy_integrity_failed: false,
            read_only: false,
            reader: false,
            reader_metadata_version: None,
        }
    }

    /// При повреждении сохранённой политики блокируем поступающие события.
    /// Отсутствие обеих настроек допустимо для нового профиля.
    fn reload_privacy_engine(&mut self, ds: &DatastoreInstance, conn: &Connection) {
        let result = Self::privacy_values(ds, conn).and_then(|(managed, effective)| {
            if managed.is_some() {
                Self::m6_privacy_snapshot(managed.as_deref(), effective.as_deref())
                    .map(|(_, _, engine)| engine)
            } else if let Some(raw) = effective {
                PrivacyFilterEngine::from_json(&raw).map_err(|_| Self::privacy_integrity_error())
            } else {
                Ok(PrivacyFilterEngine::new(vec![]))
            }
        });
        match result {
            Ok(engine) => self.activate_privacy_engine(engine),
            Err(_) => {
                warn!("Privacy policy unavailable; incoming events will be dropped");
                self.fail_closed_privacy();
            }
        }
    }

    fn activate_privacy_engine(&mut self, engine: PrivacyFilterEngine) {
        self.privacy_engine = engine;
        self.privacy_integrity_failed = false;
        self.last_heartbeat.clear();
    }

    fn fail_closed_privacy(&mut self) {
        self.privacy_engine = Self::closed_privacy_engine();
        self.privacy_integrity_failed = true;
        self.last_heartbeat.clear();
        // Не допускаем последующих команд в этой транзакции после потери
        // целостности; latch сохраняется даже при ошибке outer commit.
        self.commit = true;
    }

    fn closed_privacy_engine() -> PrivacyFilterEngine {
        // Внутренний аварийный drop-all: правило без field сопоставляется
        // с каждым событием. Никогда не сериализуем его в настройки пользователя.
        serde_json::from_str(r#"{"rules":[{"enabled":true,"action":"drop","pattern":".*"}]}"#)
            .expect("fixed internal fail-closed privacy engine")
    }

    fn privacy_integrity_error() -> DatastoreError {
        DatastoreError::InternalError("Privacy policy integrity check failed".into())
    }

    fn invalid_privacy_rule() -> DatastoreError {
        DatastoreError::InvalidEvent("invalid privacy policy".into())
    }

    fn privacy_values(
        ds: &DatastoreInstance,
        conn: &Connection,
    ) -> Result<(Option<String>, Option<String>), DatastoreError> {
        let read = |key| match ds.get_key_value(conn, key) {
            Ok(raw) => Ok(Some(raw)),
            Err(DatastoreError::NoSuchKey(_)) => Ok(None),
            Err(_) => Err(Self::privacy_integrity_error()),
        };
        let managed = read(M6_PRIVACY_KEY)?;
        let effective = read(PRIVACY_FILTERS_KEY)?;
        let has_ledger: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='aw_v1_setting_receipts')",
            [], |row| row.get(0),
        ).map_err(|_| Self::privacy_integrity_error())?;
        let receipt_count: u64 = if has_ledger {
            conn.query_row(
                "SELECT COUNT(*) FROM aw_v1_setting_receipts WHERE key=?1",
                [M6_PRIVACY_KEY],
                |row| row.get(0),
            )
            .map_err(|_| Self::privacy_integrity_error())?
        } else {
            0
        };
        // Каждая новая ревизия имеет ровно один durable receipt. Повтор
        // запроса не увеличивает ни счётчик, ни revision.
        if let Some(raw) = managed.as_deref() {
            if raw.len() > MAX_M6_PRIVACY_BYTES {
                return Err(Self::privacy_integrity_error());
            }
            let setting: M6PrivacySetting =
                serde_json::from_str(raw).map_err(|_| Self::privacy_integrity_error())?;
            if receipt_count == 0 || setting.revision != receipt_count.to_string() {
                return Err(Self::privacy_integrity_error());
            }
        } else if receipt_count != 0 {
            return Err(Self::privacy_integrity_error());
        }
        Ok((managed, effective))
    }

    fn build_m6_privacy_engine(
        rules: &[M6PrivacyRule],
    ) -> Result<PrivacyFilterEngine, DatastoreError> {
        let bounded = |text: &str, max| {
            text.encode_utf16().count() <= max && !text.chars().any(char::is_control)
        };
        let segment = |text: &str| {
            !text.is_empty()
                && text
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        };
        if rules.len() > 100 {
            return Err(Self::invalid_privacy_rule());
        }
        for rule in rules {
            if rule.pattern.trim().is_empty()
                || !bounded(&rule.pattern, 500)
                || !bounded(&rule.field, 200)
                || rule.field.split('.').count() > 8
                || !rule.field.split('.').all(segment)
                || rule.bucket_prefix.as_deref().is_some_and(|prefix| {
                    prefix.is_empty()
                        || !bounded(prefix, 256)
                        || !prefix
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
                })
                || rule
                    .replacement
                    .as_deref()
                    .is_some_and(|replacement| !bounded(replacement, 500))
                || (rule.action == M6PrivacyAction::Redact
                    && rule.replacement.as_deref().is_none_or(str::is_empty))
                || regex::RegexBuilder::new(&rule.pattern)
                    .size_limit(256 * 1024)
                    .build()
                    .is_err()
            {
                return Err(Self::invalid_privacy_rule());
            }
        }
        let raw = serde_json::to_string(rules).map_err(|_| Self::invalid_privacy_rule())?;
        if raw.len() > MAX_M6_PRIVACY_BYTES {
            return Err(Self::invalid_privacy_rule());
        }
        // Не возвращаем ошибки regex/serde с содержимым пользовательского правила.
        PrivacyFilterEngine::from_json(&raw).map_err(|_| Self::invalid_privacy_rule())
    }

    fn parse_m6_privacy(
        raw: &str,
    ) -> Result<(u64, Vec<M6PrivacyRule>, PrivacyFilterEngine), DatastoreError> {
        if raw.len() > MAX_M6_PRIVACY_BYTES {
            return Err(Self::invalid_privacy_rule());
        }
        let setting: M6PrivacySetting =
            serde_json::from_str(raw).map_err(|_| Self::invalid_privacy_rule())?;
        let revision = setting
            .revision
            .parse::<u64>()
            .ok()
            .filter(|n| *n > 0 && n.to_string() == setting.revision)
            .ok_or_else(Self::invalid_privacy_rule)?;
        let engine = Self::build_m6_privacy_engine(&setting.value)?;
        Ok((revision, setting.value, engine))
    }

    fn m6_privacy_snapshot(
        managed: Option<&str>,
        effective: Option<&str>,
    ) -> Result<(u64, Vec<M6PrivacyRule>, PrivacyFilterEngine), DatastoreError> {
        let corrupt = Self::privacy_integrity_error;
        if let Some(managed) = managed {
            let (revision, rules, engine) =
                Self::parse_m6_privacy(managed).map_err(|_| corrupt())?;
            let effective = effective
                .filter(|raw| raw.len() <= MAX_M6_PRIVACY_BYTES)
                .ok_or_else(corrupt)?;
            let effective: Vec<M6PrivacyRule> =
                serde_json::from_str(effective).map_err(|_| corrupt())?;
            if rules != effective {
                return Err(corrupt());
            }
            return Ok((revision, rules, engine));
        }
        // Не принимаем неизвестную legacy-политику за пустую M6-ревизию:
        // её замена требует отдельной миграции с сохранением прежних правил.
        if let Some(effective) = effective {
            if effective.len() > MAX_M6_PRIVACY_BYTES
                || !serde_json::from_str::<Vec<M6PrivacyRule>>(effective)
                    .is_ok_and(|rules| rules.is_empty())
            {
                return Err(corrupt());
            }
        }
        Ok((0, vec![], PrivacyFilterEngine::new(vec![])))
    }

    fn current_m6_privacy(
        &mut self,
        ds: &DatastoreInstance,
        conn: &Connection,
    ) -> Result<(u64, Vec<M6PrivacyRule>), DatastoreError> {
        let result = Self::privacy_values(ds, conn);
        let (managed, effective) = match result {
            Ok(pair) => pair,
            Err(error) => {
                self.fail_closed_privacy();
                return Err(error);
            }
        };
        let (revision, rules, expected) =
            match Self::m6_privacy_snapshot(managed.as_deref(), effective.as_deref()) {
                Ok(snapshot) => snapshot,
                Err(error) => {
                    // Валидная unmanaged legacy-политика остаётся действующей;
                    // M6 её не перезаписывает. Повреждённую политику блокируем.
                    if managed.is_some()
                        || effective
                            .as_deref()
                            .is_none_or(|raw| PrivacyFilterEngine::from_json(raw).is_err())
                    {
                        self.fail_closed_privacy();
                    }
                    return Err(error);
                }
            };
        let effective_matches = match (self.privacy_engine.to_json(), expected.to_json()) {
            (Ok(actual), Ok(expected)) => actual == expected,
            _ => false,
        };
        if !effective_matches {
            self.fail_closed_privacy();
            return Err(Self::privacy_integrity_error());
        }
        Ok((revision, rules))
    }

    fn guard_legacy_privacy_write(
        &mut self,
        ds: &DatastoreInstance,
        conn: &Connection,
        key: &str,
    ) -> Result<(), DatastoreError> {
        if crate::sync_replica::is_internal_key(key) {
            return Err(crate::sync_replica::conflict());
        }
        if key == M6_PRIVACY_KEY {
            return Err(Self::invalid_privacy_rule());
        }
        if key == PRIVACY_FILTERS_KEY {
            match Self::privacy_values(ds, conn) {
                Ok((Some(_), _)) => return Err(Self::invalid_privacy_rule()),
                Ok((None, _)) => (),
                Err(error) => {
                    self.fail_closed_privacy();
                    return Err(error);
                }
            }
        }
        Ok(())
    }

    fn windows_recovery_source(
        &self,
        ds: &DatastoreInstance,
        conn: &Transaction<'_>,
        first_import_source: Option<&str>,
        confirmed_absolute: bool,
    ) -> Result<(bool, Option<String>), DatastoreError> {
        let value = match ds.get_key_value(conn, WINDOWS_PYTHON_RECOVERY_KEY) {
            Ok(value) if value == "done" => return Ok((false, None)),
            Ok(value) => value,
            Err(DatastoreError::NoSuchKey(_)) => return Ok((false, None)),
            Err(err) => return Err(err),
        };
        let override_source = self.legacy_import_opts.db_path_override.as_deref();
        let requested = first_import_source.or(override_source);
        if !self.legacy_import_opts.enabled {
            return if value == "pending" {
                Ok((true, None))
            } else {
                Err(DatastoreError::InternalError(
                    "Pending Windows recovery is required before writes".into(),
                ))
            };
        }
        if value == "pending" {
            let source = if let Some(path) = requested {
                Some(path.to_owned())
            } else {
                default_import_source().map_err(|_| {
                    DatastoreError::InternalError("Unable to select Windows recovery source".into())
                })?
            };
            // Если Python-БД не обнаружена, старый Rust-профиль остаётся
            // доступен, а поиск можно повторить после появления источника.
            if let Some(path) = source.as_deref() {
                ds.insert_key_value(
                    conn,
                    WINDOWS_PYTHON_RECOVERY_KEY,
                    &format!("pending:{path}"),
                )?;
            }
            return Ok((true, source));
        }
        match value.strip_prefix("pending:") {
            Some(path)
                if Path::new(path).is_absolute()
                    && requested.is_none_or(|source| source == path) =>
            {
                Ok((true, Some(path.to_owned())))
            }
            Some(old)
                if confirmed_absolute
                    && requested.is_some_and(|path| matches_relative_source(path, old)) =>
            {
                let path = requested.unwrap();
                ds.insert_key_value(
                    conn,
                    WINDOWS_PYTHON_RECOVERY_KEY,
                    &format!("pending:{path}"),
                )?;
                Ok((true, Some(path.to_owned())))
            }
            _ => Err(DatastoreError::InternalError(
                "Windows recovery requires the original source configuration".into(),
            )),
        }
    }

    fn work_loop(&mut self, method: DatastoreMethod) {
        let read_only = matches!(
            &method,
            DatastoreMethod::FileReadOnly(_) | DatastoreMethod::FileReader(_)
        );
        self.reader = matches!(&method, DatastoreMethod::FileReader(_));
        self.read_only = read_only;

        let confirmed_absolute = self
            .legacy_import_opts
            .db_path_override
            .as_deref()
            .is_some_and(|path| Path::new(path).is_absolute());
        if !read_only && self.legacy_import_opts.enabled {
            match self.legacy_import_opts.absolute_source() {
                Ok(source) => self.legacy_import_opts.db_path_override = source,
                Err(_) => {
                    error!("Unable to resolve absolute legacy source path");
                    return;
                }
            }
        }

        // Open SQLite connection
        let mut conn = match &method {
            DatastoreMethod::Memory() => {
                Connection::open_in_memory().expect("Failed to create in-memory datastore")
            }
            DatastoreMethod::File(path) => {
                Connection::open(path).expect("Failed to create datastore")
            }
            DatastoreMethod::FileReadOnly(path) => {
                open_readonly_connection(path).expect("Failed to open datastore read-only")
            }
            DatastoreMethod::FileReader(path) => {
                open_reader_connection(path).expect("Failed to open datastore reader")
            }
            #[cfg(any(feature = "encryption", feature = "encryption-vendored"))]
            DatastoreMethod::FileEncrypted(path, key) => {
                let conn = Connection::open(path).expect("Failed to create encrypted datastore");
                conn.pragma_update(None, "key", key.as_str())
                    .expect("Failed to set SQLCipher encryption key");
                // PRAGMA key always succeeds even with a wrong passphrase; the
                // first real SQL query is what fails. Read user_version immediately
                // to surface an incorrect key as a clear error rather than an
                // opaque panic later.
                conn.pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
                    .expect("Failed to open encrypted database: wrong passphrase or not an encrypted database");
                info!("Opened encrypted database at {}", path);
                conn
            }
        };

        // Set busy timeout to handle concurrent access on systems with strict file locking (e.g., Windows)
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .expect("Failed to set busy timeout");

        // WAL / synchronous=FULL are writes. Skip them on a peer file: a pull
        // must not create `-wal`/`-shm` in a directory this device does not
        // own (ActivityWatch/aw-server-rust#693). In-memory databases ignore
        // the request (journal_mode stays "memory").
        if !read_only {
            let journal_mode: String = conn
                .pragma_update_and_check(None, "journal_mode", "WAL", |row| row.get(0))
                .expect("Failed to query journal_mode");
            if !matches!(&method, DatastoreMethod::Memory()) && journal_mode != "wal" {
                warn!("Failed to enable WAL (journal_mode={journal_mode}), continuing without it");
            }
            conn.pragma_update(None, "synchronous", "FULL")
                .expect("Failed to set synchronous=FULL");
        }

        // After the WAL switch: that needs an exclusive lock a concurrent
        // reader would hold up. Encrypted files would need the key; skipped.
        if let DatastoreMethod::File(path) = &method {
            spawn_integrity_check(path.clone());
        }

        // Схема, выбранный источник или факт его отсутствия фиксируются
        // атомарно. После сбоя повтор не выбирает другую БД.
        let mut ds = if !read_only && self.legacy_import_opts.enabled {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .unwrap();
            let ds = DatastoreInstance::new(&tx, true).unwrap();
            if ds.is_first_init() {
                let marker = match self
                    .legacy_import_opts
                    .initial_marker(default_import_source)
                {
                    Ok(marker) => marker,
                    Err(err) => {
                        error!("Unable to select initial legacy import source: {err:?}");
                        return;
                    }
                };
                ds.insert_key_value(&tx, LEGACY_PENDING_KEY, &marker)
                    .unwrap();
            }
            tx.commit().unwrap();
            ds
        } else {
            DatastoreInstance::new(&conn, !read_only).unwrap()
        };
        let (pending_source, python_recovery_pending, recovery_source) = if read_only {
            (None, false, None)
        } else {
            let marker_tx = match conn.transaction_with_behavior(TransactionBehavior::Immediate) {
                Ok(tx) => tx,
                Err(_) => {
                    error!("Unable to lock legacy recovery state");
                    return;
                }
            };
            let pending = match ds.get_key_value(&marker_tx, LEGACY_PENDING_KEY) {
                Ok(value) if value == "done" => None,
                Ok(value) => {
                    let Some(source) = self
                        .legacy_import_opts
                        .pending_source(&value, confirmed_absolute)
                    else {
                        if value == "default" {
                            error!(
                                "Pending legacy import predates source tracking; verify the original database and specify it using --import-legacy --legacy-dbpath"
                            );
                        } else {
                            error!(
                                "Pending legacy import requires the original source configuration"
                            );
                        }
                        return;
                    };
                    if value == "default"
                        || value
                            .strip_prefix("explicit:")
                            .is_some_and(|path| !Path::new(path).is_absolute())
                    {
                        if ds
                            .insert_key_value(
                                &marker_tx,
                                LEGACY_PENDING_KEY,
                                &format!("explicit:{source}"),
                            )
                            .is_err()
                        {
                            error!("Unable to persist the confirmed legacy source");
                            return;
                        }
                    }
                    Some(source)
                }
                Err(DatastoreError::NoSuchKey(_)) => None,
                Err(_) => {
                    error!("Unable to read legacy import state");
                    return;
                }
            };
            let (recovery_pending, recovery) = match self.windows_recovery_source(
                &ds,
                &marker_tx,
                pending.as_deref(),
                confirmed_absolute,
            ) {
                Ok(state) => state,
                Err(_) => {
                    error!(
                        "Unable to resolve Windows Python recovery state; verify the original source and import configuration"
                    );
                    return;
                }
            };
            if marker_tx.commit().is_err() {
                error!("Unable to commit legacy recovery state");
                return;
            }
            (pending, recovery_pending, recovery)
        };

        // Load persisted privacy filters before serving inserts. The engine
        // starts empty; without this, rules saved in a previous process sit
        // unused until something happens to send RefreshPrivacyFilter.
        self.reload_privacy_engine(&ds, &conn);

        // Ensure legacy import
        let legacy_pending = pending_source.is_some();
        if !read_only
            && self.legacy_import_opts.enabled
            && (legacy_pending
                || recovery_source.is_some()
                || (!python_recovery_pending && self.legacy_import_opts.force))
        {
            let transaction = match conn.transaction_with_behavior(TransactionBehavior::Immediate) {
                Ok(transaction) => transaction,
                Err(err) => {
                    panic!("Unable to start immediate transaction on SQLite database! {err}")
                }
            };
            // Writer, стартовавший между двумя транзакциями, мог завершить
            // импорт. Перечитываем состояние под той же блокировкой, что и запись.
            let observed = |pending: bool, key: &str| {
                if !pending {
                    Ok(false)
                } else {
                    ds.get_key_value(&transaction, key)
                        .map(|value| value != "done")
                }
            };
            let (legacy_required, recovery_required) = match (
                observed(legacy_pending, LEGACY_PENDING_KEY),
                observed(python_recovery_pending, WINDOWS_PYTHON_RECOVERY_KEY),
            ) {
                (Ok(legacy), Ok(recovery)) => (legacy, recovery),
                _ => {
                    error!("Unable to recheck pending legacy recovery");
                    return;
                }
            };
            if (legacy_pending || python_recovery_pending) && !legacy_required && !recovery_required
            {
                drop(transaction);
                ds = DatastoreInstance::new(&conn, false).unwrap();
            } else {
                let mut import_committed = false;
                match ds.ensure_legacy_import(
                    &transaction,
                    pending_source
                        .as_deref()
                        .or(recovery_source.as_deref())
                        .or(self.legacy_import_opts.db_path_override.as_deref()),
                    true,
                ) {
                    Ok(imported) => {
                        let marked = if !imported && (legacy_required || recovery_required) {
                            Err(DatastoreError::InternalError(
                                "Selected legacy source unavailable".into(),
                            ))
                        } else if legacy_required {
                            ds.insert_key_value(&transaction, LEGACY_PENDING_KEY, "done")
                        } else {
                            Ok(())
                        }
                        .and_then(|()| {
                            if recovery_required {
                                ds.insert_key_value(
                                    &transaction,
                                    WINDOWS_PYTHON_RECOVERY_KEY,
                                    "done",
                                )
                            } else {
                                Ok(())
                            }
                        });
                        match marked {
                            Ok(()) => {
                                if let Err(err) = transaction.commit() {
                                    error!("Failed to commit legacy import transaction: {err}");
                                } else {
                                    import_committed = true;
                                }
                            }
                            Err(err) => {
                                // A panic here would kill the worker and leave the
                                // datastore unusable. Roll the import back with the
                                // marker so the still-pending request retries on the
                                // next start.
                                error!(
                                    "Failed to finalize legacy import state (rolling back): {err:?}"
                                );
                                drop(transaction);
                            }
                        }
                    }
                    Err(err) => {
                        error!("Failed to do legacy import (rolling back): {:?}", err);
                        drop(transaction);
                    }
                }
                if (legacy_required || recovery_required) && !import_committed {
                    error!(
                        "Required legacy import did not commit; retry required before serving writes"
                    );
                    return;
                }
                // Both create_bucket and ensure_legacy_import mutate caches before
                // commit. Rebuild them after rollback/commit, never serve phantom rows.
                ds = DatastoreInstance::new(&conn, false).unwrap();
            }
        }

        // BEGIN IMMEDIATE takes a reserved (write) lock. On a read-only
        // connection that is either SQLITE_READONLY (the worker retried
        // forever) or a no-op depending on SQLite version — Deferred is the
        // correct read-only behavior either way.
        let tx_behavior = if read_only {
            TransactionBehavior::Deferred
        } else {
            TransactionBehavior::Immediate
        };

        // Start handling and respond to requests
        loop {
            // Monotonic: a wall-clock correction must not stretch the window.
            let last_commit_time = CommitInstant::now();
            let mut tx: Transaction = match conn.transaction_with_behavior(tx_behavior) {
                Ok(tx) => tx,
                Err(err) => {
                    error!("Unable to start transaction: {:?}", err.sqlite_error_code());
                    // SQLite уже выждал busy_timeout. Не оставляем запрос или
                    // Close навечно в очереди при постоянной ошибке BEGIN.
                    match self
                        .responder
                        .poll_timeout(std::time::Duration::from_secs(1))
                    {
                        Ok(Some((request, sender))) => {
                            sender.respond(Err(durable_sql_error(err)));
                            if matches!(request, Command::Close()) {
                                break;
                            }
                        }
                        Ok(None) => (),
                        Err(_) => break,
                    }
                    continue;
                }
            };
            // Snapshot BEFORE the request loop. SetKeyValue/DeleteKeyValue
            // reload the engine from the still-open transaction so a later
            // insert in the same batch is filtered. If commit fails we restore
            // this snapshot — not "keep current" (that is the rolled-back
            // view) and not a durable re-query (a read error would leave the
            // uncommitted engine in place: fail-open after a rolled-back delete).
            let privacy_engine_at_tx_start = self.privacy_engine.clone();
            let privacy_integrity_failed_at_tx_start = self.privacy_integrity_failed;
            tx.set_drop_behavior(DropBehavior::Rollback);

            self.uncommitted_events = 0;
            self.commit = false;
            self.rollback = false;
            // Commands that force a commit are acknowledged only after it
            // succeeds. Other commands can return before the batch commits.
            let mut deferred_ack = None;
            let mut batch_open = false;
            loop {
                // Once the batch holds a request, wait no longer than the
                // commit interval: with no further request the worker would
                // otherwise sit on acknowledged writes indefinitely.
                let polled = if batch_open {
                    self.responder
                        .poll_timeout(COMMIT_INTERVAL.saturating_sub(last_commit_time.elapsed()))
                } else {
                    self.responder.poll().map(Some)
                };
                let (request, response_sender) = match polled {
                    Ok(Some((req, res_sender))) => (req, res_sender),
                    Ok(None) => break,
                    Err(err) => {
                        // All references to responder is gone, quit
                        error!("DB worker quitting, error: {err:?}");
                        self.quit = true;
                        break;
                    }
                };
                batch_open = true;
                let response = self.handle_request(request, &mut ds, &tx);
                // SQLITE_FULL, IOERR и RAISE(ROLLBACK) могут завершить всю
                // транзакцию. Следующая команда не должна попасть в autocommit.
                if tx.is_autocommit() {
                    self.rollback = true;
                }
                if self.commit || self.quit || self.rollback {
                    deferred_ack = Some((response_sender, response));
                    break;
                }
                response_sender.respond(response);

                // A reader's transaction pins a WAL snapshot from its first
                // read; holding it across requests would hide the writer's
                // commits for up to the batch window. One transaction per
                // request keeps every read current.
                if self.reader {
                    break;
                }

                let commit_interval_passed: bool = last_commit_time.elapsed() > COMMIT_INTERVAL;
                if self.commit
                    || commit_interval_passed
                    || self.uncommitted_events > 100
                    || self.quit
                {
                    break;
                };
            }
            debug!(
                "Committing DB! Force commit {}, {} uncommitted events",
                self.commit, self.uncommitted_events
            );
            let commit_result = if self.rollback {
                tx.rollback().and(Err(rusqlite::Error::InvalidQuery))
            } else {
                tx.commit()
            };
            match commit_result {
                Ok(_) => {
                    // Before acking Close: the caller may exit right after.
                    if self.quit && !read_only {
                        checkpoint_wal(&conn);
                    }
                    if let Some((sender, response)) = deferred_ack.take() {
                        sender.respond(response);
                    }
                }
                Err(err) => {
                    error!(
                        "Failed to commit datastore transaction ({} events lost): {:?}",
                        self.uncommitted_events,
                        err.sqlite_error_code()
                    );
                    // При ошибке фиксации вставки или heartbeat клиент получит
                    // ошибку через deferred_ack после восстановления кэша.
                    // Restore the pre-transaction engine. Reloading from the durable
                    // connection is not enough: if that read fails, keep-on-error would
                    // preserve the uncommitted engine (empty after a rolled-back delete).
                    // При обнаруженной corruption нельзя восстановить
                    // потенциально ослабленный snapshot вместо drop-all.
                    if !self.privacy_integrity_failed {
                        self.privacy_engine = privacy_engine_at_tx_start;
                        self.privacy_integrity_failed = privacy_integrity_failed_at_tx_start;
                    }
                    // Восстановить кэш только из durable состояния после rollback.
                    self.last_heartbeat.clear();
                    if !conn.is_autocommit() || ds.reload_buckets(&conn).is_err() {
                        self.quit = true;
                    }
                    if let Some((sender, _)) = deferred_ack.take() {
                        sender.respond(Err(DatastoreError::InternalError(format!(
                            "Failed to commit datastore transaction: {err}"
                        ))));
                    }
                }
            }
            if self.quit {
                break;
            };
        }
        info!("DB Worker thread finished");
    }

    fn set_key_value(
        &mut self,
        ds: &mut DatastoreInstance,
        tx: &Transaction,
        key: &str,
        data: &str,
    ) -> Result<Response, DatastoreError> {
        self.guard_legacy_privacy_write(ds, tx, key)?;
        if key == PRIVACY_FILTERS_KEY {
            let engine =
                PrivacyFilterEngine::from_json(data).map_err(|_| Self::invalid_privacy_rule())?;
            ds.insert_key_value(tx, key, data)
                .map_err(|_| Self::privacy_integrity_error())?;
            self.activate_privacy_engine(engine);
            return Ok(Response::Empty());
        }
        ds.insert_key_value(tx, key, data)?;
        Ok(Response::Empty())
    }

    fn handle_request(
        &mut self,
        request: Command,
        ds: &mut DatastoreInstance,
        tx: &Transaction,
    ) -> Result<Response, DatastoreError> {
        // В общей транзакции могут быть уже принятые записи. Ошибка второго
        // SQL-оператора должна отменить только текущую составную команду.
        let compound = match &request {
            Command::CreateBucket(bucket) => bucket.events.is_some(),
            Command::InsertEvents(_, events) => events.len() > 1,
            Command::InitializeDurable()
            | Command::RenameBucket(..)
            | Command::DeleteBucket(_)
            | Command::DeleteEventsById(..)
            | Command::MigrateHostname(_)
            | Command::MigrateTestBucketNames() => true,
            _ => false,
        };
        if !compound {
            return self.execute_request(request, ds, tx);
        }
        tx.execute_batch("SAVEPOINT aw_compound")
            .map_err(durable_sql_error)?;
        let result = self.execute_request(request, ds, tx);
        if result.is_err() {
            self.last_heartbeat.clear();
            if tx
                .execute_batch("ROLLBACK TO aw_compound; RELEASE aw_compound")
                .is_err()
                || ds.reload_buckets(tx).is_err()
            {
                self.rollback = true;
                return Err(DatastoreError::InternalError(
                    "Compound write rollback failed".into(),
                ));
            }
        } else if let Err(error) = tx.execute_batch("RELEASE aw_compound") {
            self.rollback = true;
            return Err(durable_sql_error(error));
        }
        result
    }

    fn execute_request(
        &mut self,
        request: Command,
        ds: &mut DatastoreInstance,
        tx: &Transaction,
    ) -> Result<Response, DatastoreError> {
        if self.reader {
            // Сигнатура имён не меняется при обновлении метаданных или
            // границ событий. Для выдачи бакетов сверяем версию WAL-снимка.
            if matches!(request, Command::GetBuckets() | Command::GetBucket(_)) {
                let version: i64 = tx
                    .pragma_query_value(None, "data_version", |row| row.get(0))
                    .map_err(durable_sql_error)?;
                if self.reader_metadata_version != Some(version) {
                    ds.reload_buckets(tx)?;
                    self.reader_metadata_version = Some(version);
                }
            } else if request.read_bucket_id().is_some() && ds.buckets_changed(tx)? {
                ds.reload_buckets(tx)?;
            }
        }
        match request {
            Command::InitializeDurable() => {
                let journal: String = tx
                    .pragma_query_value(None, "journal_mode", |row| row.get(0))
                    .map_err(durable_sql_error)?;
                let synchronous: i64 = tx
                    .pragma_query_value(None, "synchronous", |row| row.get(0))
                    .map_err(durable_sql_error)?;
                if journal != "wal" || synchronous != 2 {
                    return Err(DatastoreError::InternalError(
                        "Durable writer requires WAL and synchronous=FULL".into(),
                    ));
                }
                self.commit = true;
                tx.execute_batch(
                    "CREATE TABLE IF NOT EXISTS aw_v1_receipts (
                    bucketrow INTEGER NOT NULL,
                    request_id TEXT NOT NULL,
                    fingerprint TEXT NOT NULL,
                    receipt TEXT NOT NULL,
                    PRIMARY KEY (bucketrow, request_id)
                ) WITHOUT ROWID;
                CREATE TABLE IF NOT EXISTS aw_v1_setting_receipts (
                    key TEXT NOT NULL,
                    request_id TEXT NOT NULL,
                    fingerprint TEXT NOT NULL,
                    receipt TEXT NOT NULL,
                    PRIMARY KEY (key, request_id)
                ) WITHOUT ROWID;
                CREATE TABLE IF NOT EXISTS aw_v1_bucket_receipts (
                    bucket TEXT NOT NULL,
                    request_id TEXT NOT NULL,
                    fingerprint TEXT NOT NULL,
                    receipt TEXT NOT NULL,
                    PRIMARY KEY (bucket, request_id)
                ) WITHOUT ROWID;
                INSERT OR IGNORE INTO aw_v1_bucket_receipts
                    SELECT b.name, r.request_id, r.fingerprint, r.receipt
                    FROM aw_v1_receipts r JOIN buckets b ON b.id = r.bucketrow;
                CREATE TABLE IF NOT EXISTS aw_v1_import_receipts (
                    request_id TEXT PRIMARY KEY NOT NULL,
                    fingerprint TEXT NOT NULL,
                    receipt TEXT NOT NULL
                ) WITHOUT ROWID",
                )
                .map_err(durable_sql_error)?;
                Ok(Response::Empty())
            }
            Command::DurableWrite(bucket, request_id, fingerprint, mutation) => {
                self.commit = true;
                tx.execute_batch("SAVEPOINT aw_v1_write")
                    .map_err(durable_sql_error)?;
                let result =
                    self.durable_write(ds, tx, &bucket, &request_id, &fingerprint, mutation);
                if result.is_err() {
                    let rollback = tx.execute_batch("ROLLBACK TO aw_v1_write; RELEASE aw_v1_write");
                    self.last_heartbeat.remove(&bucket);
                    if rollback.is_err() || ds.reload_buckets(tx).is_err() {
                        self.rollback = true;
                        return Err(DatastoreError::InternalError(
                            "Durable write rollback failed".into(),
                        ));
                    }
                } else if let Err(error) = tx.execute_batch("RELEASE aw_v1_write") {
                    self.rollback = true;
                    return Err(durable_sql_error(error));
                }
                result.map(Response::DurableReceipt)
            }
            Command::GetDurableReceipt(bucket, request_id) => {
                read_bucket_receipt(tx, &bucket, &request_id)?
                    .map(|(_, receipt)| Response::DurableReceipt(receipt))
                    .ok_or(DatastoreError::NoSuchKey(request_id))
            }
            Command::ImportArchive(digest, expected, mut parts) => {
                if self.read_only {
                    return Err(DatastoreError::InvalidEvent("read only".into()));
                }
                self.commit = true;
                tx.execute_batch("SAVEPOINT aw_archive")
                    .map_err(durable_sql_error)?;
                let result = self.import_archive(ds, tx, &digest, expected, &mut parts.0);
                if result.is_err() {
                    self.last_heartbeat.clear();
                    if tx
                        .execute_batch("ROLLBACK TO aw_archive; RELEASE aw_archive")
                        .is_err()
                        || ds.reload_buckets(tx).is_err()
                    {
                        self.rollback = true;
                        return Err(DatastoreError::InternalError(
                            "Archive rollback failed".into(),
                        ));
                    }
                } else if let Err(error) = tx.execute_batch("RELEASE aw_archive") {
                    self.rollback = true;
                    return Err(durable_sql_error(error));
                }
                result.map(|_| Response::Empty())
            }
            Command::DurableImport(request_id, fingerprint, buckets) => {
                self.commit = true;
                tx.execute_batch("SAVEPOINT aw_v1_import")
                    .map_err(durable_sql_error)?;
                let result = self.durable_import(ds, tx, &request_id, &fingerprint, buckets);
                if result.is_err() {
                    let rollback =
                        tx.execute_batch("ROLLBACK TO aw_v1_import; RELEASE aw_v1_import");
                    self.last_heartbeat.clear();
                    if rollback.is_err() || ds.reload_buckets(tx).is_err() {
                        self.rollback = true;
                        return Err(DatastoreError::InternalError(
                            "Import rollback failed".into(),
                        ));
                    }
                } else if let Err(error) = tx.execute_batch("RELEASE aw_v1_import") {
                    self.rollback = true;
                    return Err(durable_sql_error(error));
                }
                result.map(Response::DurableImportReceipt)
            }
            Command::GetDurableImportReceipt(request_id) => read_import_receipt(tx, &request_id)?
                .map(|(_, receipt)| Response::DurableImportReceipt(receipt))
                .ok_or(DatastoreError::NoSuchKey(request_id)),
            Command::DurableSyncPublication(publication) => {
                if self.read_only {
                    return Err(DatastoreError::InternalError(
                        "Sync publication requires a writer".into(),
                    ));
                }
                self.commit = true;
                // Сверяем политику с сохранёнными настройками в этой транзакции.
                self.reload_privacy_engine(ds, tx);
                if self.privacy_integrity_failed {
                    return Err(Self::privacy_integrity_error());
                }
                tx.execute_batch("SAVEPOINT aw_native_sync")
                    .map_err(durable_sql_error)?;
                let mut cache_changed = false;
                let result = crate::sync_replica::publish(
                    ds,
                    tx,
                    &self.privacy_engine,
                    publication,
                    &mut cache_changed,
                );
                if result.is_err() {
                    let rollback =
                        tx.execute_batch("ROLLBACK TO aw_native_sync; RELEASE aw_native_sync");
                    self.last_heartbeat.clear();
                    if rollback.is_err() || (cache_changed && ds.reload_buckets(tx).is_err()) {
                        self.rollback = true;
                        return Err(DatastoreError::InternalError(
                            "Sync publication rollback failed".into(),
                        ));
                    }
                } else if let Err(error) = tx.execute_batch("RELEASE aw_native_sync") {
                    self.rollback = true;
                    return Err(durable_sql_error(error));
                }
                result.map(Response::SyncReceipt)
            }
            Command::GetNativeSettings() => {
                let mut values = HashMap::new();
                for key in ["settings.webui.appearance", "settings.aw-notify.enabled"] {
                    match ds.get_key_value(tx, key) {
                        Ok(value) => {
                            values.insert(key.to_owned(), value);
                        }
                        Err(DatastoreError::NoSuchKey(_)) => (),
                        Err(error) => return Err(error),
                    }
                }
                Ok(Response::KeyValues(values))
            }
            Command::DurableSettingWrite(key, request_id, fingerprint, value) => {
                // Только явно поддерживаемые типизированные настройки.
                // Внутренние маркеры и privacy policy используют свои контракты.
                let valid = match key.as_str() {
                    "settings.webui.appearance" => matches!(
                        value.as_deref(),
                        None | Some("\"system\"" | "\"light\"" | "\"dark\"")
                    ),
                    "settings.aw-notify.enabled" => {
                        matches!(value.as_deref(), None | Some("true" | "false"))
                    }
                    M6_PRIVACY_KEY => value.is_some(),
                    "settings.m6.categories"
                    | "settings.m6.views"
                    | "settings.m6.alerts"
                    | "settings.m6.preferences" => value.as_deref().is_some_and(|raw| {
                        if raw.len() > 256 * 1024 {
                            return false;
                        }
                        let Ok(serde_json::Value::Object(object)) = serde_json::from_str(raw)
                        else {
                            return false;
                        };
                        let Some(revision) =
                            object.get("revision").and_then(serde_json::Value::as_str)
                        else {
                            return false;
                        };
                        object.len() == 2
                            && object.contains_key("value")
                            && revision
                                .parse::<u64>()
                                .is_ok_and(|number| number > 0 && number.to_string() == revision)
                    }),
                    _ => false,
                };
                if !valid {
                    return Err(DatastoreError::InvalidEvent(
                        "invalid native setting".into(),
                    ));
                }
                self.commit = true;
                tx.execute_batch("SAVEPOINT aw_v1_setting_write")
                    .map_err(durable_sql_error)?;
                let result = if key == M6_PRIVACY_KEY {
                    self.durable_privacy_write(ds, tx, &request_id, &fingerprint, value.as_deref())
                } else {
                    Self::durable_setting_write(
                        ds,
                        tx,
                        &key,
                        &request_id,
                        &fingerprint,
                        value.as_deref(),
                    )
                    .map(|receipt| (receipt, None))
                };
                if result.is_err() {
                    if tx
                        .execute_batch(
                            "ROLLBACK TO aw_v1_setting_write; RELEASE aw_v1_setting_write",
                        )
                        .is_err()
                    {
                        self.rollback = true;
                        return Err(DatastoreError::InternalError(
                            "Durable setting rollback failed".into(),
                        ));
                    }
                } else if let Err(error) = tx.execute_batch("RELEASE aw_v1_setting_write") {
                    self.rollback = true;
                    return Err(durable_sql_error(error));
                }
                result.map(|(receipt, engine)| {
                    // Сначала успешно освобождён savepoint. Других команд до
                    // outer commit нет; при rollback work_loop восстановит snapshot.
                    if let Some(engine) = engine {
                        self.activate_privacy_engine(engine);
                    }
                    Response::DurableSettingReceipt(receipt)
                })
            }
            Command::GetDurableSettingReceipt(key, request_id) => {
                read_setting_receipt(tx, &key, &request_id)?
                    .map(|(_, receipt)| Response::DurableSettingReceipt(receipt))
                    .ok_or(DatastoreError::NoSuchKey(request_id))
            }
            Command::GetM6PrivacySnapshot() => {
                // Одна worker-транзакция: M6 revision, legacy mirror и
                // реально применяемый in-memory engine сверяются вместе.
                let (revision, rules) = self.current_m6_privacy(ds, tx)?;
                let value = serde_json::json!({"revision": revision.to_string(), "value": rules});
                serde_json::to_string(&value)
                    .map(Response::KeyValue)
                    .map_err(|_| Self::privacy_integrity_error())
            }
            Command::ReloadBuckets() => match ds.reload_buckets(tx) {
                Ok(()) => Ok(Response::Empty()),
                Err(e) => Err(e),
            },
            Command::NativeExport(bucket_id) => ds
                .native_export(tx, bucket_id.as_deref())
                .map(Response::NativeExport),
            Command::NativeExportCsv(bucket_id, start, end, limit) => ds
                .native_export_csv(tx, &bucket_id, start, end, limit)
                .map(Response::NativeExport),
            Command::Export(bucket_id, mut file) => {
                let mut writer = BufWriter::new(&mut file);
                let name = ds.write_export(tx, bucket_id.as_deref(), &mut writer)?;
                writer.flush().map_err(|err| {
                    DatastoreError::InternalError(format!("Failed to flush export: {err}"))
                })?;
                drop(writer);
                Ok(Response::Export(file, name))
            }
            Command::ExportCsv(bucket_id, start, end, limit, mut file) => {
                let mut writer = BufWriter::new(&mut file);
                ds.write_events_csv(tx, &bucket_id, start, end, limit, &mut writer)?;
                writer.flush().map_err(|err| {
                    DatastoreError::InternalError(format!("Failed to flush CSV export: {err}"))
                })?;
                drop(writer);
                Ok(Response::ExportCsv(file))
            }
            Command::CreateBucket(mut bucket) => {
                // Attached events (import) must use the same privacy gate as
                // InsertEvents, or a new-bucket import stores data the rules
                // would drop or redact.
                if let Some(events) = bucket.events.take() {
                    let filtered = self
                        .privacy_engine
                        .filter_events(&bucket.id, events.take_inner());
                    if !filtered.is_empty() {
                        bucket.events = Some(TryVec::new(filtered));
                    }
                }
                match ds.create_bucket(tx, bucket) {
                    Ok(_) => {
                        self.commit = true;
                        Ok(Response::Empty())
                    }
                    Err(e) => Err(e),
                }
            }
            Command::DeleteBucket(bucketname) => {
                // A bucket re-created under this id must not merge into the
                // deleted bucket's cached last event.
                self.last_heartbeat.remove(&bucketname);
                match ds.delete_bucket(tx, &bucketname) {
                    Ok(_) => {
                        self.commit = true;
                        Ok(Response::Empty())
                    }
                    Err(e) => Err(e),
                }
            }
            Command::GetBucket(bucketname) => match ds.get_bucket(&bucketname) {
                Ok(b) => Ok(Response::Bucket(b)),
                Err(e) => Err(e),
            },
            Command::GetBuckets() => Ok(Response::BucketMap(ds.get_buckets())),
            Command::InsertEvents(bucketname, events) => {
                let filtered = self.privacy_engine.filter_events(&bucketname, events);
                if filtered.is_empty() {
                    return Ok(Response::EventList(vec![]));
                }
                match ds.insert_events(tx, &bucketname, filtered) {
                    Ok(events) => {
                        self.uncommitted_events += events.len();
                        self.last_heartbeat.insert(bucketname.to_string(), None); // invalidate last_heartbeat cache

                        self.commit = true;
                        Ok(Response::EventList(events))
                    }
                    Err(e) => Err(e),
                }
            }
            Command::FilterEvents(bucketname, events) => Ok(Response::FilteredEvents(
                events
                    .into_iter()
                    .map(|e| self.privacy_engine.filter_event(&bucketname, e))
                    .collect(),
            )),
            Command::Heartbeat(bucketname, event, pulsetime) => {
                // Apply privacy filter to heartbeat
                let filtered = match self.privacy_engine.filter_event(&bucketname, event.clone()) {
                    Some(event) => event,
                    None => {
                        // Heartbeat dropped by filter — return last cached event so the
                        // watcher's heartbeat-merge state machine continues correctly.
                        // Fall back to the incoming event itself if no prior event is cached
                        // (avoids returning a zero-timestamp default Event).
                        let last = self
                            .last_heartbeat
                            .get(&bucketname)
                            .and_then(|e| e.clone())
                            .unwrap_or(event);
                        return Ok(Response::Event(last));
                    }
                };
                match ds.heartbeat(
                    tx,
                    &bucketname,
                    filtered,
                    pulsetime,
                    &mut self.last_heartbeat,
                ) {
                    Ok(e) => {
                        self.uncommitted_events += 1;
                        self.commit = true;
                        Ok(Response::Event(e))
                    }
                    Err(e) => Err(e),
                }
            }
            Command::GetEvent(bucketname, event_id) => {
                match ds.get_event(tx, &bucketname, event_id) {
                    Ok(el) => Ok(Response::Event(el)),
                    Err(e) => Err(e),
                }
            }
            Command::GetEvents(bucketname, starttime_opt, endtime_opt, limit_opt, unclipped) => {
                let result = if unclipped {
                    ds.get_events_unclipped(tx, &bucketname, starttime_opt, endtime_opt, limit_opt)
                } else {
                    ds.get_events(tx, &bucketname, starttime_opt, endtime_opt, limit_opt)
                };
                match result {
                    Ok(el) => Ok(Response::EventList(el)),
                    Err(e) => Err(e),
                }
            }
            Command::GetEventCount(bucketname, starttime_opt, endtime_opt) => {
                match ds.get_event_count(tx, &bucketname, starttime_opt, endtime_opt) {
                    Ok(n) => Ok(Response::Count(n)),
                    Err(e) => Err(e),
                }
            }
            Command::GetEventPage(bucket, start, end, limit, after) => ds
                .get_event_page(tx, &bucket, start, end, limit, after)
                .map(Response::EventList),
            Command::DeleteEventsById(bucketname, event_ids) => {
                // The cached last event may be one of the deleted events; a
                // heartbeat merging into it would update a missing row. Drop
                // it even if the delete fails partway.
                self.last_heartbeat.remove(&bucketname);
                match ds.delete_events_by_id(tx, &bucketname, event_ids) {
                    Ok(()) => {
                        self.commit = true;
                        Ok(Response::Empty())
                    }
                    Err(e) => Err(e),
                }
            }
            Command::ForceCommit() => {
                self.commit = true;
                Ok(Response::Empty())
            }
            Command::GetKeyValues(pattern) => match ds.get_key_values(tx, pattern.as_str()) {
                Ok(mut result) => {
                    result.retain(|key, _| !crate::sync_replica::is_internal_key(key));
                    Ok(Response::KeyValues(result))
                }
                Err(e) => Err(e),
            },
            Command::SetKeyValue(key, data) => {
                self.set_key_value(ds, tx, &key, &data)?;
                self.commit = true;
                Ok(Response::Empty())
            }
            Command::SetKeyValueAndCommit(key, data) => {
                self.set_key_value(ds, tx, &key, &data)?;
                self.commit = true;
                Ok(Response::Empty())
            }
            Command::SetJsonFieldAndCommit(key, field, value) => {
                if crate::sync_replica::is_internal_key(&key) {
                    return Err(crate::sync_replica::conflict());
                }
                // Read inside the worker's transaction: a caller-side snapshot
                // could overwrite settings changed by an intervening request.
                let existing = match ds.get_key_value(tx, &key) {
                    Ok(data) => serde_json::from_str(&data).unwrap_or(serde_json::Value::Null),
                    Err(DatastoreError::NoSuchKey(_)) => serde_json::Value::Null,
                    Err(err) => return Err(err),
                };
                let mut object = match existing {
                    serde_json::Value::Object(object) => object,
                    _ => Default::default(),
                };
                object.insert(field, value);
                self.set_key_value(ds, tx, &key, &serde_json::Value::Object(object).to_string())?;
                self.commit = true;
                Ok(Response::Empty())
            }
            Command::GetKeyValue(key) if crate::sync_replica::is_internal_key(&key) => {
                Err(DatastoreError::NoSuchKey(key))
            }
            Command::GetKeyValue(key) => match ds.get_key_value(tx, &key) {
                Ok(result) => Ok(Response::KeyValue(result)),
                Err(e) => Err(e),
            },
            Command::DeleteKeyValue(key) => {
                self.guard_legacy_privacy_write(ds, tx, &key)?;
                match ds.delete_key_value(tx, &key) {
                    Ok(()) => {
                        if key == PRIVACY_FILTERS_KEY {
                            self.reload_privacy_engine(ds, tx);
                        }
                        self.commit = true;
                        Ok(Response::Empty())
                    }
                    Err(e) => Err(e),
                }
            }
            Command::RefreshPrivacyFilter() => {
                self.reload_privacy_engine(ds, tx);
                Ok(Response::Empty())
            }
            Command::RenameBucket(old_id, new_id) => {
                self.last_heartbeat.remove(&old_id);
                self.last_heartbeat.remove(&new_id);
                match ds.rename_bucket(tx, &old_id, &new_id) {
                    Ok(()) => {
                        self.commit = true;
                        sync_renamed_receipts(tx, Some(&new_id))?;
                        Ok(Response::Empty())
                    }
                    Err(e) => Err(e),
                }
            }
            Command::MigrateHostname(new_hostname) => {
                match ds.migrate_hostname(tx, &new_hostname) {
                    Ok(count) => {
                        if count > 0 {
                            self.commit = true;
                            sync_renamed_receipts(tx, None)?;
                        }
                        Ok(Response::Count(count as i64))
                    }
                    Err(e) => Err(e),
                }
            }
            Command::MigrateTestBucketNames() => {
                // Renames buckets and moves events between them, possibly
                // partway before an error.
                self.last_heartbeat.clear();
                match ds.migrate_test_bucket_names(tx) {
                    Ok(count) => {
                        if count > 0 {
                            self.commit = true;
                            sync_renamed_receipts(tx, None)?;
                        }
                        Ok(Response::Count(count as i64))
                    }
                    Err(e) => Err(e),
                }
            }
            Command::Close() => {
                self.quit = true;
                Ok(Response::Empty())
            }
        }
    }

    fn durable_privacy_write(
        &mut self,
        ds: &mut DatastoreInstance,
        tx: &Transaction,
        request_id: &str,
        fingerprint: &str,
        value: Option<&str>,
    ) -> Result<(DurableSettingReceipt, Option<PrivacyFilterEngine>), DatastoreError> {
        let raw = value.ok_or_else(Self::invalid_privacy_rule)?;
        let (next_revision, rules, engine) = Self::parse_m6_privacy(raw)?;
        let (current_revision, _) = self.current_m6_privacy(ds, tx)?;
        if let Some((previous, receipt)) = read_setting_receipt(tx, M6_PRIVACY_KEY, request_id)? {
            if previous != fingerprint {
                return Err(DatastoreError::InvalidEvent("idempotency conflict".into()));
            }
            return Ok((receipt, None));
        }
        if current_revision.checked_add(1) != Some(next_revision) {
            return Err(DatastoreError::InvalidEvent("idempotency conflict".into()));
        }
        let effective = serde_json::to_string(&rules).map_err(|_| Self::invalid_privacy_rule())?;
        let receipt = Self::durable_setting_write(
            ds,
            tx,
            M6_PRIVACY_KEY,
            request_id,
            fingerprint,
            Some(raw),
        )?;
        ds.insert_key_value(tx, PRIVACY_FILTERS_KEY, &effective)
            .map_err(|_| Self::privacy_integrity_error())?;
        Ok((receipt, Some(engine)))
    }

    fn durable_setting_write(
        ds: &mut DatastoreInstance,
        tx: &Transaction,
        key: &str,
        request_id: &str,
        fingerprint: &str,
        value: Option<&str>,
    ) -> Result<DurableSettingReceipt, DatastoreError> {
        if let Some((previous, receipt)) = read_setting_receipt(tx, key, request_id)? {
            if previous != fingerprint {
                return Err(DatastoreError::InvalidEvent("idempotency conflict".into()));
            }
            return Ok(receipt);
        }
        match value {
            Some(value) => ds.insert_key_value(tx, key, value)?,
            None => ds.delete_key_value(tx, key)?,
        }
        let receipt = DurableSettingReceipt {
            request_id: request_id.into(),
            key: key.into(),
            exists: value.is_some(),
        };
        let encoded = serde_json::to_string(&receipt)
            .map_err(|_| DatastoreError::InternalError("Invalid setting receipt".into()))?;
        insert_receipt(tx, "INSERT INTO aw_v1_setting_receipts (key, request_id, fingerprint, receipt) VALUES (?1, ?2, ?3, ?4)", rusqlite::params![key, request_id, fingerprint, encoded])?;
        Ok(receipt)
    }

    fn durable_write(
        &mut self,
        ds: &mut DatastoreInstance,
        tx: &Transaction,
        bucket: &str,
        request_id: &str,
        fingerprint: &str,
        mutation: DurableMutation,
    ) -> Result<DurableReceipt, DatastoreError> {
        if let Some((previous, receipt)) = read_bucket_receipt(tx, bucket, request_id)? {
            if previous != fingerprint {
                return Err(DatastoreError::InvalidEvent("idempotency conflict".into()));
            }
            return Ok(receipt);
        }
        // Повтор уже подтверждённого запроса возвращает исходный receipt.
        // Новые записи проверяем и для прямых вызовов Rust без HTTP-валидации.
        if !valid_native_key(bucket, 512) || !valid_native_key(request_id, 64) {
            return Err(DatastoreError::InvalidEvent("invalid write key".into()));
        }
        // Между чтением метаданных, CAS и записью нет второго запроса
        // в очередь. Повторы выше не зависят от дальнейшей судьбы бакета.
        let checked = if let Some(policy) = self.durable_policy {
            let current = match &mutation {
                DurableMutation::CreateBucket { .. }
                | DurableMutation::DeleteBucket
                | DurableMutation::DeleteEvents(_)
                | DurableMutation::CompareAndDeleteEvent { .. } => None,
                _ => Some(ds.policy_bucket(tx, bucket)?),
            };
            (policy.check_mutation)(current.as_ref(), &mutation)?;
            current.map(|metadata| (policy, metadata))
        } else {
            None
        };
        let check_filtered = |events: &[Event]| {
            if let Some((policy, metadata)) = &checked {
                (policy.check_batch)(metadata, events)?;
            }
            Ok::<_, DatastoreError>(())
        };
        let valid_insert = |event: &Event| event.id.is_none() && native_event_end(event).is_some();
        match &mutation {
            DurableMutation::Events(events)
                if events.is_empty() || events.len() > 16 || !events.iter().all(valid_insert) =>
            {
                return Err(DatastoreError::InvalidEvent("invalid insert events".into()));
            }
            DurableMutation::Heartbeat(event, pulse)
                if !valid_insert(event) || !(0.0..=60.0).contains(pulse) =>
            {
                return Err(DatastoreError::InvalidEvent("invalid heartbeat".into()));
            }
            DurableMutation::UpdateEvent(event)
                if !event.id.is_some_and(|id| id > 0) || native_event_end(event).is_none() =>
            {
                return Err(DatastoreError::InvalidEvent("invalid update event".into()));
            }
            DurableMutation::DeleteEvents(ids)
                if ids.is_empty() || ids.len() > 128 || ids.iter().any(|id| *id <= 0) =>
            {
                return Err(DatastoreError::InvalidEvent("invalid delete IDs".into()));
            }
            DurableMutation::CreateBucket {
                client,
                bucket_type,
                ..
            }
            | DurableMutation::UpdateBucket {
                client,
                bucket_type,
                ..
            } if !valid_native_key(client, 128) || !valid_native_key(bucket_type, 128) => {
                return Err(DatastoreError::InvalidEvent(
                    "invalid bucket metadata".into(),
                ));
            }
            DurableMutation::CompareAndUpdateEvent {
                event,
                expected_event,
            } => {
                let id = event
                    .id
                    .filter(|id| *id > 0)
                    .ok_or_else(|| DatastoreError::InvalidEvent("missing event ID".into()))?;
                if native_event_end(event).is_none() {
                    return Err(DatastoreError::InvalidEvent("invalid CAS event".into()));
                }
                Self::compare_expected_event(ds, tx, bucket, id, expected_event)?;
            }
            DurableMutation::CompareAndDeleteEvent {
                event_id,
                expected_event,
            } => {
                Self::compare_expected_event(ds, tx, bucket, *event_id, expected_event)?;
            }
            _ => {}
        }
        let row = match &mutation {
            DurableMutation::CreateBucket {
                client,
                bucket_type,
                data,
            } => {
                let requested = Bucket {
                    bid: None,
                    id: bucket.into(),
                    _type: bucket_type.clone(),
                    client: client.clone(),
                    hostname: "!local".into(),
                    created: None,
                    data: data.clone(),
                    metadata: Default::default(),
                    events: None,
                    last_updated: None,
                };
                match ds.create_bucket(tx, requested) {
                    Ok(()) | Err(DatastoreError::BucketAlreadyExists(_)) => (),
                    Err(error) => return Err(error),
                }
                // Verify the exact persisted metadata within the transaction,
                // including the existing-bucket case, without a second request.
                let (row, stored_type, stored_client, hostname, stored_data): (
                    i64,
                    String,
                    String,
                    String,
                    String,
                ) = tx
                    .query_row(
                        "SELECT id, type, client, hostname, data FROM buckets WHERE name=?1",
                        [bucket],
                        |row| {
                            Ok((
                                row.get(0)?,
                                row.get(1)?,
                                row.get(2)?,
                                row.get(3)?,
                                row.get(4)?,
                            ))
                        },
                    )
                    .map_err(durable_sql_error)?;
                let stored_data: serde_json::Map<String, serde_json::Value> =
                    serde_json::from_str(&stored_data).map_err(|_| {
                        DatastoreError::InternalError("invalid stored bucket metadata".into())
                    })?;
                if stored_type != *bucket_type
                    || stored_client != *client
                    || hostname != "!local"
                    || stored_data != *data
                {
                    return Err(DatastoreError::BucketAlreadyExists(bucket.into()));
                }
                row
            }
            _ => ds
                .get_bucket(bucket)?
                .bid
                .ok_or_else(|| DatastoreError::NoSuchBucket(bucket.into()))?,
        };
        let (accepted, event_ids) = match mutation {
            DurableMutation::CreateBucket { .. } => (1, Vec::new()),
            DurableMutation::Events(events) => {
                let accepted = events.len();
                let filtered = self.privacy_engine.filter_events(bucket, events);
                check_filtered(&filtered)?;
                self.last_heartbeat.remove(bucket);
                (
                    accepted,
                    stored_event_ids(ds.insert_events(tx, bucket, filtered)?)?,
                )
            }
            DurableMutation::Heartbeat(event, pulsetime) => {
                // A late heartbeat must not replace the chronologically latest
                // event in the cache used by the next native request.
                self.last_heartbeat.remove(bucket);
                let stored = match self.privacy_engine.filter_event(bucket, event) {
                    Some(event) => {
                        check_filtered(std::slice::from_ref(&event))?;
                        vec![ds.heartbeat(
                            tx,
                            bucket,
                            event,
                            pulsetime,
                            &mut self.last_heartbeat,
                        )?]
                    }
                    None => Vec::new(),
                };
                (1, stored_event_ids(stored)?)
            }
            DurableMutation::UpdateBucket {
                client,
                bucket_type,
                data,
            } => {
                ds.update_bucket_metadata(tx, bucket, client, bucket_type, data)?;
                self.last_heartbeat.remove(bucket);
                (1, Vec::new())
            }
            DurableMutation::DeleteBucket => {
                ds.delete_bucket(tx, bucket)?;
                self.last_heartbeat.remove(bucket);
                (1, Vec::new())
            }
            DurableMutation::UpdateEvent(event)
            | DurableMutation::CompareAndUpdateEvent { event, .. } => {
                let event = self
                    .privacy_engine
                    .filter_event(bucket, event)
                    .ok_or_else(|| {
                        DatastoreError::InvalidEvent("event rejected by privacy policy".into())
                    })?;
                check_filtered(std::slice::from_ref(&event))?;
                ds.update_existing_event(tx, bucket, &event)?;
                self.last_heartbeat.remove(bucket);
                (1, stored_event_ids(vec![event])?)
            }
            DurableMutation::CompareAndDeleteEvent { event_id, .. } => {
                ds.delete_existing_events(tx, bucket, vec![event_id])?;
                self.last_heartbeat.remove(bucket);
                (1, vec![event_id.to_string()])
            }
            DurableMutation::DeleteEvents(ids) => {
                let mut unique = HashSet::new();
                let mut deleted = Vec::with_capacity(ids.len());
                for id in &ids {
                    if !unique.insert(*id) {
                        return Err(DatastoreError::InvalidEvent("duplicate event ID".into()));
                    }
                    deleted.push(id.to_string());
                }
                ds.delete_existing_events(tx, bucket, ids)?;
                self.last_heartbeat.remove(bucket);
                (deleted.len(), deleted)
            }
        };
        let receipt = DurableReceipt {
            request_id: request_id.into(),
            accepted,
            event_ids,
        };
        let encoded = serde_json::to_string(&receipt).map_err(|_| {
            DatastoreError::InternalError("Unable to encode durable receipt".into())
        })?;
        insert_receipt(tx, "INSERT INTO aw_v1_receipts (bucketrow, request_id, fingerprint, receipt) VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params![row, request_id, fingerprint, encoded])?;
        insert_receipt(tx, "INSERT INTO aw_v1_bucket_receipts (bucket, request_id, fingerprint, receipt) VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params![bucket, request_id, fingerprint, encoded])?;
        Ok(receipt)
    }

    fn compare_expected_event(
        ds: &mut DatastoreInstance,
        tx: &Transaction,
        bucket: &str,
        event_id: i64,
        expected: &Event,
    ) -> Result<(), DatastoreError> {
        let conflict = || DatastoreError::InvalidEvent("event conflict".into());
        if event_id <= 0
            || !expected.id.is_some_and(|id| id > 0)
            || native_event_end(expected).is_none()
        {
            return Err(DatastoreError::InvalidEvent(
                "invalid CAS expectation".into(),
            ));
        }
        if expected.id != Some(event_id) {
            return Err(conflict());
        }
        let current = ds
            .get_event(tx, bucket, event_id)
            .map_err(|error| match error {
                DatastoreError::NoSuchBucket(_) | DatastoreError::NoSuchEvent(_, _) => conflict(),
                other => other,
            })?;
        // Event::PartialEq deliberately ignores ID; CAS compares it explicitly.
        if current.id != expected.id
            || current.timestamp != expected.timestamp
            || current.duration != expected.duration
            || current.data != expected.data
        {
            return Err(conflict());
        }
        Ok(())
    }

    fn durable_import(
        &mut self,
        ds: &mut DatastoreInstance,
        tx: &Transaction,
        request_id: &str,
        fingerprint: &str,
        buckets: Vec<DurableImportBucket>,
    ) -> Result<DurableImportReceipt, DatastoreError> {
        if let Some((previous, receipt)) = read_import_receipt(tx, request_id)? {
            if previous != fingerprint {
                return Err(DatastoreError::InvalidEvent("idempotency conflict".into()));
            }
            return Ok(receipt);
        }
        if !valid_native_key(request_id, 64)
            || buckets.len() > 128
            || buckets
                .iter()
                .fold(0usize, |total, b| total.saturating_add(b.events.len()))
                > 4096
        {
            return Err(DatastoreError::InvalidEvent("import exceeds limits".into()));
        }
        let mut bucket_ids = HashSet::new();
        for item in &buckets {
            item.validate()?;
            if let Some(policy) = self.durable_policy {
                (policy.check_batch)(&item.bucket, &item.events)?;
            }
            if !bucket_ids.insert(item.bucket.id.as_str()) {
                return Err(DatastoreError::InvalidEvent("invalid import bucket".into()));
            }
        }
        drop(bucket_ids);
        // Never reuse previously allocated IDs, including deleted events. Explicit
        // IDs are inserted before automatically allocated IDs across all buckets.
        let high_water: i64 = tx
            .query_row(
                "SELECT coalesce((SELECT seq FROM sqlite_sequence WHERE name='events'), 0)",
                [],
                |row| row.get(0),
            )
            .map_err(durable_sql_error)?;
        let mut explicit = HashSet::new();
        let mut pending = BTreeMap::new();
        for mut item in buckets {
            let id = item.bucket.id.clone();
            // Bounds are derived from the events actually persisted by SQLite.
            item.bucket.metadata = Default::default();
            ds.create_bucket(tx, item.bucket)?;
            let capacity = crate::archive_export::import_capacity(&ds.get_bucket(&id)?)?;
            let mut events = Vec::with_capacity(item.events.len());
            for event in item.events {
                if let Some(id) = event.id {
                    if id <= high_water || !explicit.insert(id) {
                        return Err(DatastoreError::InvalidEvent("idempotency conflict".into()));
                    }
                }
                let event = self
                    .privacy_engine
                    .filter_event(&id, event)
                    .ok_or_else(|| {
                        DatastoreError::InvalidEvent("import rejected by privacy policy".into())
                    })?;
                check_import_size(&event, capacity)?;
                events.push(event);
            }
            if let Some(policy) = self.durable_policy {
                (policy.check_batch)(&ds.policy_bucket(tx, &id)?, &events)?;
            }
            pending.insert(id, events);
        }
        let mut event_ids = BTreeMap::new();
        for (bucket, events) in &mut pending {
            for event in events.iter_mut().filter(|event| event.id.is_some()) {
                let stored = ds.insert_events(tx, bucket, vec![event.clone()])?;
                event.id = Some(stored.first().and_then(|event| event.id).ok_or_else(|| {
                    DatastoreError::InternalError("Import event has no ID".into())
                })?);
            }
        }
        for (bucket, events) in pending {
            let mut ids = Vec::with_capacity(events.len());
            for event in events {
                let id = if let Some(id) = event.id {
                    id
                } else {
                    ds.insert_events(tx, &bucket, vec![event])?
                        .first()
                        .and_then(|event| event.id)
                        .ok_or_else(|| {
                            DatastoreError::InternalError("Import event has no ID".into())
                        })?
                };
                ids.push(id.to_string());
            }
            self.last_heartbeat.remove(&bucket);
            event_ids.insert(bucket, ids);
        }
        let receipt = DurableImportReceipt {
            request_id: request_id.into(),
            event_ids,
        };
        let encoded = serde_json::to_string(&receipt)
            .map_err(|_| DatastoreError::InternalError("Invalid import receipt".into()))?;
        insert_receipt(tx, "INSERT INTO aw_v1_import_receipts (request_id, fingerprint, receipt) VALUES (?1, ?2, ?3)",
            rusqlite::params![request_id, fingerprint, encoded])?;
        Ok(receipt)
    }
}

fn valid_native_key(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

fn native_event_end(event: &Event) -> Option<DateTime<Utc>> {
    if event.duration < chrono::Duration::zero() {
        return None;
    }
    exact_timestamp_ns(event.timestamp)?;
    event.duration.num_nanoseconds()?;
    event
        .timestamp
        .checked_add_signed(event.duration)
        .filter(|end| exact_timestamp_ns(*end).is_some())
}

fn stored_event_ids(events: Vec<Event>) -> Result<Vec<String>, DatastoreError> {
    events
        .into_iter()
        .map(|event| {
            event
                .id
                .map(|id| id.to_string())
                .ok_or_else(|| DatastoreError::InternalError("Stored event has no ID".into()))
        })
        .collect()
}

fn insert_receipt(
    tx: &Transaction,
    sql: &str,
    params: impl rusqlite::Params,
) -> Result<(), DatastoreError> {
    // RAISE(IGNORE) не возвращает ошибку SQLite, но и не сохраняет receipt.
    if tx.execute(sql, params).map_err(durable_sql_error)? != 1 {
        return Err(DatastoreError::InternalError(
            "Missing durable receipt".into(),
        ));
    }
    Ok(())
}

fn durable_sql_error(error: rusqlite::Error) -> DatastoreError {
    DatastoreError::InternalError(format!(
        "Durable SQLite operation failed: {:?}",
        error.sqlite_error_code()
    ))
}

fn sync_renamed_receipts(tx: &Transaction, name: Option<&str>) -> Result<(), DatastoreError> {
    // У legacy-базы до инициализации v1 может не быть именного журнала.
    let has_ledger: bool = tx
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='aw_v1_bucket_receipts')",
            [],
            |row| row.get(0),
        )
        .map_err(durable_sql_error)?;
    if !has_ledger {
        return Ok(());
    }
    // Старое имя сохраняет историю повторов. При возврате имени допустимы
    // только идентичные подтверждения, иначе откатываем всё переименование.
    tx.execute(
        "INSERT OR IGNORE INTO aw_v1_bucket_receipts (bucket, request_id, fingerprint, receipt)
         SELECT b.name, r.request_id, r.fingerprint, r.receipt
         FROM buckets b JOIN aw_v1_receipts r ON r.bucketrow=b.id
         WHERE ?1 IS NULL OR b.name=?1",
        [name],
    )
    .map_err(durable_sql_error)?;
    let mismatch: bool = tx
        .query_row(
            "SELECT EXISTS(
                SELECT 1 FROM buckets b JOIN aw_v1_receipts r ON r.bucketrow=b.id
                WHERE (?1 IS NULL OR b.name=?1) AND NOT EXISTS (
                    SELECT 1 FROM aw_v1_bucket_receipts n
                    WHERE n.bucket=b.name AND n.request_id=r.request_id
                      AND n.fingerprint=r.fingerprint AND n.receipt=r.receipt
                ))",
            [name],
            |row| row.get(0),
        )
        .map_err(durable_sql_error)?;
    if mismatch {
        return Err(DatastoreError::InvalidEvent("idempotency conflict".into()));
    }
    Ok(())
}

fn read_bucket_receipt(
    conn: &Connection,
    bucket: &str,
    request_id: &str,
) -> Result<Option<(String, DurableReceipt)>, DatastoreError> {
    let row: Option<(String, String)> = conn.query_row(
        "SELECT fingerprint, receipt FROM aw_v1_bucket_receipts WHERE bucket = ?1 AND request_id = ?2",
        rusqlite::params![bucket, request_id],
        |row| Ok((row.get(0)?, row.get(1)?)),
    ).optional().map_err(durable_sql_error)?;
    row.map(|(fingerprint, receipt)| {
        let receipt = serde_json::from_str::<DurableReceipt>(&receipt)
            .ok()
            .filter(|r| r.request_id == request_id)
            .ok_or_else(|| DatastoreError::InternalError("Invalid durable receipt".into()))?;
        Ok((fingerprint, receipt))
    })
    .transpose()
}

fn read_import_receipt(
    conn: &Connection,
    request_id: &str,
) -> Result<Option<(String, DurableImportReceipt)>, DatastoreError> {
    let row: Option<(String, String)> = conn
        .query_row(
            "SELECT fingerprint, receipt FROM aw_v1_import_receipts WHERE request_id = ?1",
            [request_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(durable_sql_error)?;
    row.map(|(fingerprint, receipt)| {
        let receipt = serde_json::from_str::<DurableImportReceipt>(&receipt)
            .ok()
            .filter(|r| r.request_id == request_id)
            .ok_or_else(|| DatastoreError::InternalError("Invalid import receipt".into()))?;
        Ok((fingerprint, receipt))
    })
    .transpose()
}

fn read_setting_receipt(
    conn: &Connection,
    key: &str,
    request_id: &str,
) -> Result<Option<(String, DurableSettingReceipt)>, DatastoreError> {
    let row: Option<(String, String)> = conn.query_row(
        "SELECT fingerprint, receipt FROM aw_v1_setting_receipts WHERE key = ?1 AND request_id = ?2",
        rusqlite::params![key, request_id],
        |row| Ok((row.get(0)?, row.get(1)?)),
    ).optional().map_err(durable_sql_error)?;
    row.map(|(fingerprint, receipt)| {
        let receipt = serde_json::from_str::<DurableSettingReceipt>(&receipt)
            .ok()
            .filter(|r| r.request_id == request_id && r.key == key)
            .ok_or_else(|| DatastoreError::InternalError("Invalid setting receipt".into()))?;
        Ok((fingerprint, receipt))
    })
    .transpose()
}

impl Datastore {
    pub fn new(dbpath: String, legacy_import: bool) -> Self {
        Datastore::new_with_legacy_import_opts(
            dbpath,
            LegacyImportOptions {
                enabled: legacy_import,
                ..Default::default()
            },
        )
    }

    /// Like [`Datastore::new`], but with full control over the legacy
    /// import behavior (forcing it, overriding the lookup path). Used by
    /// `aw-server --import-legacy` / `--legacy-dbpath`.
    pub fn new_with_legacy_import_opts(
        dbpath: String,
        legacy_import_opts: LegacyImportOptions,
    ) -> Self {
        let method = DatastoreMethod::File(dbpath);
        Datastore::_new_internal(method, legacy_import_opts)
    }

    /// Open an existing database without writing to it.
    ///
    /// Uses `file:…?mode=ro&immutable=1`, never runs migrations, never sets
    /// `journal_mode`/`synchronous`. Returns `OldDbVersion` when
    /// `user_version` is outside
    /// `MIN_READ_COMPAT_DB_VERSION..=NEWEST_DB_VERSION` so a caller can skip
    /// that peer (ActivityWatch/aw-server-rust#693). Older versions in that
    /// range differ only in indexes, which queries adapt to.
    ///
    /// `immutable=1` means SQLite will not look at a peer's `-wal`/`-shm`.
    /// Committed-but-not-yet-checkpointed frames in that WAL are therefore
    /// invisible. aw-sync checkpoints on clean close, so the steady-state
    /// file is self-contained; this only bites mid-push. A stale-but-
    /// consistent snapshot is strictly better than a torn one, and dropping
    /// `immutable` would reintroduce `-shm` files in a foreign directory.
    pub fn open_read_only(dbpath: String) -> Result<Self, DatastoreError> {
        let version = probe_user_version(&dbpath)?;
        let supported = crate::MIN_READ_COMPAT_DB_VERSION..=crate::NEWEST_DB_VERSION;
        if !supported.contains(&version) {
            return Err(DatastoreError::OldDbVersion(format!(
                "Tried to open a database with an incompatible database version! \
                 Database has version {version} while the supported versions are {}..={}",
                crate::MIN_READ_COMPAT_DB_VERSION,
                crate::NEWEST_DB_VERSION
            )));
        }
        Ok(Datastore::_new_internal(
            DatastoreMethod::FileReadOnly(dbpath),
            LegacyImportOptions::default(),
        ))
    }

    /// Open a second, read-only handle on a database this process is also
    /// writing to, for serving reads (queries) without queueing behind the
    /// writer's worker. Unlike [`Datastore::open_read_only`] it shares the
    /// WAL, so it sees every committed transaction. Buckets created after
    /// opening are picked up on a cache miss or via
    /// [`Datastore::reload_buckets`].
    ///
    /// The writer must have finished initializing (migrations, legacy import)
    /// before this is called, e.g. by awaiting any request on it.
    pub fn open_reader(dbpath: String) -> Result<Self, DatastoreError> {
        // Not `probe_user_version`: that opens `immutable`, which ignores the
        // WAL, and right after a migration the new version is only in the WAL.
        let conn = open_reader_connection(&dbpath).map_err(|e| {
            DatastoreError::InternalError(format!("reader open failed for {dbpath}: {e}"))
        })?;
        let version: i32 = conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .map_err(|e| {
                DatastoreError::InternalError(format!("user_version read failed for {dbpath}: {e}"))
            })?;
        // In rollback-journal mode a reader's shared lock blocks the writer's
        // commit; only share the file when it is in WAL mode.
        let journal_mode: String = conn
            .pragma_query_value(None, "journal_mode", |row| row.get(0))
            .map_err(|e| {
                DatastoreError::InternalError(format!("journal_mode read failed for {dbpath}: {e}"))
            })?;
        drop(conn);
        if journal_mode != "wal" {
            return Err(DatastoreError::InternalError(format!(
                "Reader requires WAL mode, database is in journal_mode={journal_mode}"
            )));
        }
        if version != crate::NEWEST_DB_VERSION {
            return Err(DatastoreError::OldDbVersion(format!(
                "Reader expects a fully migrated database (version {}), found version {version}",
                crate::NEWEST_DB_VERSION
            )));
        }
        Ok(Datastore::_new_internal(
            DatastoreMethod::FileReader(dbpath),
            LegacyImportOptions::default(),
        ))
    }

    pub fn new_in_memory(legacy_import: bool) -> Self {
        let method = DatastoreMethod::Memory();
        Datastore::_new_internal(
            method,
            LegacyImportOptions {
                enabled: legacy_import,
                ..Default::default()
            },
        )
    }

    /// Create an encrypted datastore using SQLCipher.
    ///
    /// Requires the `encryption` or `encryption-vendored` feature flag.
    /// Build with: `cargo build --no-default-features --features encryption`
    #[cfg(any(feature = "encryption", feature = "encryption-vendored"))]
    pub fn new_encrypted(dbpath: String, key: String, legacy_import: bool) -> Self {
        Datastore::new_encrypted_with_legacy_import_opts(
            dbpath,
            key,
            LegacyImportOptions {
                enabled: legacy_import,
                ..Default::default()
            },
        )
    }

    /// Like [`Datastore::new_encrypted`], but with full control over the
    /// legacy import behavior. See [`Datastore::new_with_legacy_import_opts`].
    #[cfg(any(feature = "encryption", feature = "encryption-vendored"))]
    pub fn new_encrypted_with_legacy_import_opts(
        dbpath: String,
        key: String,
        legacy_import_opts: LegacyImportOptions,
    ) -> Self {
        let method = DatastoreMethod::FileEncrypted(dbpath, zeroize::Zeroizing::new(key));
        Datastore::_new_internal(method, legacy_import_opts)
    }

    fn _new_internal(method: DatastoreMethod, legacy_import_opts: LegacyImportOptions) -> Self {
        Self::spawn_worker(method, legacy_import_opts, None)
    }

    /// Открывает нативный профиль без legacy-импорта. Политика едина
    /// для всех клонов этого writer и устанавливается до первой команды.
    pub fn new_with_durable_policy(dbpath: String, policy: DurablePolicy) -> Self {
        Self::spawn_worker(
            DatastoreMethod::File(dbpath),
            LegacyImportOptions::default(),
            Some(policy),
        )
    }

    fn spawn_worker(
        method: DatastoreMethod,
        legacy_import_opts: LegacyImportOptions,
        policy: Option<DurablePolicy>,
    ) -> Self {
        let (requester, responder) =
            request_channel::channel::<Command, Result<Response, DatastoreError>>();
        let _thread = thread::spawn(move || {
            let mut di = DatastoreWorker::new(responder, legacy_import_opts);
            di.durable_policy = policy;
            di.work_loop(method);
        });
        Datastore { requester }
    }

    /// Send a command to the worker thread and wait for its response.
    ///
    /// Fails with `InternalError` instead of panicking when the worker thread
    /// is gone (e.g. it panicked on an earlier request), so callers such as
    /// HTTP endpoints can degrade to a 5xx response instead of crashing the
    /// request.
    fn request(&self, cmd: Command) -> Result<Response, DatastoreError> {
        let receiver = self.requester.request(cmd).map_err(|e| {
            DatastoreError::InternalError(format!(
                "Failed to send request, datastore worker is gone: {e:?}"
            ))
        })?;
        receiver.collect().map_err(|e| {
            DatastoreError::InternalError(format!(
                "Failed to receive response, datastore worker died while handling request: {e:?}"
            ))
        })?
    }

    pub fn create_bucket(&self, bucket: &Bucket) -> Result<(), DatastoreError> {
        let cmd = Command::CreateBucket(bucket.clone());
        _unwrap_empty_response(self.request(cmd)?)
    }

    pub fn delete_bucket(&self, bucket_id: &str) -> Result<(), DatastoreError> {
        let cmd = Command::DeleteBucket(bucket_id.to_string());
        _unwrap_empty_response(self.request(cmd)?)
    }

    pub fn get_bucket(&self, bucket_id: &str) -> Result<Bucket, DatastoreError> {
        let cmd = Command::GetBucket(bucket_id.to_string());
        match self.request(cmd)? {
            Response::Bucket(b) => Ok(b),
            _ => panic!("Invalid response"),
        }
    }

    pub fn get_buckets(&self) -> Result<HashMap<String, Bucket>, DatastoreError> {
        let cmd = Command::GetBuckets();
        match self.request(cmd)? {
            Response::BucketMap(bm) => Ok(bm),
            e => Err(DatastoreError::InternalError(format!(
                "Invalid response: {e:?}"
            ))),
        }
    }

    /// Write a consistent export to an empty temporary file. The file is
    /// returned only after serialization and flushing succeed. Event rows are
    /// serialized individually, including this worker's uncommitted writes.
    pub fn export_to_file(
        &self,
        bucket_id: Option<&str>,
        file: File,
    ) -> Result<(File, Option<String>), DatastoreError> {
        match self.request(Command::Export(bucket_id.map(str::to_owned), file))? {
            Response::Export(file, name) => Ok((file, name)),
            _ => panic!("Invalid response"),
        }
    }

    pub fn native_export(&self, bucket_id: Option<&str>) -> Result<Vec<u8>, DatastoreError> {
        match self.request(Command::NativeExport(bucket_id.map(str::to_owned)))? {
            Response::NativeExport(bytes) => Ok(bytes),
            _ => Err(DatastoreError::InternalError(
                "Invalid export response".into(),
            )),
        }
    }

    pub fn native_export_csv(
        &self,
        bucket_id: &str,
        start: Option<DateTime<Utc>>,
        end: Option<DateTime<Utc>>,
        limit: Option<u64>,
    ) -> Result<Vec<u8>, DatastoreError> {
        match self.request(Command::NativeExportCsv(
            bucket_id.to_owned(),
            start,
            end,
            limit,
        ))? {
            Response::NativeExport(bytes) => Ok(bytes),
            _ => Err(DatastoreError::InternalError(
                "Invalid export response".into(),
            )),
        }
    }

    /// Stream one bucket's events as CSV into `file`, one SQL row at a time.
    ///
    /// Same snapshot rules as [`Datastore::export_to_file`]: the worker writes
    /// including uncommitted events, and the file is returned only after
    /// serialization and flush succeed.
    pub fn export_csv_to_file(
        &self,
        bucket_id: &str,
        start: Option<DateTime<Utc>>,
        end: Option<DateTime<Utc>>,
        limit: Option<u64>,
        file: File,
    ) -> Result<File, DatastoreError> {
        match self.request(Command::ExportCsv(
            bucket_id.to_owned(),
            start,
            end,
            limit,
            file,
        ))? {
            Response::ExportCsv(file) => Ok(file),
            _ => panic!("Invalid response"),
        }
    }

    pub fn insert_events(
        &self,
        bucket_id: &str,
        events: &[Event],
    ) -> Result<Vec<Event>, DatastoreError> {
        let cmd = Command::InsertEvents(bucket_id.to_string(), events.to_vec());
        match self.request(cmd)? {
            Response::EventList(events) => Ok(events),
            _ => panic!("Invalid response"),
        }
    }

    /// Preview what the privacy filter would store for each event (`None` = dropped),
    /// without inserting anything. Lets callers compare an incoming event against stored
    /// (already filtered) events while the rules still run exactly once, on insert.
    pub fn filter_events(
        &self,
        bucket_id: &str,
        events: &[Event],
    ) -> Result<Vec<Option<Event>>, DatastoreError> {
        let cmd = Command::FilterEvents(bucket_id.to_string(), events.to_vec());
        match self.request(cmd)? {
            Response::FilteredEvents(events) => Ok(events),
            _ => panic!("Invalid response"),
        }
    }

    pub fn heartbeat(
        &self,
        bucket_id: &str,
        heartbeat: Event,
        pulsetime: f64,
    ) -> Result<Event, DatastoreError> {
        let cmd = Command::Heartbeat(bucket_id.to_string(), heartbeat, pulsetime);
        match self.request(cmd)? {
            Response::Event(e) => Ok(e),
            _ => panic!("Invalid response"),
        }
    }

    pub fn get_event(&self, bucket_id: &str, event_id: i64) -> Result<Event, DatastoreError> {
        let cmd = Command::GetEvent(bucket_id.to_string(), event_id);
        match self.request(cmd)? {
            Response::Event(el) => Ok(el),
            _ => panic!("Invalid response"),
        }
    }

    pub fn get_events(
        &self,
        bucket_id: &str,
        starttime_opt: Option<DateTime<Utc>>,
        endtime_opt: Option<DateTime<Utc>>,
        limit_opt: Option<u64>,
    ) -> Result<Vec<Event>, DatastoreError> {
        let cmd = Command::GetEvents(
            bucket_id.to_string(),
            starttime_opt,
            endtime_opt,
            limit_opt,
            false,
        );
        match self.request(cmd)? {
            Response::EventList(el) => Ok(el),
            _ => panic!("Invalid response"),
        }
    }

    pub fn get_events_unclipped(
        &self,
        bucket_id: &str,
        starttime_opt: Option<DateTime<Utc>>,
        endtime_opt: Option<DateTime<Utc>>,
        limit_opt: Option<u64>,
    ) -> Result<Vec<Event>, DatastoreError> {
        let cmd = Command::GetEvents(
            bucket_id.to_string(),
            starttime_opt,
            endtime_opt,
            limit_opt,
            true,
        );
        match self.request(cmd)? {
            Response::EventList(el) => Ok(el),
            _ => panic!("Invalid response"),
        }
    }

    pub fn get_event_count(
        &self,
        bucket_id: &str,
        starttime_opt: Option<DateTime<Utc>>,
        endtime_opt: Option<DateTime<Utc>>,
    ) -> Result<i64, DatastoreError> {
        let cmd = Command::GetEventCount(bucket_id.to_string(), starttime_opt, endtime_opt);
        match self.request(cmd)? {
            Response::Count(n) => Ok(n),
            _ => panic!("Invalid response"),
        }
    }

    pub fn get_event_page(
        &self,
        bucket_id: &str,
        start: Option<DateTime<Utc>>,
        end: Option<DateTime<Utc>>,
        limit: u64,
        after: Option<crate::EventCursor>,
    ) -> Result<Vec<Event>, DatastoreError> {
        match self.request(Command::GetEventPage(
            bucket_id.to_owned(),
            start,
            end,
            limit,
            after,
        ))? {
            Response::EventList(events) => Ok(events),
            _ => Err(DatastoreError::InternalError(
                "Unexpected page response".to_owned(),
            )),
        }
    }

    pub fn delete_events_by_id(
        &self,
        bucket_id: &str,
        event_ids: Vec<i64>,
    ) -> Result<(), DatastoreError> {
        let cmd = Command::DeleteEventsById(bucket_id.to_string(), event_ids);
        _unwrap_empty_response(self.request(cmd)?)
    }

    /// Re-read the bucket list (see [`Datastore::open_reader`]).
    pub fn reload_buckets(&self) -> Result<(), DatastoreError> {
        _unwrap_empty_response(self.request(Command::ReloadBuckets())?)
    }

    pub fn force_commit(&self) -> Result<(), DatastoreError> {
        let cmd = Command::ForceCommit();
        _unwrap_empty_response(self.request(cmd)?)
    }

    pub fn initialize_durable(&self) -> Result<(), DatastoreError> {
        _unwrap_empty_response(self.request(Command::InitializeDurable())?)
    }

    pub fn get_native_settings(&self) -> Result<HashMap<String, String>, DatastoreError> {
        match self.request(Command::GetNativeSettings())? {
            Response::KeyValues(values) => Ok(values),
            _ => Err(DatastoreError::InternalError(
                "Invalid settings response".into(),
            )),
        }
    }

    pub fn import_archive(
        &self,
        digest: String,
        expected: (usize, usize),
        parts: impl Iterator<Item = Result<DurableImportBucket, DatastoreError>> + Send + 'static,
    ) -> Result<(), DatastoreError> {
        _unwrap_empty_response(self.request(Command::ImportArchive(
            digest,
            expected,
            ArchiveParts(Box::new(parts)),
        ))?)
    }

    pub fn durable_import(
        &self,
        request_id: &str,
        fingerprint: &str,
        buckets: Vec<DurableImportBucket>,
    ) -> Result<DurableImportReceipt, DatastoreError> {
        match self.request(Command::DurableImport(
            request_id.into(),
            fingerprint.into(),
            buckets,
        ))? {
            Response::DurableImportReceipt(receipt) => Ok(receipt),
            _ => Err(DatastoreError::InternalError(
                "Invalid import response".into(),
            )),
        }
    }

    /// Атомарно публикует явно подтверждённый snapshot в локальную реплику.
    /// Receipt возвращается только после фиксации транзакции worker.
    pub fn durable_sync_publication(
        &self,
        publication: SyncPublication,
    ) -> Result<SyncReceipt, DatastoreError> {
        match self.request(Command::DurableSyncPublication(publication))? {
            Response::SyncReceipt(receipt) => Ok(receipt),
            _ => Err(DatastoreError::InternalError(
                "Invalid sync publication response".into(),
            )),
        }
    }

    pub fn get_durable_import_receipt(
        &self,
        request_id: &str,
    ) -> Result<DurableImportReceipt, DatastoreError> {
        match self.request(Command::GetDurableImportReceipt(request_id.into()))? {
            Response::DurableImportReceipt(receipt) => Ok(receipt),
            _ => Err(DatastoreError::InternalError(
                "Invalid import receipt response".into(),
            )),
        }
    }

    pub fn durable_write(
        &self,
        bucket: &str,
        request_id: &str,
        fingerprint: &str,
        mutation: DurableMutation,
    ) -> Result<DurableReceipt, DatastoreError> {
        match self.request(Command::DurableWrite(
            bucket.into(),
            request_id.into(),
            fingerprint.into(),
            mutation,
        ))? {
            Response::DurableReceipt(receipt) => Ok(receipt),
            _ => Err(DatastoreError::InternalError(
                "Invalid durable write response".into(),
            )),
        }
    }

    pub fn get_durable_receipt(
        &self,
        bucket: &str,
        request_id: &str,
    ) -> Result<DurableReceipt, DatastoreError> {
        match self.request(Command::GetDurableReceipt(bucket.into(), request_id.into()))? {
            Response::DurableReceipt(receipt) => Ok(receipt),
            _ => Err(DatastoreError::InternalError(
                "Invalid durable receipt response".into(),
            )),
        }
    }

    pub fn durable_setting_write(
        &self,
        key: &str,
        request_id: &str,
        fingerprint: &str,
        value: Option<String>,
    ) -> Result<DurableSettingReceipt, DatastoreError> {
        match self.request(Command::DurableSettingWrite(
            key.into(),
            request_id.into(),
            fingerprint.into(),
            value,
        ))? {
            Response::DurableSettingReceipt(receipt) => Ok(receipt),
            _ => Err(DatastoreError::InternalError(
                "Invalid durable setting response".into(),
            )),
        }
    }

    /// Проверка именно тем движком, который применяется в worker.
    pub fn validate_m6_privacy_rules(
        value: &serde_json::Value,
    ) -> Result<serde_json::Value, DatastoreError> {
        let rules: Vec<M6PrivacyRule> = serde_json::from_value(value.clone())
            .map_err(|_| DatastoreWorker::invalid_privacy_rule())?;
        DatastoreWorker::build_m6_privacy_engine(&rules)?;
        serde_json::to_value(rules).map_err(|_| DatastoreWorker::invalid_privacy_rule())
    }

    /// Согласованный snapshot политики, реально применяемой worker.
    pub fn get_m6_privacy_snapshot(&self) -> Result<String, DatastoreError> {
        match self.request(Command::GetM6PrivacySnapshot())? {
            Response::KeyValue(value) => Ok(value),
            _ => Err(DatastoreWorker::privacy_integrity_error()),
        }
    }

    pub fn get_durable_setting_receipt(
        &self,
        key: &str,
        request_id: &str,
    ) -> Result<DurableSettingReceipt, DatastoreError> {
        match self.request(Command::GetDurableSettingReceipt(
            key.into(),
            request_id.into(),
        ))? {
            Response::DurableSettingReceipt(receipt) => Ok(receipt),
            _ => Err(DatastoreError::InternalError(
                "Invalid durable setting receipt response".into(),
            )),
        }
    }

    pub fn get_key_values(&self, pattern: &str) -> Result<HashMap<String, String>, DatastoreError> {
        let cmd = Command::GetKeyValues(pattern.to_string());
        match self.request(cmd)? {
            Response::KeyValues(value) => Ok(value),
            _ => panic!("Invalid response"),
        }
    }

    pub fn get_key_value(&self, key: &str) -> Result<String, DatastoreError> {
        let cmd = Command::GetKeyValue(key.to_string());
        match self.request(cmd)? {
            Response::KeyValue(kv) => Ok(kv),
            _ => panic!("Invalid response"),
        }
    }

    pub fn set_key_value(&self, key: &str, data: &str) -> Result<(), DatastoreError> {
        let cmd = Command::SetKeyValue(key.to_string(), data.to_string());
        _unwrap_empty_response(self.request(cmd)?)
    }

    /// Writes a setting and acknowledges only after its transaction commits.
    /// Unlike a separate set/force_commit pair, no batch commit can intervene.
    pub fn set_key_value_and_commit(&self, key: &str, data: &str) -> Result<(), DatastoreError> {
        let cmd = Command::SetKeyValueAndCommit(key.to_string(), data.to_string());
        _unwrap_empty_response(self.request(cmd)?)
    }

    /// Replaces one top-level JSON object field and commits before success.
    ///
    /// The read and write run as one worker request, preserving other fields
    /// from earlier requests (including uncommitted writes in this batch).
    /// Missing keys, malformed JSON and non-object JSON start as an empty
    /// object. Database read/write/commit errors are returned to the caller.
    /// `field` is a literal key, not a dotted path or JSON Pointer.
    /// A later whole-value replacement can still overwrite this update.
    pub fn set_json_field_and_commit(
        &self,
        key: &str,
        field: &str,
        value: serde_json::Value,
    ) -> Result<(), DatastoreError> {
        _unwrap_empty_response(self.request(Command::SetJsonFieldAndCommit(
            key.to_owned(),
            field.to_owned(),
            value,
        ))?)
    }

    pub fn delete_key_value(&self, key: &str) -> Result<(), DatastoreError> {
        let cmd = Command::DeleteKeyValue(key.to_string());
        _unwrap_empty_response(self.request(cmd)?)
    }

    pub fn refresh_privacy_filter(&self) -> Result<(), DatastoreError> {
        _unwrap_empty_response(self.request(Command::RefreshPrivacyFilter())?)
    }

    /// Renames a bucket from `old_id` to `new_id`.
    pub fn rename_bucket(&self, old_id: &str, new_id: &str) -> Result<(), DatastoreError> {
        let cmd = Command::RenameBucket(old_id.to_string(), new_id.to_string());
        _unwrap_empty_response(self.request(cmd)?)
    }

    /// Migrates all buckets whose hostname is "unknown" or "Unknown" to `new_hostname`.
    /// Returns the number of buckets updated.
    pub fn migrate_hostname(&self, new_hostname: &str) -> Result<usize, DatastoreError> {
        let cmd = Command::MigrateHostname(new_hostname.to_string());
        match self.request(cmd)? {
            Response::Count(n) => Ok(n as usize),
            _ => Err(DatastoreError::InternalError(
                "Unexpected response to MigrateHostname command".to_string(),
            )),
        }
    }

    /// Migrates all buckets whose name starts with `aw-watcher-android-test` to use
    /// `aw-watcher-android` instead (e.g. debug-build buckets from older app versions).
    /// Returns the number of buckets updated.
    pub fn migrate_test_bucket_names(&self) -> Result<usize, DatastoreError> {
        let cmd = Command::MigrateTestBucketNames();
        match self.request(cmd)? {
            Response::Count(n) => Ok(n as usize),
            _ => Err(DatastoreError::InternalError(
                "Unexpected response to MigrateTestBucketNames command".to_string(),
            )),
        }
    }

    // Should block until worker has stopped
    pub fn close(&self) {
        info!("Sending close request to database");
        match self.request(Command::Close()) {
            Ok(Response::Empty()) => (),
            Ok(_) => panic!("Invalid response"),
            // Worker already gone means there is nothing left to close
            Err(e) => warn!("Error closing database: {e:?}"),
        }
    }
}

#[cfg(test)]
mod sqlite_readonly_uri_tests {
    use super::sqlite_readonly_uri;

    #[test]
    fn posix_absolute() {
        assert_eq!(
            sqlite_readonly_uri("/var/lib/activitywatch/peer.db"),
            "file:/var/lib/activitywatch/peer.db?mode=ro&immutable=1"
        );
    }

    #[test]
    #[cfg(not(windows))]
    fn posix_path_with_literal_backslash_is_not_rewritten() {
        // A backslash is a valid POSIX filename character. Windows
        // normalisation is cfg!(windows)-gated so this path is passed
        // through untouched on Linux/macOS.
        assert_eq!(
            sqlite_readonly_uri(r"/home/erik/we\ird.db"),
            r"file:/home/erik/we\ird.db?mode=ro&immutable=1"
        );
    }

    #[test]
    #[cfg(windows)]
    fn windows_drive_letter() {
        assert_eq!(
            sqlite_readonly_uri(r"C:\Users\bob\peer.db"),
            "file:///C:/Users/bob/peer.db?mode=ro&immutable=1"
        );
    }

    #[test]
    #[cfg(windows)]
    fn windows_unc() {
        assert_eq!(
            sqlite_readonly_uri(r"\\server\share\peer.db"),
            "file:////server/share/peer.db?mode=ro&immutable=1"
        );
    }
}

#[cfg(test)]
mod integrity_tests {
    use super::{quick_check, Datastore};
    use rusqlite::Connection;
    use std::io::{Seek, SeekFrom, Write};

    #[test]
    fn quick_check_passes_on_fresh_db() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fresh.db").to_str().unwrap().to_string();
        let ds = Datastore::new(path.clone(), false);
        ds.force_commit().unwrap();
        assert_eq!(quick_check(&path).unwrap(), Vec::<String>::new());
        ds.close();
    }

    #[test]
    fn quick_check_reports_corrupt_db() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("corrupt.db");
        {
            let mut conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE t (id INTEGER PRIMARY KEY, data TEXT);
                 CREATE INDEX t_data ON t (data);",
            )
            .unwrap();
            let tx = conn.transaction().unwrap();
            for i in 0..2000 {
                tx.execute(
                    "INSERT INTO t (data) VALUES (?1)",
                    [format!("row {i:0>64}")],
                )
                .unwrap();
            }
            tx.commit().unwrap();
        }
        // Overwrite a stretch of b-tree pages (not the header page) with garbage.
        let mut file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        file.seek(SeekFrom::Start(4096 * 3)).unwrap();
        file.write_all(&[0xAB; 4096 * 4]).unwrap();
        drop(file);

        let problems = quick_check(path.to_str().unwrap()).unwrap();
        assert!(!problems.is_empty(), "corruption went unreported");
    }

    #[test]
    fn close_truncates_wal_while_another_connection_is_open() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wal.db");
        let path_str = path.to_str().unwrap().to_string();
        let ds = Datastore::new(path_str.clone(), false);
        ds.set_key_value("test.key", "value").unwrap();
        ds.force_commit().unwrap();

        // A second open connection stops SQLite's last-close auto-checkpoint,
        // as a reader (aw-sync, the integrity check) would in production.
        // `Connection::open` is lazy: only a first read makes the reader take
        // its WAL-mode shared lock. Without it the worker's connection is the
        // last one and deletes the WAL when dropped, which races the assert
        // below (Close is acked before the connection drops).
        let reader = Connection::open(&path).unwrap();
        reader
            .query_row("SELECT count(*) FROM sqlite_master", [], |r| {
                r.get::<_, i64>(0)
            })
            .unwrap();
        let wal = dir.path().join("wal.db-wal");
        assert!(std::fs::metadata(&wal).unwrap().len() > 0);

        ds.close();
        assert_eq!(std::fs::metadata(&wal).unwrap().len(), 0);
    }
}
