//! Локальная очередь явно переданных событий. Запись подтверждается только
//! после SQLite commit, удаление — после проверенного durable receipt.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::{params, Connection, OpenFlags, OptionalExtension, TransactionBehavior};

use crate::native::{valid_profile_id, NativeClient, NativeError, NativeReceipt, PreparedWrite};
#[cfg(windows)]
use crate::single_instance::windows_privacy;

const APPLICATION_ID: i32 = 0x41575131;
const SCHEMA_VERSION: i32 = 1;
const FILE_NAME: &str = "queue.sqlite3";
const MAX_BATCHES: u64 = 256;
const MAX_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum QueueError {
    #[error("Queue directory must be an absolute, dedicated directory")]
    InvalidDirectory,
    #[error("Queue already exists or contains other files")]
    ExistingDirectory,
    #[error("Queue database or profile identity is invalid")]
    InvalidQueue,
    #[error("Queue is bound to another native profile")]
    ProfileMismatch,
    #[error("Queue quota exceeded; pending batches were retained")]
    Full,
    #[error("Request identity conflicts with an existing pending batch")]
    Conflict,
    #[error("Pending batch is incompatible with the selected collection policy; it was retained")]
    PolicyBlocked,
    #[error("Queue filesystem operation failed")]
    Io(#[from] io::Error),
    #[error("Queue database operation failed")]
    Database(#[from] rusqlite::Error),
    #[error(transparent)]
    Native(#[from] NativeError),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueueStatus {
    pub pending_batches: u64,
    pub pending_bytes: u64,
}

impl QueueStatus {
    #[cfg(any(windows, test))]
    pub(crate) fn has_room_for(&self, writes: &[PreparedWrite]) -> bool {
        self.pending_batches.saturating_add(writes.len() as u64) <= MAX_BATCHES
            && writes.iter().fold(self.pending_bytes, |total, write| {
                total.saturating_add(write.body_len() as u64)
            }) <= MAX_BYTES
    }
}

pub struct AgentQueue {
    connection: Connection,
    profile_id: String,
    // Удерживаем проверенные объекты без FILE_SHARE_DELETE до закрытия SQLite.
    #[cfg(windows)]
    _database: File,
    #[cfg(windows)]
    _directory: File,
}

fn database_path(directory: &Path) -> Result<PathBuf, QueueError> {
    if !directory.is_absolute() || !fs::symlink_metadata(directory)?.file_type().is_dir() {
        return Err(QueueError::InvalidDirectory);
    }
    Ok(directory.canonicalize()?.join(FILE_NAME))
}

fn configure(connection: &Connection) -> Result<(), QueueError> {
    connection.busy_timeout(Duration::from_secs(1))?;
    connection.pragma_update(None, "synchronous", "FULL")?;
    Ok(())
}

fn validate_header(mut file: &File) -> Result<(), QueueError> {
    let mut header = [0_u8; 100];
    file.read_exact(&mut header)?;
    // Проверяем неизменяемые поля до открытия writer. Read-only SQLite
    // не сможет восстановить hot rollback journal после аварии процесса.
    if &header[..16] != b"SQLite format 3\0"
        || header[60..64] != SCHEMA_VERSION.to_be_bytes()
        || header[68..72] != APPLICATION_ID.to_be_bytes()
    {
        return Err(QueueError::InvalidQueue);
    }
    Ok(())
}

fn read_identity(connection: &Connection) -> Result<String, QueueError> {
    let application_id: i32 =
        connection.pragma_query_value(None, "application_id", |row| row.get(0))?;
    let schema_version: i32 =
        connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
    if application_id != APPLICATION_ID || schema_version != SCHEMA_VERSION {
        return Err(QueueError::InvalidQueue);
    }
    let profile_id: String = connection.query_row(
        "SELECT profile_id FROM queue_identity WHERE singleton = 1",
        [],
        |row| row.get(0),
    )?;
    if !valid_profile_id(&profile_id) {
        return Err(QueueError::InvalidQueue);
    }
    Ok(profile_id)
}

fn status(connection: &Connection) -> Result<QueueStatus, QueueError> {
    Ok(connection.query_row(
        "SELECT count(*), coalesce(sum(length(body)), 0) FROM pending",
        [],
        |row| {
            Ok(QueueStatus {
                pending_batches: row.get(0)?,
                pending_bytes: row.get(1)?,
            })
        },
    )?)
}

impl AgentQueue {
    pub fn initialize(directory: &Path, profile_id: &str) -> Result<Self, QueueError> {
        if !directory.is_absolute() {
            return Err(QueueError::InvalidDirectory);
        }
        if !valid_profile_id(profile_id) {
            return Err(QueueError::InvalidQueue);
        }
        #[cfg(not(windows))]
        match fs::create_dir(directory) {
            Ok(()) => (),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
            Err(error) => return Err(error.into()),
        }
        #[cfg(windows)]
        let directory_guard = windows_privacy::create_directory(directory)?;
        let path = database_path(directory)?;
        if fs::read_dir(directory)?.next().is_some() {
            return Err(QueueError::ExistingDirectory);
        }
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        #[cfg(windows)]
        let database = windows_privacy::open_file(&path, &mut options)?;
        #[cfg(not(windows))]
        drop(options.open(&path)?);
        let mut connection = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        configure(&connection)?;
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.pragma_update(None, "application_id", APPLICATION_ID)?;
        tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        tx.execute_batch(
            "CREATE TABLE queue_identity (
                singleton INTEGER PRIMARY KEY CHECK(singleton = 1), profile_id TEXT NOT NULL
             );
             CREATE TABLE pending (
                sequence INTEGER PRIMARY KEY,
                bucket TEXT NOT NULL,
                request_id TEXT NOT NULL,
                body BLOB NOT NULL CHECK(length(body) <= 262144),
                UNIQUE(bucket, request_id)
             );",
        )?;
        tx.execute("INSERT INTO queue_identity VALUES (1, ?1)", [profile_id])?;
        tx.commit()?;
        Ok(Self {
            connection,
            profile_id: profile_id.to_owned(),
            #[cfg(windows)]
            _database: database,
            #[cfg(windows)]
            _directory: directory_guard,
        })
    }

    pub fn open(directory: &Path) -> Result<Self, QueueError> {
        #[cfg(windows)]
        let directory_guard = windows_privacy::directory(directory)?;
        let path = database_path(directory)?;
        if !fs::symlink_metadata(&path)?.file_type().is_file() {
            return Err(QueueError::InvalidQueue);
        }
        for entry in fs::read_dir(directory)? {
            let entry = entry?;
            if !entry.file_type()?.is_file()
                || !matches!(
                    entry.file_name().to_str(),
                    Some(
                        FILE_NAME
                            | "queue.sqlite3-journal"
                            | "queue.sqlite3-wal"
                            | "queue.sqlite3-shm"
                    )
                )
            {
                return Err(QueueError::InvalidQueue);
            }
            #[cfg(windows)]
            if entry.file_name() != FILE_NAME {
                windows_privacy::check_sidecar(&entry.path())?;
            }
        }
        #[cfg(windows)]
        let database = windows_privacy::open_file(&path, OpenOptions::new().read(true))?;
        #[cfg(windows)]
        validate_header(&database)?;
        #[cfg(not(windows))]
        validate_header(&File::open(&path)?)?;
        let connection = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        connection.busy_timeout(Duration::from_secs(1))?;
        let profile_id = read_identity(&connection)?;
        configure(&connection)?;
        Ok(Self {
            connection,
            profile_id,
            #[cfg(windows)]
            _database: database,
            #[cfg(windows)]
            _directory: directory_guard,
        })
    }

    pub fn profile_id(&self) -> &str {
        &self.profile_id
    }

    pub fn status(&self) -> Result<QueueStatus, QueueError> {
        status(&self.connection)
    }

    /// Возвращает false при повторной постановке идентичной операции.
    pub fn enqueue(&mut self, write: &PreparedWrite) -> Result<bool, QueueError> {
        let (bucket, body) = write.event_payload()?;
        let request_id = write.request_id();
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing: Option<Vec<u8>> = tx
            .query_row(
                "SELECT body FROM pending WHERE bucket = ?1 AND request_id = ?2",
                params![bucket, request_id],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(existing) = existing {
            if existing != body {
                return Err(QueueError::Conflict);
            }
            return Ok(false);
        }
        let current = status(&tx)?;
        if current.pending_batches >= MAX_BATCHES
            || current.pending_bytes.saturating_add(body.len() as u64) > MAX_BYTES
        {
            return Err(QueueError::Full);
        }
        tx.execute(
            "INSERT INTO pending (bucket, request_id, body) VALUES (?1, ?2, ?3)",
            params![bucket, request_id, body],
        )?;
        tx.commit()?;
        Ok(true)
    }

    /// Один FIFO batch за вызов. Блокировка writer удерживается в пределах
    /// конечного HTTP timeout, чтобы два процесса не удаляли одну запись.
    pub fn flush_one(
        &mut self,
        client: &NativeClient,
    ) -> Result<Option<NativeReceipt>, QueueError> {
        self.flush_one_if(client, |_, _| true)
    }

    /// Проверка политики выполняется под той же транзакцией перед отправкой.
    /// Несовместимый head сохраняется, порядок FIFO не меняется.
    pub(crate) fn flush_one_if(
        &mut self,
        client: &NativeClient,
        permitted: impl FnOnce(&str, &[u8]) -> bool,
    ) -> Result<Option<NativeReceipt>, QueueError> {
        self.flush_selected(client, None, permitted)
    }

    /// Очереди выключенных модулей остаются на диске. Среди разрешённых
    /// модулей сохраняем FIFO и повторно проверяем политику перед отправкой.
    pub(crate) fn flush_selected(
        &mut self,
        client: &NativeClient,
        enabled: Option<&[&str]>,
        permitted: impl FnOnce(&str, &[u8]) -> bool,
    ) -> Result<Option<NativeReceipt>, QueueError> {
        if client.expected_profile() != Some(self.profile_id.as_str()) {
            return Err(QueueError::ProfileMismatch);
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let entry: Option<(i64, String, String, Vec<u8>)> = tx
            .query_row(
                "SELECT sequence, bucket, request_id, body FROM pending
                 WHERE ?1 OR bucket IN (?2, ?3, ?4) ORDER BY sequence LIMIT 1",
                rusqlite::params![
                    enabled.is_none(),
                    enabled.and_then(|items| items.first().copied()),
                    enabled.and_then(|items| items.get(1).copied()),
                    enabled.and_then(|items| items.get(2).copied())
                ],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()?;
        let Some((sequence, bucket, request_id, body)) = entry else {
            return Ok(None);
        };
        let write = PreparedWrite::restore_events(&bucket, &body)?;
        if write.request_id() != request_id {
            return Err(QueueError::InvalidQueue);
        }
        if !permitted(&bucket, &body) {
            return Err(QueueError::PolicyBlocked);
        }
        let receipt = client.send(&write)?;
        if tx.execute("DELETE FROM pending WHERE sequence = ?1", [sequence])? != 1 {
            return Err(QueueError::InvalidQueue);
        }
        tx.commit()?;
        Ok(Some(receipt))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aw_models::Event;

    const PROFILE: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn disabled_collector_does_not_block_an_independent_queue() {
        let directory = tempfile::tempdir().unwrap();
        let mut queue = AgentQueue::initialize(&directory.path().join("queue"), PROFILE).unwrap();
        for bucket in ["window", "afk"] {
            let batch = PreparedWrite::events(bucket, "stable", &[Event::default()]).unwrap();
            queue.enqueue(&batch).unwrap();
        }
        let client = NativeClient::for_profile(1, PROFILE).unwrap();
        let mut seen = String::new();
        let result = queue.flush_selected(&client, Some(&["afk"]), |bucket, _| {
            seen = bucket.to_owned();
            false
        });
        assert!(matches!(result, Err(QueueError::PolicyBlocked)));
        assert_eq!(seen, "afk");
        assert_eq!(queue.status().unwrap().pending_batches, 2);
    }

    #[test]
    fn policy_block_preserves_pending_head() {
        let directory = tempfile::tempdir().unwrap();
        let mut queue = AgentQueue::initialize(&directory.path().join("queue"), PROFILE).unwrap();
        let batch = PreparedWrite::events("local.test", "stable", &[Event::default()]).unwrap();
        assert!(queue.enqueue(&batch).unwrap());
        let client = NativeClient::for_profile(1, PROFILE).unwrap();
        assert!(matches!(
            queue.flush_one_if(&client, |_, _| false),
            Err(QueueError::PolicyBlocked)
        ));
        assert_eq!(queue.status().unwrap().pending_batches, 1);
    }

    #[test]
    fn queue_persists_identity_and_rejects_conflicting_replay() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("queue");
        let mut queue = AgentQueue::initialize(&path, PROFILE).unwrap();
        let event = Event::default();
        let write =
            PreparedWrite::events("local.test", "stable", std::slice::from_ref(&event)).unwrap();
        assert!(queue.enqueue(&write).unwrap());
        assert!(!queue.enqueue(&write).unwrap());
        let mut changed = event;
        changed
            .data
            .insert("synthetic".into(), serde_json::json!(true));
        let conflicting = PreparedWrite::events("local.test", "stable", &[changed]).unwrap();
        assert!(matches!(
            queue.enqueue(&conflicting),
            Err(QueueError::Conflict)
        ));
        drop(queue);
        let mut queue = AgentQueue::open(&path).unwrap();
        assert_eq!(queue.profile_id(), PROFILE);
        assert_eq!(queue.status().unwrap().pending_batches, 1);
        let unbound = NativeClient::new(1).unwrap();
        assert!(matches!(
            queue.flush_one(&unbound),
            Err(QueueError::ProfileMismatch)
        ));
        let other = NativeClient::for_profile(1, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").unwrap();
        assert!(matches!(
            queue.flush_one(&other),
            Err(QueueError::ProfileMismatch)
        ));
        assert_eq!(queue.status().unwrap().pending_batches, 1);
    }

    #[test]
    fn quota_keeps_all_existing_pending_batches() {
        let directory = tempfile::tempdir().unwrap();
        let mut queue = AgentQueue::initialize(&directory.path().join("queue"), PROFILE).unwrap();
        let event = Event::default();
        for index in 0..MAX_BATCHES {
            let write = PreparedWrite::events(
                "local.test",
                &format!("request-{index}"),
                std::slice::from_ref(&event),
            )
            .unwrap();
            assert!(queue.enqueue(&write).unwrap());
        }
        let extra = PreparedWrite::events("local.test", "extra", &[event]).unwrap();
        assert!(!queue
            .status()
            .unwrap()
            .has_room_for(std::slice::from_ref(&extra)));
        assert!(!QueueStatus {
            pending_batches: 0,
            pending_bytes: MAX_BYTES
        }
        .has_room_for(std::slice::from_ref(&extra)));
        assert!(matches!(queue.enqueue(&extra), Err(QueueError::Full)));
        assert_eq!(queue.status().unwrap().pending_batches, MAX_BATCHES);
    }

    #[test]
    fn byte_quota_is_exact_and_rejects_overflow_without_losing_batches() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("queue");
        let mut queue = AgentQueue::initialize(&path, PROFILE).unwrap();
        let target = 256 * 1024;
        let make_write = |index: usize, size: usize| {
            let id = format!("byte-{index:03}");
            let mut event = Event::default();
            event.data.insert("fixture".into(), serde_json::json!(""));
            let overhead = PreparedWrite::events("local.test", &id, &[event.clone()])
                .unwrap()
                .body_len();
            event.data.insert(
                "fixture".into(),
                serde_json::json!("x".repeat(size - overhead)),
            );
            let write = PreparedWrite::events("local.test", &id, &[event]).unwrap();
            assert_eq!(write.body_len(), size);
            write
        };
        let batches = MAX_BYTES as usize / target;
        for index in 0..batches - 1 {
            assert!(queue.enqueue(&make_write(index, target)).unwrap());
        }
        let before = queue.status().unwrap();
        assert_eq!(before.pending_bytes, MAX_BYTES - target as u64);
        let last = make_write(batches - 1, target - 1023);
        assert!(before.has_room_for(std::slice::from_ref(&last)));
        assert!(queue.enqueue(&last).unwrap());
        let before_overflow = queue.status().unwrap();
        assert_eq!(before_overflow.pending_bytes, MAX_BYTES - 1023);
        let extra = make_write(batches, 1024);
        assert!(!before_overflow.has_room_for(std::slice::from_ref(&extra)));
        assert!(matches!(queue.enqueue(&extra), Err(QueueError::Full)));
        assert_eq!(queue.status().unwrap(), before_overflow);
        let almost_full = make_write(batches + 1, 1022);
        assert!(queue.enqueue(&almost_full).unwrap());
        let almost = queue.status().unwrap();
        assert_eq!(almost.pending_bytes, MAX_BYTES - 1);
        assert_eq!(queue.status().unwrap(), almost);
        assert!(!queue.enqueue(&almost_full).unwrap());
        drop(queue);
        assert_eq!(AgentQueue::open(&path).unwrap().status().unwrap(), almost);

        let exact_path = directory.path().join("exact");
        let mut exact = AgentQueue::initialize(&exact_path, PROFILE).unwrap();
        for index in 0..batches {
            assert!(exact.enqueue(&make_write(index, target)).unwrap());
        }
        let full = exact.status().unwrap();
        assert_eq!(full.pending_bytes, MAX_BYTES);
        assert_eq!(full.pending_batches, batches as u64);
        assert!(!full.has_room_for(std::slice::from_ref(&extra)));
        assert!(matches!(exact.enqueue(&extra), Err(QueueError::Full)));
        assert_eq!(exact.status().unwrap(), full);
        drop(exact);
        assert_eq!(
            AgentQueue::open(&exact_path).unwrap().status().unwrap(),
            full
        );
    }

    #[test]
    fn initialization_does_not_adopt_other_files() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("queue");
        #[cfg(windows)]
        let _guard = windows_privacy::create_directory(&path).unwrap();
        #[cfg(not(windows))]
        fs::create_dir(&path).unwrap();
        fs::write(path.join("existing.txt"), b"synthetic").unwrap();
        assert!(matches!(
            AgentQueue::initialize(&path, PROFILE),
            Err(QueueError::ExistingDirectory)
        ));
        assert_eq!(fs::read(path.join("existing.txt")).unwrap(), b"synthetic");
    }
}
