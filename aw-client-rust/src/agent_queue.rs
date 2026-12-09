//! Локальная очередь явно переданных событий. Запись подтверждается только
//! после SQLite commit, удаление — после проверенного durable receipt.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::{params, Connection, OpenFlags, OptionalExtension, TransactionBehavior};

use crate::native::{valid_profile_id, NativeClient, NativeError, NativeReceipt, PreparedWrite};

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

pub struct AgentQueue {
    connection: Connection,
    profile_id: String,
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

fn validate_header(path: &Path) -> Result<(), QueueError> {
    let mut header = [0_u8; 100];
    File::open(path)?.read_exact(&mut header)?;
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
        match fs::create_dir(directory) {
            Ok(()) => (),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
            Err(error) => return Err(error.into()),
        }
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
        })
    }

    pub fn open(directory: &Path) -> Result<Self, QueueError> {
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
        }
        validate_header(&path)?;
        let connection = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        connection.busy_timeout(Duration::from_secs(1))?;
        let profile_id = read_identity(&connection)?;
        configure(&connection)?;
        Ok(Self {
            connection,
            profile_id,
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
        if client.expected_profile() != Some(self.profile_id.as_str()) {
            return Err(QueueError::ProfileMismatch);
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let entry: Option<(i64, String, String, Vec<u8>)> = tx
            .query_row(
                "SELECT sequence, bucket, request_id, body FROM pending ORDER BY sequence LIMIT 1",
                [],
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
    fn queue_persists_identity_and_rejects_conflicting_replay() {
        let directory = tempfile::tempdir().unwrap();
        let mut queue = AgentQueue::initialize(directory.path(), PROFILE).unwrap();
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
        let mut queue = AgentQueue::open(directory.path()).unwrap();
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
        let mut queue = AgentQueue::initialize(directory.path(), PROFILE).unwrap();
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
        assert!(matches!(queue.enqueue(&extra), Err(QueueError::Full)));
        assert_eq!(queue.status().unwrap().pending_batches, MAX_BATCHES);
    }

    #[test]
    fn initialization_does_not_adopt_other_files() {
        let directory = tempfile::tempdir().unwrap();
        fs::write(directory.path().join("existing.txt"), b"synthetic").unwrap();
        assert!(matches!(
            AgentQueue::initialize(directory.path(), PROFILE),
            Err(QueueError::ExistingDirectory)
        ));
        assert_eq!(
            fs::read(directory.path().join("existing.txt")).unwrap(),
            b"synthetic"
        );
    }
}
