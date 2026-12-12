use std::cmp::Reverse;
use std::collections::HashSet;

use aw_models::Bucket;
use chrono::{DateTime, Duration, Utc};
use rusqlite::Transaction;

use super::{insert_receipt, DatastoreWorker, DurableImportBucket};
use crate::{DatastoreError, DatastoreInstance};

fn invalid() -> DatastoreError {
    DatastoreError::InvalidEvent("invalid archive part".into())
}

fn limit() -> DatastoreError {
    DatastoreError::InvalidEvent("import exceeds limits".into())
}

#[derive(Default)]
struct ArchiveState {
    parts: usize,
    events: usize,
    names: HashSet<String>,
    current: Option<Bucket>,
    last: Option<(Reverse<DateTime<Utc>>, Duration)>,
}

impl ArchiveState {
    // Порядок имён после обезличивания может отличаться от исходного.
    // Каждому имени соответствует одна непрерывная группа частей.
    fn accept(&mut self, part: &DurableImportBucket) -> Result<bool, DatastoreError> {
        if self.parts >= 4096
            || part.events.len() > 4096
            || part.events.len() > 1_000_000 - self.events
        {
            return Err(limit());
        }
        part.validate()?;
        let bucket = &part.bucket;
        if bucket.metadata.start.is_some() || bucket.metadata.end.is_some() {
            return Err(invalid());
        }
        let first = self.names.insert(bucket.id.clone());
        if first {
            if self.names.len() > 128 {
                return Err(limit());
            }
            self.current = Some(bucket.clone());
            self.last = None;
        } else {
            let previous = self.current.as_ref().ok_or_else(invalid)?;
            if previous.id != bucket.id
                || previous._type != bucket._type
                || previous.client != bucket.client
                || previous.hostname != bucket.hostname
                || previous.created != bucket.created
                || previous.data != bucket.data
                || self.last.is_none()
                || part.events.is_empty()
            {
                return Err(invalid());
            }
        }
        for event in &part.events {
            // При равном начале порядок конца совпадает с порядком длительности.
            // Равные ключи допустимы, исходные ID удалены по P07.
            let key = (Reverse(event.timestamp), event.duration);
            if event.id.is_some() || self.last.is_some_and(|last| key < last) {
                return Err(invalid());
            }
            self.last = Some(key);
        }
        self.parts += 1;
        self.events += part.events.len();
        Ok(first)
    }
}

impl DatastoreWorker {
    /// Вызывается внутри savepoint writer. Engine проверяет манифест, размер,
    /// количество и SHA-256 всех частей до вызова, включая повтор запроса.
    /// Обрыв при повторном чтении должен поступать как Err, а не конец итератора.
    pub(super) fn import_archive(
        &mut self,
        ds: &mut DatastoreInstance,
        tx: &Transaction,
        digest: &str,
        expected: (usize, usize),
        parts: &mut dyn Iterator<Item = Result<DurableImportBucket, DatastoreError>>,
    ) -> Result<(), DatastoreError> {
        if digest.len() != 64 || !digest.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(DatastoreError::InvalidEvent(
                "invalid archive digest".into(),
            ));
        }
        let digest = digest.to_ascii_lowercase();
        // Ключ длиннее 64 байт, поэтому не пересекается с request_id малого JSON.
        // Существующий журнал проверяется при резервном копировании и восстановлении.
        let key = format!("archive:{digest}");
        if let Some((previous, _)) = super::read_import_receipt(tx, &key)? {
            return if previous == digest {
                Ok(())
            } else {
                Err(invalid())
            };
        }

        self.reload_privacy_engine(ds, tx);
        if self.privacy_integrity_failed {
            return Err(Self::privacy_integrity_error());
        }
        let mut state = ArchiveState::default();
        for part in parts {
            let part = part?;
            let first = state.accept(&part)?;
            if let Some(policy) = self.durable_policy {
                (policy.check_batch)(&part.bucket, &part.events)?;
            }
            let id = part.bucket.id.clone();
            if first {
                ds.create_bucket(tx, part.bucket)?;
                self.last_heartbeat.remove(&id);
            }
            // Сверяем размер с сохранённой датой создания, включая следующие части.
            let capacity = crate::archive_export::import_capacity(&ds.get_bucket(&id)?)?;
            // Замена значений может увеличить размер данных. Ограничиваем
            // число уже отфильтрованных событий, ожидающих записи.
            let checked = self
                .durable_policy
                .map(|policy| ds.policy_bucket(tx, &id).map(|bucket| (policy, bucket)))
                .transpose()?;
            let mut events = part.events.into_iter();
            while !events.as_slice().is_empty() {
                let mut filtered = Vec::with_capacity(events.len().min(64));
                for event in events.by_ref().take(64) {
                    let stored = self
                        .privacy_engine
                        .filter_event(&id, event)
                        .ok_or_else(|| {
                            DatastoreError::InvalidEvent("import rejected by privacy policy".into())
                        })?;
                    super::check_import_size(&stored, capacity)?;
                    filtered.push(stored);
                }
                if let Some((policy, bucket)) = &checked {
                    (policy.check_batch)(bucket, &filtered)?;
                }
                ds.insert_events(tx, &id, filtered)?;
            }
        }
        if state.parts == 0 || (state.parts, state.events) != expected {
            return Err(invalid());
        }
        let receipt = super::DurableImportReceipt {
            request_id: key.clone(),
            event_ids: Default::default(),
        };
        let encoded = serde_json::to_string(&receipt).map_err(|_| invalid())?;
        insert_receipt(
            tx,
            "INSERT INTO aw_v1_import_receipts (request_id,fingerprint,receipt) VALUES (?1,?2,?3)",
            rusqlite::params![key, digest, encoded],
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::worker::{ArchiveParts, Command, LegacyImportOptions, PRIVACY_FILTERS_KEY};
    use crate::DurablePolicy;
    use aw_models::Event;
    use rusqlite::Connection;
    use serde_json::json;

    fn worker() -> DatastoreWorker {
        let (_, receiver) = crate::request_channel::channel();
        DatastoreWorker::new(receiver, LegacyImportOptions::default())
    }

    fn part(id: &str, times: &[i64]) -> DurableImportBucket {
        DurableImportBucket {
            bucket: Bucket {
                id: id.into(),
                bid: None,
                _type: "activity".into(),
                client: "test".into(),
                hostname: "host".into(),
                created: Some(DateTime::from_timestamp_nanos(42)),
                data: serde_json::from_value(json!({"unknown": ["тест", 7]})).unwrap(),
                metadata: Default::default(),
                events: None,
                last_updated: None,
            },
            events: times
                .iter()
                .map(|&ns| {
                    Event::new(
                        DateTime::from_timestamp_nanos(ns),
                        Duration::nanoseconds(7),
                        serde_json::from_value(json!({"title":"value"})).unwrap(),
                    )
                })
                .collect(),
        }
    }

    fn command(parts: Vec<Result<DurableImportBucket, DatastoreError>>) -> Command {
        let expected = (
            parts.len(),
            parts.iter().flatten().map(|p| p.events.len()).sum(),
        );
        Command::ImportArchive(
            "ab".repeat(32),
            expected,
            ArchiveParts(Box::new(parts.into_iter())),
        )
    }

    #[test]
    fn replay_after_reopen_keeps_ids_bounds_and_multiplicity() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("import.sqlite");
        {
            let mut conn = Connection::open(&path).unwrap();
            let mut ds = DatastoreInstance::new(&conn, true).unwrap();
            let tx = conn.transaction().unwrap();
            tx.execute_batch("CREATE TABLE IF NOT EXISTS aw_v1_import_receipts (
                request_id TEXT PRIMARY KEY NOT NULL, fingerprint TEXT NOT NULL, receipt TEXT NOT NULL
            ) WITHOUT ROWID").unwrap();
            let request = command(vec![
                Ok(part("a", &[10, 10])),
                Ok(part("a", &[-5])),
                Ok(part("b", &[])),
            ]);
            worker().execute_request(request, &mut ds, &tx).unwrap();
            tx.commit().unwrap();
        }
        let mut conn = Connection::open(&path).unwrap();
        let mut ds = DatastoreInstance::new(&conn, false).unwrap();
        let tx = conn.transaction().unwrap();
        tx.execute_batch("CREATE TABLE IF NOT EXISTS aw_v1_import_receipts (
                request_id TEXT PRIMARY KEY NOT NULL, fingerprint TEXT NOT NULL, receipt TEXT NOT NULL
            ) WITHOUT ROWID").unwrap();
        worker()
            .import_archive(
                &mut ds,
                &tx,
                &"AB".repeat(32),
                (3, 3),
                &mut std::iter::empty(),
            )
            .unwrap();
        tx.commit().unwrap();
        let events = ds.get_events(&conn, "a", None, None, None).unwrap();
        assert_eq!(events.len(), 3);
        assert!(events
            .iter()
            .all(|e| e.duration == Duration::nanoseconds(7)));
        let ids = events.iter().map(|e| e.id.unwrap()).collect::<HashSet<_>>();
        assert_eq!(ids, HashSet::from([1, 2, 3]));
        let bucket = ds.get_bucket("a").unwrap();
        assert_eq!(
            bucket.metadata.start,
            Some(DateTime::from_timestamp_nanos(-5))
        );
        assert_eq!(
            bucket.metadata.end,
            Some(DateTime::from_timestamp_nanos(17))
        );
        assert_eq!(bucket.data, part("a", &[]).bucket.data);
        assert!(ds.get_bucket("b").unwrap().metadata.start.is_none());
        assert_eq!(
            conn.query_row("SELECT count(*) FROM aw_v1_import_receipts", [], |row| row
                .get::<_, i64>(
                0
            ))
            .unwrap(),
            1
        );
    }

    #[test]
    fn streamed_import_reexports_exact_nanoseconds_across_parts() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("precision.sqlite");
        let mut conn = Connection::open(&path).unwrap();
        let mut ds = DatastoreInstance::new(&conn, true).unwrap();
        let tx = conn.transaction().unwrap();
        tx.execute_batch("CREATE TABLE IF NOT EXISTS aw_v1_import_receipts (
                request_id TEXT PRIMARY KEY NOT NULL, fingerprint TEXT NOT NULL, receipt TEXT NOT NULL
            ) WITHOUT ROWID").unwrap();
        // Это число уже нельзя точно представить в f64.
        ds.insert_key_value(&tx, "internal.native.profile_id", "test")
            .unwrap();
        const NANOS: i64 = (1 << 53) + 1;
        let mut parts = [4096, 1].into_iter().map(|count| {
            let mut item = part("a", &vec![-1; count]);
            for event in &mut item.events {
                event.duration = Duration::nanoseconds(NANOS);
            }
            Ok(item)
        });
        worker()
            .import_archive(&mut ds, &tx, &"cd".repeat(32), (2, 4097), &mut parts)
            .unwrap();
        tx.commit().unwrap();
        let mut reader =
            Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        let mut sizes = Vec::new();
        crate::export_archive(&mut reader, "test", Some("a"), |bytes| {
            let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            let events = value["buckets"]["a"]["events"].as_array().unwrap();
            sizes.push(events.len());
            for event in events {
                assert_eq!(event["timestamp"], "1969-12-31T23:59:59.999999999Z");
                assert_eq!(event["duration_ns"], NANOS.to_string());
                assert_eq!(event["data"]["title"], "value");
            }
            Ok(())
        })
        .unwrap();
        assert_eq!(sizes, [4096, 1]);
    }

    #[test]
    fn invalid_tail_or_interruption_rolls_back_only_the_archive() {
        let mut conn = Connection::open_in_memory().unwrap();
        let mut ds = DatastoreInstance::new(&conn, true).unwrap();
        let tx = conn.transaction().unwrap();
        tx.execute_batch("CREATE TABLE IF NOT EXISTS aw_v1_import_receipts (
                request_id TEXT PRIMARY KEY NOT NULL, fingerprint TEXT NOT NULL, receipt TEXT NOT NULL
            ) WITHOUT ROWID").unwrap();
        let mut writer = worker();
        ds.create_bucket(&tx, part("existing", &[]).bucket).unwrap();
        let short = Command::ImportArchive(
            "ab".repeat(32),
            (2, 2),
            ArchiveParts(Box::new(std::iter::once(Ok(part("a", &[1]))))),
        );
        assert!(writer.execute_request(short, &mut ds, &tx).is_err());
        assert!(ds.get_bucket("a").is_err());
        let mut bad = part("a", &[0]);
        bad.events[0].duration = Duration::nanoseconds(-1);
        for tail in [
            Ok(bad),
            Err(DatastoreError::MpscError),
            Ok(part("existing", &[0])),
        ] {
            let request = command(vec![Ok(part("a", &[1])), tail]);
            assert!(writer.execute_request(request, &mut ds, &tx).is_err());
            assert!(!writer.rollback);
            assert!(ds.get_bucket("a").is_err());
            assert!(ds.get_bucket("existing").is_ok());
            assert_eq!(
                tx.query_row("SELECT count(*) FROM events", [], |row| row
                    .get::<_, i64>(0))
                    .unwrap(),
                0
            );
        }
        writer
            .execute_request(command(vec![Ok(part("a", &[1]))]), &mut ds, &tx)
            .unwrap();
        tx.commit().unwrap();
        assert_eq!(
            ds.get_events(&conn, "a", None, None, None).unwrap().len(),
            1
        );
    }

    #[test]
    fn ignored_receipt_cannot_commit_events() {
        let mut conn = Connection::open_in_memory().unwrap();
        let mut ds = DatastoreInstance::new(&conn, true).unwrap();
        let tx = conn.transaction().unwrap();
        tx.execute_batch("CREATE TABLE IF NOT EXISTS aw_v1_import_receipts (
                request_id TEXT PRIMARY KEY NOT NULL, fingerprint TEXT NOT NULL, receipt TEXT NOT NULL
            ) WITHOUT ROWID").unwrap();
        tx.execute_batch(
            "CREATE TRIGGER skip_receipt BEFORE INSERT ON aw_v1_import_receipts
             BEGIN SELECT RAISE(IGNORE); END;",
        )
        .unwrap();
        let mut writer = worker();
        assert!(writer
            .execute_request(command(vec![Ok(part("a", &[0]))]), &mut ds, &tx)
            .is_err());
        tx.commit().unwrap();
        assert!(DatastoreInstance::new(&conn, false)
            .unwrap()
            .get_buckets()
            .is_empty());
    }

    #[test]
    fn privacy_drop_and_policy_after_redaction_fail_atomically() {
        let mut conn = Connection::open_in_memory().unwrap();
        let mut ds = DatastoreInstance::new(&conn, true).unwrap();
        let tx = conn.transaction().unwrap();
        tx.execute_batch("CREATE TABLE IF NOT EXISTS aw_v1_import_receipts (
                request_id TEXT PRIMARY KEY NOT NULL, fingerprint TEXT NOT NULL, receipt TEXT NOT NULL
            ) WITHOUT ROWID").unwrap();
        let mut writer = worker();
        let request = || command(vec![Ok(part("a", &[0])), Ok(part("b", &[0]))]);
        ds.insert_key_value(&tx, PRIVACY_FILTERS_KEY,
            r#"[{"enabled":true,"bucket_prefix":"b","field":"title","pattern":"value","action":"drop"}]"#).unwrap();
        assert!(writer.execute_request(request(), &mut ds, &tx).is_err());
        assert!(ds.get_buckets().is_empty());
        ds.insert_key_value(&tx, PRIVACY_FILTERS_KEY,
            r#"[{"enabled":true,"bucket_prefix":"b","field":"title","pattern":"value","action":"redact","replacement":"masked"}]"#).unwrap();
        writer.durable_policy = Some(DurablePolicy {
            check_mutation: |_, _| Ok(()),
            check_batch: |_, events| {
                if events.iter().any(|e| e.data["title"] == "masked") {
                    return Err(invalid());
                }
                Ok(())
            },
        });
        assert!(writer.execute_request(request(), &mut ds, &tx).is_err());
        assert!(ds.get_buckets().is_empty());
        writer.durable_policy = None;
        let mut large = part("b", &[0]);
        let data = &mut large.events[0].data;
        data.insert("filler".into(), json!(""));
        let padding =
            crate::worker::MAX_NATIVE_EVENT_DATA - serde_json::to_vec(data).unwrap().len();
        data.insert("filler".into(), json!("x".repeat(padding)));
        assert!(writer
            .execute_request(command(vec![Ok(part("a", &[0])), Ok(large)]), &mut ds, &tx)
            .is_err());
        assert!(ds.get_buckets().is_empty());
        let receipts: i64 = tx
            .query_row("SELECT count(*) FROM aw_v1_import_receipts", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(receipts, 0);
        writer.execute_request(request(), &mut ds, &tx).unwrap();
        tx.commit().unwrap();
        assert_eq!(
            ds.get_events(&conn, "b", None, None, None).unwrap()[0].data["title"],
            "masked"
        );
    }

    #[test]
    fn sqlite_full_preserves_prior_commit_and_cannot_ack_archive() {
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("quota.sqlite");
        let mut conn = Connection::open(&file).unwrap();
        conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;")
            .unwrap();
        let mut ds = DatastoreInstance::new(&conn, true).unwrap();
        let mut writer = worker();
        let tx = conn.transaction().unwrap();
        writer
            .execute_request(Command::InitializeDurable(), &mut ds, &tx)
            .unwrap();
        writer
            .execute_request(command(vec![Ok(part("saved", &[1]))]), &mut ds, &tx)
            .unwrap();
        tx.commit().unwrap();
        // Лимит только этого соединения. Не заполняем диск контейнера.
        let pages: i64 = conn
            .query_row("PRAGMA page_count", [], |row| row.get(0))
            .unwrap();
        let limit: i64 = conn
            .query_row(&format!("PRAGMA max_page_count={pages}"), [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(limit, pages);
        let mut incoming = part("new", &[2]);
        incoming.events[0]
            .data
            .insert("blob".into(), json!("x".repeat(256 * 1024)));
        let tx = conn.transaction().unwrap();
        let request = Command::ImportArchive(
            "cd".repeat(32),
            (1, 1),
            ArchiveParts(Box::new(std::iter::once(Ok(incoming)))),
        );
        assert!(writer.execute_request(request, &mut ds, &tx).is_err());
        drop(tx);
        drop(conn);
        let conn = Connection::open(file).unwrap();
        let mut ds = DatastoreInstance::new(&conn, false).unwrap();
        assert_eq!(
            ds.get_events(&conn, "saved", None, None, None)
                .unwrap()
                .len(),
            1
        );
        assert!(ds.get_bucket("new").is_err());
        let keys: String = conn
            .query_row(
                "SELECT group_concat(request_id) FROM aw_v1_import_receipts",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(keys, format!("archive:{}", "ab".repeat(32)));
        let integrity: String = conn
            .query_row("PRAGMA integrity_check", [], |row| row.get(0))
            .unwrap();
        assert_eq!(integrity, "ok");
    }

    #[test]
    fn generated_creation_time_counts_towards_both_import_limits() {
        let mut conn = Connection::open_in_memory().unwrap();
        let mut ds = DatastoreInstance::new(&conn, true).unwrap();
        let tx = conn.transaction().unwrap();
        tx.execute_batch("CREATE TABLE aw_v1_import_receipts (
                request_id TEXT PRIMARY KEY NOT NULL, fingerprint TEXT NOT NULL, receipt TEXT NOT NULL
            ) WITHOUT ROWID").unwrap();
        let boundary = || {
            let mut item = part("a", &[0]);
            item.bucket.created = None;
            item.bucket.data.insert("long".into(), json!(""));
            let event_bytes = serde_json::to_vec(&item.events[0].data).unwrap().len();
            let padding =
                crate::archive_export::import_capacity(&item.bucket).unwrap() - event_bytes;
            item.bucket
                .data
                .insert("long".into(), json!("x".repeat(padding)));
            assert_eq!(
                crate::archive_export::import_capacity(&item.bucket).unwrap(),
                event_bytes
            );
            item
        };
        let mut writer = worker();
        for request in [
            command(vec![Ok(boundary())]),
            Command::DurableImport("test".into(), "test".into(), vec![boundary()]),
        ] {
            let result = writer.execute_request(request, &mut ds, &tx);
            assert!(
                matches!(result,Err(DatastoreError::InvalidEvent(message)) if message == "archive metadata limit")
            );
            assert!(ds.get_buckets().is_empty());
            let receipts: i64 = tx
                .query_row("SELECT count(*) FROM aw_v1_import_receipts", [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(receipts, 0);
        }
    }

    #[test]
    fn oversized_metadata_rolls_back_both_imports() {
        let mut conn = Connection::open_in_memory().unwrap();
        let mut ds = DatastoreInstance::new(&conn, true).unwrap();
        let tx = conn.transaction().unwrap();
        tx.execute_batch("CREATE TABLE aw_v1_import_receipts (
                request_id TEXT PRIMARY KEY NOT NULL, fingerprint TEXT NOT NULL, receipt TEXT NOT NULL
            ) WITHOUT ROWID").unwrap();
        let oversized = || {
            let mut item = part("a", &[0]);
            item.bucket
                .data
                .insert("long".into(), json!("x".repeat(2 * 1024 * 1024 - 1024)));
            item.events[0]
                .data
                .insert("body".into(), json!("y".repeat(1024)));
            item
        };
        let mut writer = worker();
        for request in [
            command(vec![Ok(oversized())]),
            Command::DurableImport("test".into(), "test".into(), vec![oversized()]),
        ] {
            assert!(matches!(writer.execute_request(request,&mut ds,&tx),
                Err(DatastoreError::InvalidEvent(message)) if message == "archive metadata limit"));
            assert!(ds.get_buckets().is_empty());
            let receipts: i64 = tx
                .query_row("SELECT count(*) FROM aw_v1_import_receipts", [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(receipts, 0);
        }
    }

    #[test]
    fn rejects_reopened_groups_metadata_changes_ids_and_wrong_order() {
        let mut changed = part("a", &[0]);
        changed.bucket.data.clear();
        let mut with_id = part("a", &[0]);
        with_id.events[0].id = Some(5);
        let mut with_bounds = part("a", &[0]);
        with_bounds.bucket.metadata.start = Some(DateTime::from_timestamp_nanos(0));
        let mut shorter = part("a", &[1]);
        shorter.events[0].duration = Duration::zero();
        for next in [
            changed,
            with_id,
            with_bounds,
            shorter,
            part("a", &[]),
            part("a", &[2]),
        ] {
            let mut state = ArchiveState::default();
            state.accept(&part("a", &[1])).unwrap();
            assert!(state.accept(&next).is_err());
        }
        let mut state = ArchiveState::default();
        state.accept(&part("a", &[1])).unwrap();
        state.accept(&part("b", &[1])).unwrap();
        assert!(state.accept(&part("a", &[0])).is_err());
        let mut state = ArchiveState::default();
        state.accept(&part("a", &[])).unwrap();
        assert!(state.accept(&part("a", &[0])).is_err());
    }

    #[test]
    fn limits_include_final_allowed_part_event_and_bucket() {
        let mut state = ArchiveState::default();
        for i in 0..128 {
            state.accept(&part(&i.to_string(), &[])).unwrap();
        }
        assert!(state.accept(&part("extra", &[])).is_err());
        let mut state = ArchiveState {
            parts: 4095,
            ..Default::default()
        };
        state.accept(&part("a", &[0])).unwrap();
        assert!(state.accept(&part("a", &[0])).is_err());
        let mut state = ArchiveState {
            events: 1_000_000 - 4096,
            ..Default::default()
        };
        state.accept(&part("a", &[0; 4096])).unwrap();
        assert!(state.accept(&part("a", &[0])).is_err());
        assert!(ArchiveState::default()
            .accept(&part("a", &[0; 4097]))
            .is_err());
    }

    #[test]
    fn rejects_malformed_digest_and_missing_parts() {
        let mut conn = Connection::open_in_memory().unwrap();
        let mut ds = DatastoreInstance::new(&conn, true).unwrap();
        let tx = conn.transaction().unwrap();
        tx.execute_batch("CREATE TABLE IF NOT EXISTS aw_v1_import_receipts (
                request_id TEXT PRIMARY KEY NOT NULL, fingerprint TEXT NOT NULL, receipt TEXT NOT NULL
            ) WITHOUT ROWID").unwrap();
        let mut writer = worker();
        for digest in ["0".repeat(63), "g".repeat(64), "a".repeat(65)] {
            assert!(writer
                .import_archive(
                    &mut ds,
                    &tx,
                    &digest,
                    (1, 0),
                    &mut std::iter::once(Ok(part("a", &[])))
                )
                .is_err());
        }
        assert!(writer
            .execute_request(command(vec![]), &mut ds, &tx)
            .is_err());
    }
}
