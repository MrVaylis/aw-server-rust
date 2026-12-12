use aw_models::{Bucket, Event};
use chrono::{DateTime, Utc};
use rusqlite::{Connection, TransactionBehavior, MAIN_DB};
use serde::Serialize;

use crate::datastore::{events_source, parse_event_row};
use crate::export::MAX_NATIVE_EXPORT_EVENTS;
use crate::{DatastoreError, DatastoreInstance, NEWEST_DB_VERSION};

const PART_BYTES: usize = 2 * 1024 * 1024;
const SUFFIX: &[u8] = b"]}}}";

fn limit() -> DatastoreError {
    DatastoreError::InvalidEvent("export exceeds limits".into())
}

fn sql_error(error: rusqlite::Error) -> DatastoreError {
    DatastoreError::InternalError(format!(
        "Archive snapshot failed: {:?}",
        error.sqlite_error_code()
    ))
}

fn corrupt() -> DatastoreError {
    DatastoreError::CorruptEvent("corrupt event in archive export".into())
}

// Повторяем форму NativeExportEvent. Engine удаляет ID при преобразовании P07.
#[derive(Serialize)]
struct ArchiveEvent<'a> {
    id: String,
    timestamp: DateTime<Utc>,
    duration: f64,
    duration_ns: String,
    data: &'a serde_json::Map<String, serde_json::Value>,
}

fn encode_event(event: &Event, bytes: &mut Vec<u8>) -> Result<(), DatastoreError> {
    let nanos = event.duration.num_nanoseconds().ok_or_else(corrupt)?;
    bytes.clear();
    serde_json::to_writer(
        bytes,
        &ArchiveEvent {
            id: event.id.ok_or_else(corrupt)?.to_string(),
            timestamp: event.timestamp,
            duration: nanos as f64 / 1_000_000_000.0,
            duration_ns: nanos.to_string(),
            data: &event.data,
        },
    )
    .map_err(|_| corrupt())
}

fn prefix(mut bucket: Bucket) -> Result<Vec<u8>, DatastoreError> {
    bucket.metadata = Default::default();
    let invalid = || DatastoreError::InternalError("Invalid archive metadata".into());
    let mut metadata = serde_json::to_value(&bucket).map_err(|_| invalid())?;
    metadata
        .as_object_mut()
        .ok_or_else(invalid)?
        .remove("events");
    let mut bytes = br#"{"buckets":{"#.to_vec();
    serde_json::to_writer(&mut bytes, &bucket.id).map_err(|_| invalid())?;
    bytes.push(b':');
    serde_json::to_writer(&mut bytes, &metadata).map_err(|_| invalid())?;
    if bytes.pop() != Some(b'}') {
        return Err(invalid());
    }
    bytes.extend_from_slice(br#","events":["#);
    if bytes.len() + SUFFIX.len() > PART_BYTES {
        return Err(limit());
    }
    Ok(bytes)
}

/// Резервируем место для ID, временных полей и нормализации created при записи.
pub(crate) fn import_capacity(bucket: &Bucket) -> Result<usize, DatastoreError> {
    let header = prefix(bucket.clone())
        .map_err(|_| DatastoreError::InvalidEvent("archive metadata limit".into()))?;
    PART_BYTES
        .checked_sub(header.len() + SUFFIX.len() + 512)
        .ok_or_else(|| DatastoreError::InvalidEvent("archive metadata limit".into()))
}

/// Один снимок на все части. emit складывает их во временное хранилище.
/// При любой ошибке, включая ошибку завершения транзакции, весь набор
/// необходимо отбросить. Скачивание пользователем начинается после возврата.
pub fn export_archive(
    conn: &mut Connection,
    expected_profile: &str,
    selected: Option<&str>,
    mut emit: impl FnMut(Vec<u8>) -> Result<(), DatastoreError>,
) -> Result<(), DatastoreError> {
    if !conn.is_readonly(MAIN_DB).map_err(sql_error)? {
        return Err(DatastoreError::InternalError(
            "Archive requires a read-only connection".into(),
        ));
    }
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Deferred)
        .map_err(sql_error)?;
    let version: i32 = tx
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .map_err(sql_error)?;
    if version != NEWEST_DB_VERSION {
        return Err(DatastoreError::OldDbVersion(
            "Archive requires the current schema".into(),
        ));
    }

    let actual: String = tx
        .query_row(
            "SELECT value FROM key_value WHERE key='internal.native.profile_id'",
            [],
            |row| row.get(0),
        )
        .map_err(sql_error)?;
    if actual != expected_profile {
        return Err(DatastoreError::InvalidEvent(
            "archive profile mismatch".into(),
        ));
    }
    // Не держим в памяти метаданные сразу всех источников.
    let names = {
        let sql = "SELECT name FROM buckets
                   WHERE ?1 IS NULL OR name = ?1 ORDER BY name LIMIT 129";
        let mut stmt = tx.prepare(sql).map_err(sql_error)?;
        let rows = stmt
            .query_map([selected], |row| row.get::<_, String>(0))
            .map_err(sql_error)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(sql_error)?
    };
    if names.len() > 128 {
        return Err(limit());
    }
    if let Some(id) = selected {
        if names.is_empty() {
            return Err(DatastoreError::NoSuchBucket(id.into()));
        }
    }

    let sql = format!(
        "SELECT id, starttime, endtime, data FROM {}
         WHERE bucketrow = ?1 ORDER BY starttime DESC, endtime ASC, id ASC",
        events_source(version, false)
    );
    let mut total = 0_u64;
    let mut stmt = tx.prepare(&sql).map_err(sql_error)?;
    for name in names {
        let bucket = DatastoreInstance::read_native_export_buckets(&tx, Some(&name))?
            .remove(&name)
            .ok_or(DatastoreError::NoSuchBucket(name))?;
        let bid = bucket.bid.ok_or_else(corrupt)?;
        let header = prefix(bucket)?;
        let mut part = header.clone();
        let mut count = 0;
        let mut encoded = Vec::new();
        let mut rows = stmt.query([bid]).map_err(sql_error)?;
        while let Some(row) = rows.next().map_err(sql_error)? {
            // До копирования и разбора JSON отсекаем чрезмерно крупную запись.
            if row
                .get_ref(3)
                .map_err(sql_error)?
                .as_str()
                .map_err(|_| corrupt())?
                .len()
                > PART_BYTES
            {
                return Err(limit());
            }
            let event = parse_event_row(row, None).map_err(|_| corrupt())?;
            encode_event(&event, &mut encoded)?;
            let tail = encoded.len() + SUFFIX.len();
            if header.len() + tail > PART_BYTES {
                return Err(limit());
            }
            if count == MAX_NATIVE_EXPORT_EVENTS
                || part.len() + usize::from(count != 0) + tail > PART_BYTES
            {
                part.extend_from_slice(SUFFIX);
                emit(part)?;
                part = header.clone();
                count = 0;
            }
            if count != 0 {
                part.push(b',');
            }
            part.extend_from_slice(&encoded);
            count += 1;
            total += 1;
        }
        // Даже пустой бакет представлен ровно одной частью.
        part.extend_from_slice(SUFFIX);
        emit(part)?;
    }
    drop(stmt);
    if selected.is_none() {
        // События без бакета не должны молча исчезнуть из полной выгрузки.
        let expected: u64 = tx
            .query_row("SELECT count(*) FROM events", [], |row| row.get(0))
            .map_err(sql_error)?;
        if total != expected {
            return Err(corrupt());
        }
    }
    tx.commit().map_err(sql_error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::OpenFlags;
    use serde_json::{json, Value};

    fn fixture(count: i64) -> (tempfile::TempDir, Connection, Connection) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("archive.sqlite");
        let writer = Connection::open(&path).unwrap();
        let mode: String = writer
            .query_row("PRAGMA journal_mode=WAL", [], |row| row.get(0))
            .unwrap();
        assert_eq!(mode, "wal");
        DatastoreInstance::new(&writer, true)
            .unwrap()
            .insert_key_value(&writer, "internal.native.profile_id", "test")
            .unwrap();
        writer
            .execute_batch(
                "INSERT INTO buckets(name,type,client,hostname,created)
             VALUES ('z','type','client','host','2025-01-01 00:00:00+00:00'),
                    ('a','type','client','host','2025-01-01 00:00:00+00:00')",
            )
            .unwrap();
        writer
            .execute(
                "WITH RECURSIVE seq(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM seq WHERE n < ?1)
             INSERT INTO events(bucketrow,starttime,endtime,data)
             SELECT 2,-n,7-n,'{}' FROM seq WHERE n <= ?1",
                [count],
            )
            .unwrap();
        let reader = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        (dir, writer, reader)
    }

    #[test]
    fn exact_order_bounds_and_empty_bucket_match_native_json() {
        let (_dir, writer, mut reader) = fixture(2);
        writer
            .execute_batch(
                "INSERT INTO events(bucketrow,starttime,endtime,data)
             VALUES (2,-1,0,'{}'),(2,-1,6,'{}')",
            )
            .unwrap();
        let ds = DatastoreInstance::new(&writer, false).unwrap();
        let mut native: Value =
            serde_json::from_slice(&ds.native_export(&writer, None).unwrap()).unwrap();
        let mut ids = Vec::new();
        export_archive(&mut reader, "test", None, |part| {
            let item: Value = serde_json::from_slice(&part).unwrap();
            let buckets = item["buckets"].as_object().unwrap();
            assert_eq!(buckets.len(), 1);
            let (id, bucket) = buckets.iter().next().unwrap();
            native["buckets"][id.as_str()]["metadata"] = json!({"start": null, "end": null});
            assert_eq!(bucket, &native["buckets"][id.as_str()]);
            ids.push(id.clone());
            if id == "a" {
                let events = bucket["events"].as_array().unwrap();
                assert_eq!(
                    events
                        .iter()
                        .map(|e| e["id"].as_str().unwrap())
                        .collect::<Vec<_>>(),
                    ["3", "1", "4", "2"]
                );
                assert_eq!(events[0]["timestamp"], "1969-12-31T23:59:59.999999999Z");
                assert_eq!(events[1]["duration_ns"], "7");
            } else {
                assert_eq!(bucket["events"], json!([]));
            }
            Ok(())
        })
        .unwrap();
        assert_eq!(ids, ["a", "z"]);
    }

    #[test]
    fn count_boundaries_and_snapshot_during_concurrent_write() {
        for count in [4095, 4096, 4097, 100_000] {
            let (_dir, writer, mut reader) = fixture(count);
            let mut seen = 0;
            let mut parts = 0;
            export_archive(&mut reader, "test", Some("a"), |bytes| {
                assert!(bytes.len() <= PART_BYTES);
                let item: Value = serde_json::from_slice(&bytes).unwrap();
                let bucket = &item["buckets"]["a"];
                assert_eq!(bucket["hostname"], "host");
                assert_eq!(bucket["metadata"], json!({"start":null,"end":null}));
                let events = bucket["events"].as_array().unwrap();
                assert_eq!(events.len() as i64, (count - seen).min(4096));
                for event in events {
                    seen += 1;
                    assert_eq!(event["id"], seen.to_string());
                    assert_eq!(event["duration_ns"], "7");
                }
                parts += 1;
                if parts == 1 {
                    writer
                        .execute_batch(
                            "UPDATE buckets SET hostname='changed' WHERE name='a';
                         DELETE FROM events WHERE id > 4096;",
                        )
                        .unwrap();
                }
                Ok(())
            })
            .unwrap();
            assert_eq!(seen, count);
            assert_eq!(parts, (count + 4095) / 4096);
            assert!(reader.is_autocommit());
        }
    }

    #[test]
    fn byte_limit_includes_header_escapes_and_closing_bytes() {
        let (_dir, writer, mut reader) = fixture(1);
        let mut base = 0;
        export_archive(&mut reader, "test", Some("a"), |bytes| {
            base = bytes.len();
            Ok(())
        })
        .unwrap();
        let value =
            |extra: usize| json!({"x": "a".repeat(PART_BYTES - base - 6 + extra)}).to_string();
        writer
            .execute("UPDATE events SET data=?1", [value(0)])
            .unwrap();
        writer
            .execute(
                "INSERT INTO events(bucketrow,starttime,endtime,data) VALUES(2,-2,5,?1)",
                [json!({"é": "\n\""}).to_string()],
            )
            .unwrap();
        let mut sizes = Vec::new();
        export_archive(&mut reader, "test", Some("a"), |bytes| {
            sizes.push(bytes.len());
            let item: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(item["buckets"]["a"]["events"].as_array().unwrap().len(), 1);
            Ok(())
        })
        .unwrap();
        assert_eq!(sizes.len(), 2);
        assert_eq!(sizes[0], PART_BYTES);
        writer
            .execute("UPDATE events SET data=?1 WHERE id=1", [value(1)])
            .unwrap();
        assert!(matches!(
            export_archive(&mut reader, "test", None, |_| panic!()),
            Err(DatastoreError::InvalidEvent(_))
        ));
    }

    #[test]
    fn cancellation_and_corruption_release_snapshot() {
        let (_dir, writer, mut reader) = fixture(3);
        assert!(export_archive(&mut reader, "other", None, |_| panic!()).is_err());
        assert!(matches!(
            export_archive(&mut reader, "test", Some("missing"), |_| panic!()),
            Err(DatastoreError::NoSuchBucket(_))
        ));
        assert!(matches!(
            export_archive(&mut reader, "test", None, |_| Err(
                DatastoreError::MpscError
            )),
            Err(DatastoreError::MpscError)
        ));
        assert!(reader.is_autocommit());
        writer
            .execute("UPDATE events SET data='[]' WHERE id=3", [])
            .unwrap();
        assert!(matches!(
            export_archive(&mut reader, "test", None, |_| panic!()),
            Err(DatastoreError::CorruptEvent(_))
        ));
        assert!(reader.is_autocommit());
        writer
            .pragma_update(None, "user_version", NEWEST_DB_VERSION - 1)
            .unwrap();
        assert!(matches!(
            export_archive(&mut reader, "test", None, |_| panic!()),
            Err(DatastoreError::OldDbVersion(_))
        ));
    }
}
