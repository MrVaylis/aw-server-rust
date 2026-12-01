use crate::datastore::DatastoreInstance;
use rusqlite::Connection;

pub(crate) use import::default_import_source;

#[derive(Debug, Clone)]
pub enum LegacyDatastoreImportError {
    #[allow(dead_code)]
    SQLPrepareError(String),
    #[allow(dead_code)]
    SQLMapError(String),
    #[allow(dead_code)]
    Import(String),
}

/// Imports a legacy (Python aw-server) database into `new_ds`, if one is
/// found. Returns `Ok(true)` if an import was performed (even if it merged
/// zero new events into an already-imported bucket), `Ok(false)` if no
/// legacy database was found to import.
///
/// `legacy_db_path_override` overrides the default
/// `peewee-sqlite.v2.db` lookup location (see `--legacy-dbpath` in aw-server).
pub fn legacy_import(
    new_ds: &mut DatastoreInstance,
    new_conn: &Connection,
    legacy_db_path_override: Option<&str>,
) -> Result<bool, LegacyDatastoreImportError> {
    import::legacy_import(new_ds, new_conn, legacy_db_path_override)
}

#[cfg(not(target_os = "android"))]
mod import {
    use std::collections::HashMap;
    use std::path::PathBuf;

    use rusqlite::{Connection, OpenFlags};

    use chrono::DateTime;
    use chrono::Duration;
    use chrono::Utc;

    use aw_models::Bucket;
    use aw_models::BucketMetadata;
    use aw_models::Event;

    use crate::datastore::DatastoreInstance;
    use crate::DatastoreError;

    use super::LegacyDatastoreImportError;

    fn dbfile_path(override_path: Option<&str>) -> Result<PathBuf, LegacyDatastoreImportError> {
        match override_path {
            Some(p) => Ok(PathBuf::from(p)),
            None => default_dbfile_path(),
        }
    }

    fn source_exists(path: &std::path::Path) -> Result<bool, LegacyDatastoreImportError> {
        path.try_exists().map_err(|_| {
            LegacyDatastoreImportError::SQLMapError("Unable to inspect legacy database".into())
        })
    }

    pub(crate) fn default_import_source() -> Result<Option<String>, LegacyDatastoreImportError> {
        let Some(path) = discover_default_dbfile()? else {
            return Ok(None);
        };
        path.into_os_string().into_string().map(Some).map_err(|_| {
            LegacyDatastoreImportError::SQLMapError("Legacy database path is not UTF-8".into())
        })
    }

    fn configured_dbfile() -> Result<Option<PathBuf>, LegacyDatastoreImportError> {
        use aw_models::paths::{configured_root, PathKind};
        if let Some(root) = configured_root(PathKind::Data, "activitywatch") {
            let candidate = root.join("aw-server").join("peewee-sqlite.v2.db");
            if source_exists(&candidate)? {
                return Ok(Some(candidate));
            }
        }
        Ok(None)
    }

    fn discover_default_dbfile() -> Result<Option<PathBuf>, LegacyDatastoreImportError> {
        if let Some(path) = configured_dbfile()? {
            return Ok(Some(path));
        }
        let path = platform_dbfile_path()?;
        Ok(source_exists(&path)?.then_some(path))
    }

    fn default_dbfile_path() -> Result<PathBuf, LegacyDatastoreImportError> {
        match configured_dbfile()? {
            Some(path) => Ok(path),
            None => platform_dbfile_path(),
        }
    }

    /// Where Python aw-server keeps its default database. Windows platformdirs
    /// uses Local AppData and includes the app name twice.
    fn platform_dbfile_path() -> Result<PathBuf, LegacyDatastoreImportError> {
        #[cfg(windows)]
        let root =
            dirs::data_local_dir().map(|path| path.join("activitywatch").join("activitywatch"));
        #[cfg(not(windows))]
        let root = dirs::data_dir().map(|path| path.join("activitywatch"));
        let root = root.ok_or_else(|| {
            LegacyDatastoreImportError::SQLMapError("Unable to read user data dir".into())
        })?;
        Ok(root.join("aw-server").join("peewee-sqlite.v2.db"))
    }

    /// Dedup identity tuple for an event: (timestamp, duration_ns, canonical
    /// data JSON). Mirrors the identity used by the manual bucket-import
    /// endpoint (`aw-server/src/endpoints/import.rs`), so a re-run of the
    /// legacy import is idempotent instead of panicking on
    /// `BucketAlreadyExists` or duplicating events.
    fn event_identity(event: &Event) -> Option<(DateTime<Utc>, i64, String)> {
        let duration_ns = event.duration.num_nanoseconds()?;
        let mut data = serde_json::Value::Object(event.data.clone());
        data.sort_all_objects();
        let data_json = serde_json::to_string(&data).ok()?;
        Some((event.timestamp, duration_ns, data_json))
    }

    /// Matches existing events one-for-one, preserving duplicate multiplicity.
    /// Only queries the time range the candidate events span.
    fn dedup_against_existing(
        ds: &mut DatastoreInstance,
        conn: &Connection,
        bucket_id: &str,
        events: Vec<Event>,
    ) -> Result<Vec<Event>, LegacyDatastoreImportError> {
        if events.is_empty() {
            return Ok(events);
        }
        let start = events.iter().map(|e| e.timestamp).min().unwrap();
        let end = events.iter().map(|e| e.calculate_endtime()).max().unwrap();
        let existing = ds
            .get_events_unclipped_strict(conn, bucket_id, Some(start), Some(end), None)
            .map_err(|err| {
                LegacyDatastoreImportError::SQLMapError(format!(
                    "Failed to fetch existing events for dedup in '{bucket_id}': {err:?}"
                ))
            })?;
        let mut existing_identities = HashMap::new();
        for event in &existing {
            let identity = event_identity(event).ok_or_else(|| {
                LegacyDatastoreImportError::SQLMapError("Invalid stored event identity".into())
            })?;
            *existing_identities.entry(identity).or_insert(0usize) += 1;
        }
        let mut unmatched = Vec::new();
        for event in events {
            let identity = event_identity(&event).ok_or_else(|| {
                LegacyDatastoreImportError::SQLMapError("Invalid event identity".into())
            })?;
            match existing_identities.get_mut(&identity) {
                Some(count) if *count > 0 => *count -= 1,
                _ => unmatched.push(event),
            }
        }
        Ok(unmatched)
    }

    #[derive(Clone, Copy)]
    enum LegacySchema {
        Peewee,
        Sqlite,
    }

    fn schema(conn: &Connection) -> Result<LegacySchema, LegacyDatastoreImportError> {
        let table_exists = |name| {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1)",
                [name],
                |row| row.get::<_, bool>(0),
            )
            .map_err(|err| LegacyDatastoreImportError::SQLMapError(err.to_string()))
        };
        match (
            table_exists("bucketmodel")?,
            table_exists("eventmodel")?,
            table_exists("buckets")?,
            table_exists("events")?,
        ) {
            (true, true, false, false) => Ok(LegacySchema::Peewee),
            (false, false, true, true) => Ok(LegacySchema::Sqlite),
            _ => Err(LegacyDatastoreImportError::SQLMapError(
                "Unknown or ambiguous legacy database schema".into(),
            )),
        }
    }

    fn get_legacy_buckets(
        conn: &Connection,
        schema: LegacySchema,
    ) -> Result<Vec<Bucket>, LegacyDatastoreImportError> {
        let sql = match schema {
            LegacySchema::Peewee => {
                let has_data: bool = conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM pragma_table_info('bucketmodel') WHERE name='datastr')",
                    [], |row| row.get(0),
                ).map_err(|err| LegacyDatastoreImportError::SQLMapError(err.to_string()))?;
                if has_data {
                    "SELECT key, id, type, client, hostname, created, datastr FROM bucketmodel"
                } else {
                    "SELECT key, id, type, client, hostname, created, NULL FROM bucketmodel"
                }
            }
            LegacySchema::Sqlite => {
                "SELECT rowid, id, type, client, hostname, created, datastr FROM buckets"
            }
        };
        let mut stmt = conn
            .prepare(sql)
            .map_err(|err| LegacyDatastoreImportError::SQLPrepareError(err.to_string()))?;
        let bucket_rows = match stmt.query_map([], |row| {
            let raw: Option<String> = row.get(6)?;
            let data = raw.filter(|value| !value.is_empty()).map_or_else(
                || Ok(serde_json::Map::new()),
                |raw| {
                    serde_json::from_str(&raw).map_err(|err| {
                        rusqlite::Error::FromSqlConversionFailure(
                            6,
                            rusqlite::types::Type::Text,
                            Box::new(err),
                        )
                    })
                },
            )?;
            Ok(Bucket {
                bid: row.get(0)?,
                id: row.get(1)?,
                _type: row.get(2)?,
                client: row.get(3)?,
                hostname: row.get(4)?,
                created: Some(row.get(5)?),
                data,
                events: None,
                last_updated: None,
                metadata: BucketMetadata {
                    start: None,
                    end: None,
                },
            })
        }) {
            Ok(buckets) => buckets,
            Err(err) => {
                return Err(LegacyDatastoreImportError::SQLMapError(format!(
                    "Failed to query get_legacy_buckets SQL statement: {err:?}"
                )))
            }
        };

        let mut buckets = Vec::new();
        for bucket_res in bucket_rows {
            match bucket_res {
                Ok(bucket) => buckets.push(bucket),
                Err(_) => {
                    return Err(LegacyDatastoreImportError::SQLMapError(
                        "Invalid legacy bucket row".into(),
                    ))
                }
            }
        }
        Ok(buckets)
    }

    /// Python SQLite v1 хранит микросекунды как INTEGER или REAL.
    fn sqlite_timestamp_us(value: rusqlite::types::ValueRef<'_>) -> Option<i64> {
        use rusqlite::types::ValueRef;
        match value {
            ValueRef::Integer(value) => Some(value),
            ValueRef::Real(value) if value.is_finite() => {
                // Семантика datetime.fromtimestamp(value / 1e6).
                let seconds = value / 1_000_000.0;
                let whole = seconds.trunc();
                if whole < -9_223_373_000.0 || whole > 9_223_373_000.0 {
                    return None;
                }
                let fractional = ((seconds - whole) * 1_000_000.0).round_ties_even() as i64;
                (whole as i64)
                    .checked_mul(1_000_000)?
                    .checked_add(fractional)
            }
            _ => None,
        }
    }

    fn get_legacy_events(
        conn: &Connection,
        bucket_id: i64,
        schema: LegacySchema,
    ) -> Result<Vec<Event>, LegacyDatastoreImportError> {
        let sql = match schema {
            LegacySchema::Peewee => "SELECT timestamp, duration, datastr FROM eventmodel WHERE bucket_id=?1 ORDER BY timestamp DESC, duration ASC, id ASC",
            LegacySchema::Sqlite => "SELECT starttime, endtime, datastr FROM events WHERE bucketrow=?1 ORDER BY starttime DESC, id DESC",
        };
        let mut stmt = conn
            .prepare(sql)
            .map_err(|err| LegacyDatastoreImportError::SQLPrepareError(err.to_string()))?;
        let mut rows = stmt
            .query([bucket_id])
            .map_err(|err| LegacyDatastoreImportError::SQLMapError(err.to_string()))?;
        let mut list = Vec::new();
        let invalid = || LegacyDatastoreImportError::SQLMapError("Invalid legacy event row".into());
        while let Some(row) = rows.next().map_err(|_| invalid())? {
            let (timestamp, duration_ns) = match schema {
                LegacySchema::Peewee => {
                    let timestamp: String = row.get(0).map_err(|_| invalid())?;
                    let timestamp = DateTime::parse_from_rfc3339(&timestamp.replace(' ', "T"))
                        .map_err(|_| invalid())?
                        .with_timezone(&Utc);
                    let seconds: f64 = row.get(1).map_err(|_| invalid())?;
                    let duration = aw_models::seconds_to_nanos(seconds).ok_or_else(invalid)?;
                    (timestamp, duration)
                }
                LegacySchema::Sqlite => {
                    let start = sqlite_timestamp_us(row.get_ref(0).map_err(|_| invalid())?)
                        .ok_or_else(invalid)?;
                    let end = sqlite_timestamp_us(row.get_ref(1).map_err(|_| invalid())?)
                        .ok_or_else(invalid)?;
                    let timestamp = DateTime::from_timestamp_micros(start).ok_or_else(invalid)?;
                    let duration = end
                        .checked_sub(start)
                        .and_then(|us| us.checked_mul(1000))
                        .ok_or_else(invalid)?;
                    (timestamp, duration)
                }
            };
            let start_ns = timestamp.timestamp_nanos_opt().ok_or_else(invalid)?;
            if duration_ns < 0 || start_ns.checked_add(duration_ns).is_none() {
                return Err(invalid());
            }
            let raw: String = row.get(2).map_err(|_| invalid())?;
            let data = serde_json::from_str(&raw).map_err(|_| invalid())?;
            list.push(Event {
                id: None,
                timestamp,
                duration: Duration::nanoseconds(duration_ns),
                data,
            });
        }
        Ok(list)
    }

    pub fn legacy_import(
        new_ds: &mut DatastoreInstance,
        new_conn: &Connection,
        legacy_db_path_override: Option<&str>,
    ) -> Result<bool, LegacyDatastoreImportError> {
        let legacy_db_path = dbfile_path(legacy_db_path_override)?;
        info!(
            "Checking for legacy (Python aw-server) database at {}",
            legacy_db_path.display()
        );
        if !source_exists(&legacy_db_path)? {
            info!(
                "No legacy database found at {}, skipping import",
                legacy_db_path.display()
            );
            return Ok(false);
        }
        info!(
            "Found legacy database at {}, importing",
            legacy_db_path.display()
        );
        let mut legacy_conn = Connection::open_with_flags(
            &legacy_db_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|_| {
            LegacyDatastoreImportError::SQLMapError(
                "Unable to open legacy database read-only".into(),
            )
        })?;
        let snapshot = legacy_conn
            .transaction()
            .map_err(|err| LegacyDatastoreImportError::SQLMapError(err.to_string()))?;
        let schema = schema(&snapshot)?;
        // Проверяем столбцы даже при пустом списке buckets.
        snapshot
            .prepare(match schema {
                LegacySchema::Peewee => {
                    "SELECT id, bucket_id, timestamp, duration, datastr FROM eventmodel LIMIT 0"
                }
                LegacySchema::Sqlite => {
                    "SELECT id, bucketrow, starttime, endtime, datastr FROM events LIMIT 0"
                }
            })
            .map_err(|err| LegacyDatastoreImportError::SQLPrepareError(err.to_string()))?;
        let orphan_query = match schema {
            LegacySchema::Peewee => "SELECT EXISTS(SELECT 1 FROM eventmodel e LEFT JOIN bucketmodel b ON e.bucket_id=b.key WHERE b.key IS NULL)",
            LegacySchema::Sqlite => "SELECT EXISTS(SELECT 1 FROM events e LEFT JOIN buckets b ON e.bucketrow=b.rowid WHERE b.rowid IS NULL)",
        };
        let has_orphans: bool = snapshot
            .query_row(orphan_query, [], |row| row.get(0))
            .map_err(|err| LegacyDatastoreImportError::SQLMapError(err.to_string()))?;
        if has_orphans {
            return Err(LegacyDatastoreImportError::SQLMapError(
                "Legacy database contains orphaned events".into(),
            ));
        }
        let buckets = get_legacy_buckets(&snapshot, schema)?;
        info!("Legacy database has {} bucket(s) to import", buckets.len());
        for bucket in &buckets {
            let events = get_legacy_events(
                &snapshot,
                bucket.bid.ok_or_else(|| {
                    LegacyDatastoreImportError::SQLMapError("Missing legacy bucket key".into())
                })?,
                schema,
            )?;
            let num_events = events.len(); // Save len before lending events to insert_events
            match new_ds.create_bucket(new_conn, bucket.clone()) {
                Ok(_) => {
                    info!(
                        "Imported legacy bucket '{}' ({} events)",
                        bucket.id, num_events
                    );
                    if let Err(err) = new_ds.insert_events(new_conn, &bucket.id, events) {
                        return Err(LegacyDatastoreImportError::Import(format!(
                            "Failed to insert events to bucket '{}': {:?}",
                            bucket.id, err
                        )));
                    }
                }
                Err(DatastoreError::BucketAlreadyExists(_)) => {
                    // Idempotent re-import (e.g. `aw-server --import-legacy` run
                    // again): the bucket already exists from a prior import, so
                    // merge only events not already present instead of panicking.
                    let new_events = dedup_against_existing(new_ds, new_conn, &bucket.id, events)?;
                    let merged = new_events.len();
                    if !new_events.is_empty() {
                        if let Err(err) = new_ds.insert_events(new_conn, &bucket.id, new_events) {
                            return Err(LegacyDatastoreImportError::Import(format!(
                                "Failed to merge legacy events into bucket '{}': {:?}",
                                bucket.id, err
                            )));
                        }
                    }
                    info!(
                        "Bucket '{}' already existed; merged {} new event(s), skipped {} already-present event(s)",
                        bucket.id, merged, num_events - merged
                    );
                }
                Err(err) => {
                    return Err(LegacyDatastoreImportError::Import(format!(
                        "Failed to create bucket '{}': {:?}",
                        bucket.id, err
                    )));
                }
            };
        }
        Ok(true)
    }

    /// Pins where python aw-server's database is looked for. Derived from the
    /// environment, not the `dirs` crate, so a dependency change that moves
    /// it (as #562 did on Windows) fails here instead of silently skipping
    /// the import for every migrating user. Must equal the Python side's
    /// pin: aw-core `tests/test_dirs_pinned.py` `test_peewee_db_path_is_pinned`
    /// (see also <https://docs.activitywatch.net/en/latest/directories.html>).
    #[test]
    fn test_legacy_dbfile_path_is_pinned() {
        #[cfg(windows)]
        let expected = PathBuf::from(std::env::var("LOCALAPPDATA").unwrap())
            .join("activitywatch")
            .join("activitywatch");
        #[cfg(target_os = "macos")]
        let expected = PathBuf::from(std::env::var("HOME").unwrap())
            .join("Library/Application Support/activitywatch");
        #[cfg(target_os = "linux")]
        let expected = std::env::var("XDG_DATA_HOME")
            .ok()
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .unwrap_or_else(|| PathBuf::from(std::env::var("HOME").unwrap()).join(".local/share"))
            .join("activitywatch");
        assert_eq!(
            dbfile_path(None).unwrap(),
            expected.join("aw-server").join("peewee-sqlite.v2.db")
        );
    }

    /* This test is disabled because it requires manual set-up of a old aw-server database
     * Can be run with:
     * cargo test --features legacy_import,legacy_import_tests */
    #[test]
    #[cfg_attr(not(feature = "legacy_import_tests"), ignore)]
    fn test_legacy_import() {
        assert!(dbfile_path(None).unwrap().exists());
        let mut new_conn =
            Connection::open_in_memory().expect("Unable to open corrupt legacy db file");
        let mut ds = DatastoreInstance::new(&mut new_conn, true).unwrap();
        assert!(
            ds.ensure_legacy_import(&new_conn, None, false).unwrap(),
            "Failed to ensure legacy import"
        );
        let buckets = ds.get_buckets();
        assert!(!buckets.is_empty());
        let mut num_events = 0;
        for (bucket_id, _bucket) in buckets {
            let events = ds
                .get_events(&new_conn, &bucket_id, None, None, Some(1000))
                .unwrap();
            num_events += events.len();
        }
        assert!(num_events > 0);
    }

    #[cfg(test)]
    mod fixture_tests {
        use super::*;

        /// Creates a legacy aw-server (Python/peewee) sqlite db at `path`
        /// with the `bucketmodel`/`eventmodel` schema `get_legacy_buckets`
        /// and `get_legacy_events` expect, plus one bucket and the given
        /// events.
        fn write_fixture_legacy_db(path: &std::path::Path, events: &[(&str, f64, &str)]) {
            let conn = Connection::open(path).unwrap();
            conn.execute_batch(
                "
                CREATE TABLE bucketmodel (
                    key INTEGER PRIMARY KEY,
                    id TEXT,
                    type TEXT,
                    client TEXT,
                    hostname TEXT,
                    created TEXT
                );
                CREATE TABLE eventmodel (
                    id INTEGER PRIMARY KEY,
                    bucket_id INTEGER,
                    timestamp TEXT,
                    duration REAL,
                    datastr TEXT
                );
                ",
            )
            .unwrap();
            conn.execute(
                "INSERT INTO bucketmodel (id, type, client, hostname, created) \
                 VALUES ('aw-watcher-afk_testhost', 'afkstatus', 'aw-watcher-afk', 'testhost', '2026-01-01T00:00:00+00:00')",
                [],
            )
            .unwrap();
            let bucket_key = conn.last_insert_rowid();
            for (timestamp, duration, data) in events {
                conn.execute(
                    "INSERT INTO eventmodel (bucket_id, timestamp, duration, datastr) VALUES (?1, ?2, ?3, ?4)",
                    rusqlite::params![bucket_key, timestamp, duration, data],
                )
                .unwrap();
            }
        }

        fn new_datastore() -> (Connection, DatastoreInstance) {
            let conn = Connection::open_in_memory().unwrap();
            let ds = DatastoreInstance::new(&conn, true).unwrap();
            (conn, ds)
        }

        #[test]
        fn no_legacy_db_found_is_not_an_error() {
            let tmp = tempfile::tempdir().unwrap();
            let missing_path = tmp.path().join("does-not-exist.db");
            let (conn, mut ds) = new_datastore();
            let imported =
                legacy_import(&mut ds, &conn, Some(missing_path.to_str().unwrap())).unwrap();
            assert!(!imported);
            assert!(ds.get_buckets().is_empty());
        }

        #[test]
        fn imports_buckets_and_events_from_fixture_db() {
            let tmp = tempfile::tempdir().unwrap();
            let legacy_path = tmp.path().join("legacy.db");
            write_fixture_legacy_db(
                &legacy_path,
                &[
                    ("2026-01-01 10:00:00+00:00", 5.0, r#"{"status": "afk"}"#),
                    (
                        "2026-01-01 10:01:00+00:00",
                        10.0,
                        r#"{"status": "not-afk"}"#,
                    ),
                ],
            );
            let (conn, mut ds) = new_datastore();
            let imported =
                legacy_import(&mut ds, &conn, Some(legacy_path.to_str().unwrap())).unwrap();
            assert!(imported);

            let buckets = ds.get_buckets();
            assert_eq!(buckets.len(), 1);
            let bucket_id = buckets.keys().next().unwrap().clone();
            assert_eq!(bucket_id, "aw-watcher-afk_testhost");

            let events = ds.get_events(&conn, &bucket_id, None, None, None).unwrap();
            assert_eq!(events.len(), 2);
        }

        #[test]
        fn imports_tied_peewee_events_in_legacy_query_order() {
            let tmp = tempfile::tempdir().unwrap();
            let path = tmp.path().join("peewee.db");
            write_fixture_legacy_db(
                &path,
                &[
                    ("2026-01-01 10:00:00+00:00", 5.0, r#"{"n":1}"#),
                    ("2026-01-01 10:00:00+00:00", 5.0, r#"{"n":2}"#),
                ],
            );
            let (conn, mut ds) = new_datastore();
            assert!(legacy_import(&mut ds, &conn, Some(path.to_str().unwrap())).unwrap());
            let events = ds
                .get_events(&conn, "aw-watcher-afk_testhost", None, None, Some(1))
                .unwrap();
            assert_eq!(events[0].data["n"], 1);
        }

        #[test]
        fn imports_sqlite_v1_metadata_exact_microseconds_and_duplicate_multiplicity() {
            let tmp = tempfile::tempdir().unwrap();
            let path = tmp.path().join("sqlite.v1.db");
            let source = Connection::open(&path).unwrap();
            source.execute_batch(
                "CREATE TABLE buckets (rowid INTEGER PRIMARY KEY, id TEXT UNIQUE, name TEXT, type TEXT, client TEXT, hostname TEXT, created TEXT, datastr TEXT);
                 CREATE TABLE events (id INTEGER PRIMARY KEY, bucketrow INTEGER, starttime INTEGER, endtime INTEGER, datastr TEXT);
                 INSERT INTO buckets VALUES (19, 'synthetic', NULL, 'test', 'synthetic', 'synthetic', '2026-01-01T00:00:00+00:00', '{\"nested\":{\"a\":1},\"device_id\":\"synthetic\"}');
                 INSERT INTO events VALUES (101, 19, -1234567, -1234566, '{\"n\":1}');",
            ).unwrap();
            drop(source);
            let original = std::fs::read(&path).unwrap();
            let (conn, mut ds) = new_datastore();
            let path_str = path.to_str().unwrap();
            assert!(legacy_import(&mut ds, &conn, Some(path_str)).unwrap());
            assert_eq!(std::fs::read(&path).unwrap(), original);
            assert_eq!(
                ds.get_bucket("synthetic").unwrap().data["device_id"],
                "synthetic"
            );
            let events = ds
                .get_events_unclipped_strict(&conn, "synthetic", None, None, None)
                .unwrap();
            assert_eq!(events.len(), 1);
            assert_eq!(events[0].timestamp.timestamp_micros(), -1234567);
            assert_eq!(events[0].duration.num_nanoseconds(), Some(1000));

            let source = Connection::open(&path).unwrap();
            source
                .execute_batch(
                    "INSERT INTO events VALUES (102, 19, -1234567, -1234566, '{\"n\":1}');
                INSERT INTO events VALUES (103, 19, 1234567, 1234567, '{\"n\":2}');
                INSERT INTO events VALUES (104, 19, 1104537600000001.9, 1104537600000005.9, '{\"n\":3}');
                INSERT INTO events VALUES (105, 19, -1234567.5, -1234566.5, '{\"n\":4}');
                INSERT INTO events VALUES (106, 19, -0.500000000001, 0, '{\"n\":5}');",
                )
                .unwrap();
            drop(source);
            assert!(legacy_import(&mut ds, &conn, Some(path_str)).unwrap());
            assert!(legacy_import(&mut ds, &conn, Some(path_str)).unwrap());
            let events = ds
                .get_events_unclipped_strict(&conn, "synthetic", None, None, None)
                .unwrap();
            assert_eq!(events.len(), 6);
            let real = events.iter().find(|event| event.data["n"] == 3).unwrap();
            assert_eq!(real.timestamp.timestamp_micros(), 1104537600000002);
            assert_eq!(real.duration.num_microseconds(), Some(4));
            let before_epoch = events.iter().find(|event| event.data["n"] == 4).unwrap();
            assert_eq!(before_epoch.timestamp.timestamp_micros(), -1234568);
            assert_eq!(before_epoch.duration.num_microseconds(), Some(2));
            let near_epoch = events.iter().find(|event| event.data["n"] == 5).unwrap();
            assert_eq!(near_epoch.timestamp.timestamp_micros(), -1);
            assert_eq!(near_epoch.duration.num_microseconds(), Some(1));
            assert_eq!(
                events.iter().filter(|event| event.data["n"] == 1).count(),
                2
            );
            assert_eq!(
                events
                    .iter()
                    .filter(|event| event.duration.is_zero())
                    .count(),
                1
            );
        }

        #[test]
        fn imports_peewee_bucket_data_when_present() {
            let tmp = tempfile::tempdir().unwrap();
            let path = tmp.path().join("peewee.db");
            write_fixture_legacy_db(&path, &[("2026-01-01 10:00:00+00:00", 5.0, "{}")]);
            let source = Connection::open(&path).unwrap();
            source.execute_batch("ALTER TABLE bucketmodel ADD COLUMN datastr TEXT;
                UPDATE bucketmodel SET datastr='{\"device_id\":\"synthetic\",\"custom\":{\"b\":2}}';").unwrap();
            drop(source);
            let (conn, mut ds) = new_datastore();
            assert!(legacy_import(&mut ds, &conn, Some(path.to_str().unwrap())).unwrap());
            let data = ds.get_bucket("aw-watcher-afk_testhost").unwrap().data;
            assert_eq!(data["device_id"], "synthetic");
            assert_eq!(data["custom"]["b"], 2);
        }

        #[test]
        fn invalid_event_rows_fail_without_disclosing_payload() {
            for (timestamp, duration, data) in [
                ("not-a-date", 5.0, "{}"),
                ("2026-01-01T00:00:00Z", -5.0, "{}"),
                (
                    "2026-01-01T00:00:00Z",
                    5.0,
                    "{SYNTHETIC_PRIVATE_DO_NOT_LEAK",
                ),
            ] {
                let tmp = tempfile::tempdir().unwrap();
                let path = tmp.path().join("invalid.db");
                write_fixture_legacy_db(&path, &[(timestamp, duration, data)]);
                let (conn, mut ds) = new_datastore();
                let error =
                    legacy_import(&mut ds, &conn, Some(path.to_str().unwrap())).unwrap_err();
                assert!(matches!(error, LegacyDatastoreImportError::SQLMapError(_)));
                assert!(!format!("{error:?}").contains("SYNTHETIC_PRIVATE_DO_NOT_LEAK"));
                assert!(ds.get_buckets().is_empty());
            }
        }

        #[test]
        fn orphaned_rows_are_rejected_before_destination_mutation() {
            let tmp = tempfile::tempdir().unwrap();
            let path = tmp.path().join("orphan.db");
            write_fixture_legacy_db(&path, &[("2026-01-01T00:00:00Z", 5.0, "{}")]);
            let source = Connection::open(&path).unwrap();
            source
                .execute("UPDATE eventmodel SET bucket_id=999", [])
                .unwrap();
            drop(source);
            let (conn, mut ds) = new_datastore();
            assert!(legacy_import(&mut ds, &conn, Some(path.to_str().unwrap())).is_err());
            assert!(ds.get_buckets().is_empty());
        }

        #[test]
        fn bucket_creation_failure_returns_import_error() {
            let tmp = tempfile::tempdir().unwrap();
            let legacy_path = tmp.path().join("legacy.db");
            write_fixture_legacy_db(&legacy_path, &[("2026-01-01 10:00:00+00:00", 5.0, "{}")]);
            let (conn, mut ds) = new_datastore();
            // A missing destination table fails bucket creation without being
            // classified as BucketAlreadyExists (as a constraint error would).
            conn.execute_batch("DROP TABLE buckets;").unwrap();

            let result = legacy_import(&mut ds, &conn, Some(legacy_path.to_str().unwrap()));
            match result {
                Err(LegacyDatastoreImportError::Import(message)) => {
                    assert!(message.contains("Failed to create bucket 'aw-watcher-afk_testhost'"));
                    assert!(message.contains("no such table: buckets"));
                }
                other => panic!("expected a returned bucket creation error, got {other:?}"),
            }
        }

        fn assert_event_insertion_failure_returns_import_error(existing_bucket: bool) {
            let tmp = tempfile::tempdir().unwrap();
            let legacy_path = tmp.path().join("legacy.db");
            write_fixture_legacy_db(
                &legacy_path,
                &[(
                    "2026-01-01 10:00:00+00:00",
                    5.0,
                    r#"{"title":"SYNTHETIC_PRIVATE_DO_NOT_LEAK"}"#,
                )],
            );
            let (conn, mut ds) = new_datastore();
            if existing_bucket {
                let legacy_conn = Connection::open(&legacy_path).unwrap();
                let bucket = get_legacy_buckets(&legacy_conn, LegacySchema::Peewee)
                    .unwrap()
                    .remove(0);
                ds.create_bucket(&conn, bucket).unwrap();
            }
            conn.execute_batch(
                "CREATE TRIGGER fail_event_insert BEFORE INSERT ON events
                 BEGIN SELECT RAISE(ABORT, 'injected event write failure'); END;",
            )
            .unwrap();

            let result = legacy_import(&mut ds, &conn, Some(legacy_path.to_str().unwrap()));
            let expected_operation = if existing_bucket {
                "Failed to merge legacy events into bucket 'aw-watcher-afk_testhost'"
            } else {
                "Failed to insert events to bucket 'aw-watcher-afk_testhost'"
            };
            match result {
                Err(LegacyDatastoreImportError::Import(message)) => {
                    assert!(message.contains(expected_operation), "{message}");
                    assert!(
                        message.contains("SQLite error code")
                            && !message.contains("SYNTHETIC_PRIVATE_DO_NOT_LEAK"),
                        "{message}"
                    );
                }
                other => panic!("expected a returned event insertion error, got {other:?}"),
            }
            assert!(ds
                .get_events(&conn, "aw-watcher-afk_testhost", None, None, None)
                .unwrap()
                .is_empty());
        }

        #[test]
        fn event_insertion_failure_in_new_bucket_returns_import_error() {
            assert_event_insertion_failure_returns_import_error(false);
        }

        #[test]
        fn event_insertion_failure_in_existing_bucket_returns_import_error() {
            assert_event_insertion_failure_returns_import_error(true);
        }

        #[test]
        fn datastore_remains_importable_after_failed_event_insertion() {
            // Pins the recovery contract: a failed import returns Err without
            // leaving the datastore in a state where a later import cannot
            // succeed. Retry takes the bucket-already-exists merge path.
            let tmp = tempfile::tempdir().unwrap();
            let legacy_path = tmp.path().join("legacy.db");
            write_fixture_legacy_db(&legacy_path, &[("2026-01-01 10:00:00+00:00", 5.0, "{}")]);
            let (conn, mut ds) = new_datastore();
            conn.execute_batch(
                "CREATE TRIGGER fail_event_insert BEFORE INSERT ON events
                 BEGIN SELECT RAISE(ABORT, 'injected event write failure'); END;",
            )
            .unwrap();

            let result = legacy_import(&mut ds, &conn, Some(legacy_path.to_str().unwrap()));
            assert!(
                matches!(result, Err(LegacyDatastoreImportError::Import(_))),
                "expected a returned import error, got {result:?}"
            );

            conn.execute_batch("DROP TRIGGER fail_event_insert;")
                .unwrap();
            let retried = legacy_import(&mut ds, &conn, Some(legacy_path.to_str().unwrap()));
            assert!(retried.is_ok(), "retry import failed: {retried:?}");
            let events = ds
                .get_events(&conn, "aw-watcher-afk_testhost", None, None, None)
                .unwrap();
            assert_eq!(events.len(), 1, "expected the event after retry");
        }

        #[test]
        fn legacy_dbpath_override_is_honored_over_default_location() {
            // Regression guard for #546: without an override, a custom
            // location (e.g. a testing fixture, or a non-default XDG data
            // dir) is silently never found.
            let tmp = tempfile::tempdir().unwrap();
            let custom_path = tmp.path().join("custom-name.db");
            write_fixture_legacy_db(&custom_path, &[("2026-01-01 10:00:00+00:00", 5.0, "{}")]);
            let (conn, mut ds) = new_datastore();
            let imported =
                legacy_import(&mut ds, &conn, Some(custom_path.to_str().unwrap())).unwrap();
            assert!(imported);
            assert_eq!(ds.get_buckets().len(), 1);
        }

        #[test]
        fn forced_reimport_into_existing_bucket_is_idempotent() {
            let tmp = tempfile::tempdir().unwrap();
            let legacy_path = tmp.path().join("legacy.db");
            write_fixture_legacy_db(
                &legacy_path,
                &[
                    ("2026-01-01 10:00:00+00:00", 5.0, r#"{"status": "afk"}"#),
                    (
                        "2026-01-01 10:01:00+00:00",
                        10.0,
                        r#"{"status": "not-afk"}"#,
                    ),
                ],
            );
            let (conn, mut ds) = new_datastore();
            assert!(legacy_import(&mut ds, &conn, Some(legacy_path.to_str().unwrap())).unwrap());

            // Simulates `aw-server --import-legacy` run again on a datastore
            // that already imported this exact legacy db: must not panic on
            // BucketAlreadyExists, and must not duplicate events.
            assert!(legacy_import(&mut ds, &conn, Some(legacy_path.to_str().unwrap())).unwrap());

            let bucket_id = ds.get_buckets().keys().next().unwrap().clone();
            let events = ds.get_events(&conn, &bucket_id, None, None, None).unwrap();
            assert_eq!(events.len(), 2, "re-import must not duplicate events");
        }

        #[test]
        fn forced_reimport_merges_only_new_events() {
            let tmp = tempfile::tempdir().unwrap();
            let legacy_path = tmp.path().join("legacy.db");
            write_fixture_legacy_db(
                &legacy_path,
                &[("2026-01-01 10:00:00+00:00", 5.0, r#"{"n": 1}"#)],
            );
            let (conn, mut ds) = new_datastore();
            assert!(legacy_import(&mut ds, &conn, Some(legacy_path.to_str().unwrap())).unwrap());

            // A later legacy export of the same bucket, with one new event
            // added alongside the one already imported.
            let legacy_path_v2 = tmp.path().join("legacy-v2.db");
            write_fixture_legacy_db(
                &legacy_path_v2,
                &[
                    ("2026-01-01 10:00:00+00:00", 5.0, r#"{"n": 1}"#),
                    ("2026-01-01 10:05:00+00:00", 5.0, r#"{"n": 2}"#),
                ],
            );
            assert!(legacy_import(&mut ds, &conn, Some(legacy_path_v2.to_str().unwrap())).unwrap());

            let bucket_id = ds.get_buckets().keys().next().unwrap().clone();
            let events = ds.get_events(&conn, &bucket_id, None, None, None).unwrap();
            assert_eq!(
                events.len(),
                2,
                "only the genuinely new event should be merged in"
            );
        }
    }
}

#[cfg(target_os = "android")]
mod import {
    use super::LegacyDatastoreImportError;
    use crate::datastore::DatastoreInstance;
    use rusqlite::Connection;

    pub(crate) fn default_import_source() -> Result<Option<String>, LegacyDatastoreImportError> {
        Ok(None)
    }

    pub fn legacy_import(
        _new_ds: &mut DatastoreInstance,
        _new_conn: &Connection,
        _legacy_db_path_override: Option<&str>,
    ) -> Result<bool, LegacyDatastoreImportError> {
        info!("Legacy import is not supported on Android, skipping");
        Ok(false)
    }
}
