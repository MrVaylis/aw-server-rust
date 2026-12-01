use aw_datastore::{Datastore, LegacyImportOptions};
use rusqlite::Connection;

#[test]
fn failed_legacy_import_rolls_back_all_buckets_and_can_be_retried() {
    let temp = tempfile::tempdir().unwrap();
    let source_path = temp.path().join("synthetic-legacy.sqlite");
    let target_path = temp.path().join("synthetic-target.sqlite");
    let source = Connection::open(&source_path).unwrap();
    source.execute_batch(
        "CREATE TABLE buckets (rowid INTEGER PRIMARY KEY, id TEXT UNIQUE, name TEXT, type TEXT, client TEXT, hostname TEXT, created TEXT, datastr TEXT);
         CREATE TABLE events (id INTEGER PRIMARY KEY, bucketrow INTEGER, starttime INTEGER, endtime INTEGER, datastr TEXT);
         INSERT INTO buckets VALUES (1, 'a', NULL, 'test', 'synthetic', 'synthetic', '2026-01-01T00:00:00Z', '{}');
         INSERT INTO buckets VALUES (2, 'b', NULL, 'test', 'synthetic', 'synthetic', '2026-01-01T00:00:00Z', '{}');
         INSERT INTO events VALUES (1, 1, 1234567, 1234568, '{}');
         INSERT INTO events VALUES (2, 2, 1234567, 1234568, '{INVALID');",
    ).unwrap();
    drop(source);
    let original = std::fs::read(&source_path).unwrap();
    let options = LegacyImportOptions {
        enabled: true,
        force: false,
        db_path_override: Some(source_path.to_str().unwrap().to_owned()),
    };
    let target = target_path.to_str().unwrap().to_owned();
    let writer = Datastore::new_with_legacy_import_opts(target.clone(), options.clone());
    assert!(writer.get_buckets().is_err());
    writer.close();
    // Проверяем durable state вместе с WAL. Immutable reader не предназначен
    // для БД сразу после аварийного завершения writer.
    let reader = Datastore::open_reader(target.clone()).unwrap();
    assert!(reader.get_buckets().unwrap().is_empty());
    assert!(reader
        .get_key_value("legacy_import_pending")
        .unwrap()
        .starts_with("explicit:"));
    reader.close();
    assert_eq!(std::fs::read(&source_path).unwrap(), original);

    let source = Connection::open(&source_path).unwrap();
    source
        .execute("UPDATE events SET datastr='{}' WHERE id=2", [])
        .unwrap();
    drop(source);
    let repaired = std::fs::read(&source_path).unwrap();
    let writer = Datastore::new_with_legacy_import_opts(target.clone(), options.clone());
    assert_eq!(writer.get_buckets().unwrap().len(), 2);
    assert_eq!(
        writer.get_key_value("legacy_import_pending").unwrap(),
        "done"
    );
    writer.close();
    let writer = Datastore::new_with_legacy_import_opts(target.clone(), options);
    assert_eq!(writer.get_event_count("a", None, None).unwrap(), 1);
    assert_eq!(writer.get_event_count("b", None, None).unwrap(), 1);
    writer.close();
    let reader = Datastore::open_reader(target).unwrap();
    for bucket in ["a", "b"] {
        let events = reader
            .get_events_unclipped(bucket, None, None, None)
            .unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].timestamp.timestamp_micros(), 1234567);
        assert_eq!(events[0].duration.num_nanoseconds(), Some(1000));
    }
    reader.close();
    assert_eq!(std::fs::read(&source_path).unwrap(), repaired);
}
