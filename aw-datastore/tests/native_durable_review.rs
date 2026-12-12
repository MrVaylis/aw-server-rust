use aw_datastore::{Datastore, DatastoreError, DurableImportBucket, DurableMutation};
use aw_models::{Bucket, BucketMetadata, Event};
use chrono::{DateTime, Duration, Utc};
use serde_json::{json, Map, Value};

fn bucket(id: &str) -> Bucket {
    Bucket {
        bid: None,
        id: id.into(),
        _type: "test".into(),
        client: "test".into(),
        hostname: "!local".into(),
        created: None,
        data: Map::new(),
        metadata: BucketMetadata::default(),
        events: None,
        last_updated: None,
    }
}

fn event(timestamp: &str, duration: Duration) -> Event {
    Event {
        id: None,
        timestamp: timestamp.parse::<DateTime<Utc>>().unwrap(),
        duration,
        data: Map::new(),
    }
}

#[test]
fn strict_export_uses_current_sqlite_snapshot_even_when_bucket_signature_is_unchanged() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory
        .path()
        .join("native.sqlite")
        .to_str()
        .unwrap()
        .to_owned();
    let writer = Datastore::new(path.clone(), false);
    writer.initialize_durable().unwrap();
    writer.create_bucket(&bucket("snapshot")).unwrap();
    let initial = event("2026-01-01T00:00:00Z", Duration::seconds(1));
    let receipt = writer
        .durable_write(
            "snapshot",
            "insert",
            "insert-hash",
            DurableMutation::Events(vec![initial]),
        )
        .unwrap();
    let id = receipt.event_ids[0].parse::<i64>().unwrap();

    let reader = Datastore::open_reader(path).unwrap();
    assert_eq!(reader.get_bucket("snapshot").unwrap()._type, "test");
    let before: Value =
        serde_json::from_slice(&reader.native_export(Some("snapshot")).unwrap()).unwrap();
    assert_eq!(before["buckets"]["snapshot"]["type"], "test");
    assert_eq!(
        before["buckets"]["snapshot"]["metadata"]["start"],
        "2026-01-01T00:00:00Z"
    );

    let data = json!({"revision":2}).as_object().unwrap().clone();
    writer
        .durable_write(
            "snapshot",
            "metadata",
            "metadata-hash",
            DurableMutation::UpdateBucket {
                client: "changed-client".into(),
                bucket_type: "changed-type".into(),
                data,
            },
        )
        .unwrap();
    let mut changed = event("2026-02-01T00:00:00.000000001Z", Duration::nanoseconds(3));
    changed.id = Some(id);
    writer
        .durable_write(
            "snapshot",
            "update",
            "update-hash",
            DurableMutation::UpdateEvent(changed),
        )
        .unwrap();

    let updated = reader.get_buckets().unwrap().remove("snapshot").unwrap();
    assert_eq!(updated._type, "changed-type");
    assert_eq!(
        updated.metadata.end,
        Some("2026-02-01T00:00:00.000000004Z".parse().unwrap())
    );
    assert_eq!(
        reader.get_bucket("snapshot").unwrap().client,
        "changed-client"
    );
    for selected in [None, Some("snapshot")] {
        let exported: Value =
            serde_json::from_slice(&reader.native_export(selected).unwrap()).unwrap();
        let bucket = &exported["buckets"]["snapshot"];
        assert_eq!(bucket["type"], "changed-type");
        assert_eq!(bucket["client"], "changed-client");
        assert_eq!(bucket["data"]["revision"], 2);
        assert_eq!(
            bucket["metadata"]["start"],
            "2026-02-01T00:00:00.000000001Z"
        );
        assert_eq!(bucket["metadata"]["end"], "2026-02-01T00:00:00.000000004Z");
        assert_eq!(bucket["events"][0]["id"], id.to_string());
        assert_eq!(bucket["events"][0]["duration_ns"], "3");
    }
    reader.close();
    writer.close();
}

#[test]
fn public_rust_import_rejects_invalid_typed_metadata_and_events_atomically() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory
        .path()
        .join("native.sqlite")
        .to_str()
        .unwrap()
        .to_owned();
    let datastore = Datastore::new(path, false);
    datastore.initialize_durable().unwrap();

    let valid = || DurableImportBucket {
        bucket: bucket("valid"),
        events: vec![event("2026-01-01T00:00:00Z", Duration::seconds(1))],
    };
    for case in 0..8 {
        let mut invalid = DurableImportBucket {
            bucket: bucket("invalid"),
            events: vec![event("2026-01-01T00:00:00Z", Duration::seconds(1))],
        };
        match case {
            0 => invalid.bucket.hostname = "invalid\nhost".into(),
            1 => invalid.bucket.metadata.start = Some("2026-01-02T00:00:00Z".parse().unwrap()),
            2 => invalid.bucket.bid = Some(42),
            3 => invalid.events[0].duration = Duration::seconds(-1),
            4 => invalid.events[0].id = Some(0),
            5 => invalid.bucket.last_updated = Some("2026-01-01T00:00:00Z".parse().unwrap()),
            6 => invalid.events[0].id = Some(i64::MAX - 4096),
            7 => invalid.events[0].id = Some(i64::MAX - 4097),
            _ => unreachable!(),
        }
        assert!(invalid.validate().is_err());
        let request = format!("invalid-{case}");
        assert!(matches!(
            datastore.durable_import(&request, &request, vec![valid(), invalid]),
            Err(DatastoreError::InvalidEvent(_))
        ));
        assert!(matches!(
            datastore.get_bucket("valid"),
            Err(DatastoreError::NoSuchBucket(_))
        ));
        assert!(matches!(
            datastore.get_durable_import_receipt(&request),
            Err(DatastoreError::NoSuchKey(_))
        ));
    }
    assert!(matches!(
        datastore.durable_import("bad request id", "hash", vec![valid()]),
        Err(DatastoreError::InvalidEvent(_))
    ));
    assert!(matches!(
        datastore.get_bucket("valid"),
        Err(DatastoreError::NoSuchBucket(_))
    ));
    let receipt = datastore
        .durable_import("valid", "hash-valid", vec![valid()])
        .unwrap();
    assert_eq!(receipt.event_ids["valid"].len(), 1);
    datastore.close();
}

#[test]
fn legacy_writes_are_visible_to_another_connection_on_return() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("legacy.sqlite");
    let ds = Datastore::new(path.to_str().unwrap().into(), false);
    ds.create_bucket(&bucket("history")).unwrap();
    ds.rename_bucket("history", "renamed").unwrap();
    let sql = rusqlite::Connection::open(&path).unwrap();
    let count = || {
        sql.query_row("SELECT COUNT(*) FROM events", [], |row| {
            row.get::<_, i64>(0)
        })
        .unwrap()
    };
    let first = event("2026-01-01T00:00:00Z", Duration::zero());
    ds.insert_events("renamed", &[first]).unwrap();
    assert_eq!(count(), 1);
    let pulse = event("2026-01-01T00:01:00Z", Duration::zero());
    ds.heartbeat("renamed", pulse, 1.0).unwrap();
    assert_eq!(count(), 2);
    ds.close();
}

#[test]
fn rename_preserves_replay_immediately_and_rolls_back_receipt_conflicts() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("native.sqlite");
    let ds = Datastore::new(path.to_str().unwrap().into(), false);
    ds.initialize_durable().unwrap();
    let insert = |name: &str, hash: &str| {
        ds.durable_write(
            name,
            "request",
            hash,
            DurableMutation::Events(vec![event("2026-01-01T00:00:00Z", Duration::zero())]),
        )
        .unwrap()
    };
    ds.create_bucket(&bucket("first")).unwrap();
    let receipt = insert("first", "hash");
    ds.rename_bucket("first", "second").unwrap();
    assert_eq!(ds.get_durable_receipt("first", "request").unwrap(), receipt);
    assert_eq!(
        ds.get_durable_receipt("second", "request").unwrap(),
        receipt
    );
    assert_eq!(insert("second", "hash"), receipt);
    assert_eq!(ds.get_event_count("second", None, None).unwrap(), 1);
    ds.rename_bucket("second", "first").unwrap();
    ds.create_bucket(&bucket("other")).unwrap();
    let other = insert("other", "different");
    assert!(ds.rename_bucket("other", "second").is_err());
    assert!(matches!(
        ds.get_bucket("second"),
        Err(DatastoreError::NoSuchBucket(_))
    ));
    assert_eq!(insert("other", "different"), other);
    assert_eq!(
        ds.get_durable_receipt("second", "request").unwrap(),
        receipt
    );
    ds.close();
}

#[test]
fn durable_insert_cannot_replace_rows_or_store_unreadable_intervals() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("native.sqlite");
    let ds = Datastore::new(path.to_str().unwrap().into(), false);
    ds.initialize_durable().unwrap();
    ds.create_bucket(&bucket("history")).unwrap();
    let original = event("2026-01-01T00:00:00Z", Duration::seconds(1));
    let receipt = ds
        .durable_write(
            "history",
            "initial",
            "hash",
            DurableMutation::Events(vec![original.clone()]),
        )
        .unwrap();
    let id = receipt.event_ids[0].parse().unwrap();
    let mut overwrite = event("2026-02-01T00:00:00Z", Duration::zero());
    overwrite.id = Some(id);
    let mut negative = overwrite.clone();
    negative.duration = Duration::seconds(-1);
    let leap = event("2016-12-31T23:59:60Z", Duration::zero());
    for mutation in [
        DurableMutation::Events(vec![original.clone(), overwrite.clone()]),
        DurableMutation::Heartbeat(overwrite, 1.0),
        DurableMutation::UpdateEvent(negative),
        DurableMutation::Events(vec![leap]),
        DurableMutation::Heartbeat(original.clone(), f64::NAN),
    ] {
        assert!(matches!(
            ds.durable_write("history", "bad", "bad-hash", mutation),
            Err(DatastoreError::InvalidEvent(_))
        ));
        assert!(matches!(
            ds.get_durable_receipt("history", "bad"),
            Err(DatastoreError::NoSuchKey(_))
        ));
    }
    assert_eq!(ds.get_event("history", id).unwrap(), original);
    assert_eq!(ds.get_event_count("history", None, None).unwrap(), 1);
    ds.close();
}

#[test]
fn skipped_receipt_and_transaction_rollback_leave_no_rows_or_cached_bounds() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("native.sqlite");
    let open = || Datastore::new(path.to_str().unwrap().into(), false);
    let ds = open();
    ds.initialize_durable().unwrap();
    ds.create_bucket(&bucket("history")).unwrap();
    ds.close();
    let sql = rusqlite::Connection::open(&path).unwrap();
    sql.execute_batch(
        "CREATE TRIGGER skip_receipt BEFORE INSERT ON aw_v1_bucket_receipts
         WHEN NEW.request_id = 'skip' BEGIN SELECT RAISE(IGNORE); END;
         CREATE TRIGGER rollback_receipt BEFORE INSERT ON aw_v1_bucket_receipts
         WHEN NEW.request_id = 'rollback' BEGIN SELECT RAISE(ROLLBACK, 'test'); END;",
    )
    .unwrap();
    drop(sql);
    let insert = |ds: &Datastore, request: &str| {
        ds.durable_write(
            "history",
            request,
            "hash",
            DurableMutation::Events(vec![event("2026-01-01T00:00:00Z", Duration::seconds(1))]),
        )
    };
    let ds = open();
    for request in ["skip", "rollback"] {
        assert!(insert(&ds, request).is_err());
        assert!(ds.get_bucket("history").unwrap().metadata.start.is_none());
        assert_eq!(ds.get_event_count("history", None, None).unwrap(), 0);
        assert!(matches!(
            ds.get_durable_receipt("history", request),
            Err(DatastoreError::NoSuchKey(_))
        ));
    }
    ds.close();
    let sql = rusqlite::Connection::open(&path).unwrap();
    sql.execute_batch("DROP TRIGGER skip_receipt; DROP TRIGGER rollback_receipt;")
        .unwrap();
    drop(sql);
    let ds = open();
    ds.initialize_durable().unwrap();
    for request in ["skip", "rollback"] {
        let receipt = insert(&ds, request).unwrap();
        assert_eq!(insert(&ds, request).unwrap(), receipt);
    }
    assert_eq!(ds.get_event_count("history", None, None).unwrap(), 2);
    ds.close();
}

#[test]
fn heartbeat_does_not_append_on_corrupt_last_event() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("native.sqlite");
    let open = || Datastore::new(path.to_str().unwrap().into(), false);
    let ds = open();
    ds.initialize_durable().unwrap();
    ds.create_bucket(&bucket("history")).unwrap();
    ds.close();
    let sql = rusqlite::Connection::open(&path).unwrap();
    sql.execute(
        "INSERT INTO events(bucketrow,starttime,endtime,data)
                 SELECT id,0,1,'broken' FROM buckets WHERE name='history'",
        [],
    )
    .unwrap();
    drop(sql);
    let ds = open();
    let pulse = event("2026-01-01T00:00:00Z", Duration::zero());
    assert!(matches!(
        ds.durable_write(
            "history",
            "pulse",
            "hash",
            DurableMutation::Heartbeat(pulse, 1.0)
        ),
        Err(DatastoreError::CorruptEvent(_))
    ));
    assert_eq!(ds.get_event_count("history", None, None).unwrap(), 1);
    assert!(matches!(
        ds.get_durable_receipt("history", "pulse"),
        Err(DatastoreError::NoSuchKey(_))
    ));
    ds.close();
}

#[test]
fn failed_batch_preserves_preceding_write_and_rolls_back_partial_inserts() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("native.sqlite");
    let open = || Datastore::new(path.to_str().unwrap().into(), false);
    let ds = open();
    ds.create_bucket(&bucket("history")).unwrap();
    ds.close();
    let sql = rusqlite::Connection::open(&path).unwrap();
    sql.execute_batch(
        "CREATE TRIGGER fail_second BEFORE INSERT ON events
         WHEN NEW.starttime = 2000000000 BEGIN SELECT RAISE(ABORT, 'test'); END;",
    )
    .unwrap();
    drop(sql);
    let ds = open();
    let first = event("1970-01-01T00:00:00Z", Duration::zero());
    ds.insert_events("history", std::slice::from_ref(&first))
        .unwrap();
    let batch = [
        event("1970-01-01T00:00:01Z", Duration::zero()),
        event("1970-01-01T00:00:02Z", Duration::zero()),
    ];
    assert!(ds.insert_events("history", &batch).is_err());
    assert_eq!(
        ds.get_bucket("history").unwrap().metadata.end,
        Some(first.timestamp)
    );
    ds.close();
    let ds = open();
    assert_eq!(
        ds.get_events("history", None, None, None).unwrap(),
        vec![first]
    );
    ds.close();
}
