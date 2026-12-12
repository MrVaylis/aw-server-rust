use aw_datastore::{Datastore, DatastoreError};
use aw_models::native_sync::{
    parse_decimal, SyncEvent, SyncPublication, SyncReceipt, SyncRevision, SyncScope, SyncSnapshot,
    MAX_BYTES, MAX_EVENTS,
};
use chrono::{DateTime, Duration, Utc};
use rusqlite::{params, Connection};
use serde_json::{json, Map, Value};

const PROFILE_KEY: &str = "internal.native.profile_id";
const SOURCE: &str = "11111111111111111111111111111111";
const DESTINATION: &str = "22222222222222222222222222222222";
const OTHER: &str = "33333333333333333333333333333333";
const LARGE_ID: i64 = 9_007_199_254_740_993;

struct Fixture {
    _directory: tempfile::TempDir,
    path: String,
}

impl Fixture {
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let path = directory
            .path()
            .join("sync.sqlite")
            .to_str()
            .unwrap()
            .to_owned();
        Self {
            _directory: directory,
            path,
        }
    }

    fn open(&self) -> Datastore {
        Datastore::new(self.path.clone(), false)
    }

    fn initialized(&self) -> Datastore {
        let ds = self.open();
        ds.set_key_value_and_commit(PROFILE_KEY, DESTINATION)
            .unwrap();
        ds
    }

    fn sql(&self) -> Connection {
        Connection::open(&self.path).unwrap()
    }
}

fn scope() -> SyncScope {
    let start: DateTime<Utc> = "2026-01-01T00:00:00.123456789Z".parse().unwrap();
    SyncScope {
        source_profile: SOURCE.into(),
        destination_profile: DESTINATION.into(),
        bucket: "aw-watcher-window-synthetic".into(),
        start,
        end: start + Duration::days(1),
    }
}

fn event(id: i64, offset: i64, title: &str) -> SyncEvent {
    SyncEvent {
        id,
        timestamp: scope().start + Duration::seconds(offset),
        duration_ns: 987_654_321,
        data: Map::from_iter([("title".into(), json!(title))]),
    }
}

fn publication(
    scope: SyncScope,
    generation: u64,
    base: Option<SyncRevision>,
    events: Vec<SyncEvent>,
) -> SyncPublication {
    SyncPublication {
        confirm_local_sync: true,
        base,
        snapshot: SyncSnapshot::new(scope, generation, "currentwindow".into(), events).unwrap(),
    }
}

fn init(events: Vec<SyncEvent>) -> SyncPublication {
    publication(scope(), 1, None, events)
}

fn next(previous: &SyncPublication, events: Vec<SyncEvent>) -> SyncPublication {
    publication(
        previous.snapshot.scope.clone(),
        previous.snapshot.generation + 1,
        Some(previous.snapshot.identity()),
        events,
    )
}

fn state_key(scope: &SyncScope) -> String {
    format!("internal.native.sync.{}", scope.identity().unwrap())
}

fn conflict(result: Result<SyncReceipt, DatastoreError>) {
    assert!(
        matches!(result, Err(DatastoreError::InvalidEvent(message)) if message == "sync conflict")
    );
}

fn assert_replica(ds: &Datastore, publication: &SyncPublication, receipt: &SyncReceipt) {
    assert!(receipt.matches(publication).unwrap());
    let bucket = ds.get_bucket(&receipt.bucket_id).unwrap();
    assert_eq!(bucket.client, "aw-sync");
    assert_eq!(bucket.hostname, "!local");
    assert_eq!(bucket._type, publication.snapshot.bucket_type);
    assert_eq!(
        bucket.data,
        Map::from_iter([(
            "scope_hash".into(),
            json!(publication.snapshot.scope.identity().unwrap())
        )])
    );
    let events = ds
        .get_events_unclipped(&receipt.bucket_id, None, None, None)
        .unwrap();
    assert_eq!(events.len(), publication.snapshot.events.len());
    for (source, id) in publication.snapshot.events.iter().zip(&receipt.event_ids) {
        let dest = parse_decimal(id).unwrap();
        let stored = ds.get_event(&receipt.bucket_id, dest).unwrap();
        assert_eq!(stored.id, Some(dest));
        let mut exact = SyncEvent::from_event(stored).unwrap();
        exact.id = source.id;
        assert_eq!(&exact, source);
    }
}

#[test]
fn init_update_delete_replay_preserve_destination_ids_and_exact_events() {
    let fixture = Fixture::new();
    let ds = fixture.initialized();
    let a = event(LARGE_ID, 1, "synthetic-original");
    let b = event(LARGE_ID + 1, 2, "synthetic-deleted");
    let first = init(vec![a.clone(), b]);
    let first_receipt = ds.durable_sync_publication(first.clone()).unwrap();
    assert_replica(&ds, &first, &first_receipt);
    assert_ne!(parse_decimal(&first_receipt.event_ids[0]), Some(LARGE_ID));
    assert_eq!(
        ds.durable_sync_publication(first.clone()).unwrap(),
        first_receipt
    );
    let original_row = ds.get_bucket(&first_receipt.bucket_id).unwrap().bid;

    let changed = event(a.id, 3, "synthetic-changed");
    let new = event(LARGE_ID + 2, 4, "synthetic-new");
    let mut second = next(&first, vec![changed, new]);
    second.snapshot = SyncSnapshot::new(
        second.snapshot.scope.clone(),
        second.snapshot.generation,
        "afkstatus".into(),
        second.snapshot.events.clone(),
    )
    .unwrap();
    let second_receipt = ds.durable_sync_publication(second.clone()).unwrap();
    assert_replica(&ds, &second, &second_receipt);
    assert_eq!(
        ds.get_bucket(&second_receipt.bucket_id).unwrap().bid,
        original_row
    );
    assert_eq!(first_receipt.event_ids[0], second_receipt.event_ids[0]);
    assert_ne!(first_receipt.event_ids[1], second_receipt.event_ids[1]);
    assert!(matches!(
        ds.get_event(
            &second_receipt.bucket_id,
            parse_decimal(&first_receipt.event_ids[1]).unwrap()
        ),
        Err(DatastoreError::NoSuchEvent(..))
    ));
    conflict(ds.durable_sync_publication(first.clone()));
    let mut same_target_different_request = second.clone();
    same_target_different_request.base = None;
    conflict(ds.durable_sync_publication(same_target_different_request));

    let key = state_key(&scope());
    assert!(matches!(
        ds.get_key_value(&key),
        Err(DatastoreError::NoSuchKey(_))
    ));
    assert!(ds
        .get_key_values("internal.native.sync.%")
        .unwrap()
        .is_empty());
    assert!(!ds.get_key_values("%").unwrap().contains_key(&key));
    assert!(ds.set_key_value_and_commit(&key, "{}").is_err());
    assert!(ds
        .set_json_field_and_commit(&key, "receipt", Value::Null)
        .is_err());
    assert!(ds.delete_key_value(&key).is_err());
    ds.close();

    let conn = fixture.sql();
    let raw: String = conn
        .query_row("SELECT value FROM key_value WHERE key=?1", [&key], |row| {
            row.get(0)
        })
        .unwrap();
    assert!(!raw.contains("synthetic-changed") && !raw.contains("synthetic-new"));
    let ledger: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(
        ledger["receipt"],
        serde_json::to_value(&second_receipt).unwrap()
    );
    assert_eq!(ledger["mappings"].as_array().unwrap().len(), 2);
    drop(conn);

    let ds = fixture.open();
    assert_eq!(
        ds.durable_sync_publication(second.clone()).unwrap(),
        second_receipt
    );
    assert_replica(&ds, &second, &second_receipt);
    let empty = next(&second, vec![]);
    let empty_receipt = ds.durable_sync_publication(empty.clone()).unwrap();
    assert_replica(&ds, &empty, &empty_receipt);
    assert_eq!(ds.durable_sync_publication(empty).unwrap(), empty_receipt);
    ds.close();
}

#[test]
fn publication_requires_local_profile_confirmation_and_valid_base() {
    let fixture = Fixture::new();
    let ds = fixture.open();
    let first = init(vec![event(1, 0, "allowed")]);
    conflict(ds.durable_sync_publication(first.clone()));
    ds.set_key_value_and_commit(PROFILE_KEY, OTHER).unwrap();
    conflict(ds.durable_sync_publication(first.clone()));
    ds.set_key_value_and_commit(PROFILE_KEY, DESTINATION)
        .unwrap();
    let mut unconfirmed = first.clone();
    unconfirmed.confirm_local_sync = false;
    assert!(matches!(
        ds.durable_sync_publication(unconfirmed),
        Err(DatastoreError::InvalidEvent(_))
    ));
    conflict(ds.durable_sync_publication(next(&first, vec![])));
    assert!(ds.get_buckets().unwrap().is_empty());
    let receipt = ds.durable_sync_publication(first.clone()).unwrap();
    let wrong_base = publication(
        scope(),
        2,
        Some(SyncRevision {
            generation: 1,
            revision: "0".repeat(64),
        }),
        vec![],
    );
    conflict(ds.durable_sync_publication(wrong_base));
    ds.set_key_value_and_commit(PROFILE_KEY, OTHER).unwrap();
    conflict(ds.durable_sync_publication(first.clone()));
    ds.set_key_value_and_commit(PROFILE_KEY, DESTINATION)
        .unwrap();
    assert_replica(&ds, &first, &receipt);
    ds.close();
}

#[test]
fn legacy_metadata_digest_allows_replay_and_upgrade_on_next_publication() {
    let fixture = Fixture::new();
    let ds = fixture.initialized();
    let first = init(vec![event(LARGE_ID, 1, "original")]);
    let receipt = ds.durable_sync_publication(first.clone()).unwrap();
    ds.close();
    let key = state_key(&scope());
    let conn = fixture.sql();
    let metadata = conn
        .query_row(
            "SELECT id, type, client, hostname, created, data FROM buckets WHERE name=?1",
            [&receipt.bucket_id],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, Value>(5)?,
                ))
            },
        )
        .unwrap();
    let old = aw_models::native_sync::canonical_digest(metadata).unwrap();
    let raw: String = conn
        .query_row("SELECT value FROM key_value WHERE key=?1", [&key], |r| {
            r.get(0)
        })
        .unwrap();
    let mut state: Value = serde_json::from_str(&raw).unwrap();
    state["metadata_digest"] = json!(old);
    conn.execute(
        "UPDATE key_value SET value=?1 WHERE key=?2",
        params![state.to_string(), key],
    )
    .unwrap();
    drop(conn);
    let ds = fixture.open();
    assert_eq!(ds.durable_sync_publication(first.clone()).unwrap(), receipt);
    let second = next(&first, vec![]);
    let updated = ds.durable_sync_publication(second.clone()).unwrap();
    assert_replica(&ds, &second, &updated);
    ds.close();
    let raw: String = fixture
        .sql()
        .query_row("SELECT value FROM key_value WHERE key=?1", [&key], |r| {
            r.get(0)
        })
        .unwrap();
    let upgraded: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(
        upgraded["metadata_digest"],
        json!(aw_models::native_sync::canonical_digest((old, updated)).unwrap())
    );
}

#[test]
fn external_changes_and_partial_replica_state_conflict_on_update_and_replay() {
    for case in 0..14 {
        let fixture = Fixture::new();
        let ds = fixture.initialized();
        let first = init(vec![event(LARGE_ID, 1, "synthetic-original")]);
        let receipt = ds.durable_sync_publication(first.clone()).unwrap();
        let bucket_row = ds.get_bucket(&receipt.bucket_id).unwrap().bid.unwrap();
        let dest = parse_decimal(&receipt.event_ids[0]).unwrap();
        ds.close();

        let conn = fixture.sql();
        match case {
            0 => {
                conn.execute("UPDATE events SET data='{}' WHERE id=?1", [dest])
                    .unwrap();
            }
            1 => {
                conn.execute(
                    "INSERT INTO events(bucketrow,starttime,endtime,data) VALUES (?1,0,1,'{}')",
                    [bucket_row],
                )
                .unwrap();
            }
            2 => {
                conn.execute("DELETE FROM events WHERE id=?1", [dest])
                    .unwrap();
            }
            3 => {
                conn.execute(
                    "UPDATE buckets SET hostname='external' WHERE id=?1",
                    [bucket_row],
                )
                .unwrap();
            }
            4 => {
                conn.execute("DELETE FROM key_value WHERE key=?1", [state_key(&scope())])
                    .unwrap();
            }
            5 => {
                conn.execute("DELETE FROM events WHERE bucketrow=?1", [bucket_row])
                    .unwrap();
                conn.execute("DELETE FROM buckets WHERE id=?1", [bucket_row])
                    .unwrap();
            }
            6 => {
                conn.execute("UPDATE events SET data='broken-json' WHERE id=?1", [dest])
                    .unwrap();
            }
            7 => {
                conn.execute("UPDATE events SET id=id+1000 WHERE id=?1", [dest])
                    .unwrap();
            }
            8 => {
                conn.execute(
                    "UPDATE buckets SET client='external' WHERE id=?1",
                    [bucket_row],
                )
                .unwrap();
            }
            9 => {
                conn.execute("UPDATE buckets SET data='{}' WHERE id=?1", [bucket_row])
                    .unwrap();
            }
            10 => {
                conn.execute(
                    "UPDATE key_value SET value='{}' WHERE key=?1",
                    [state_key(&scope())],
                )
                .unwrap();
            }
            11 => {
                conn.execute(
                    "UPDATE buckets SET type='external' WHERE id=?1",
                    [bucket_row],
                )
                .unwrap();
            }
            12 => {
                conn.execute(
                    "UPDATE events SET data=zeroblob(?1) WHERE id=?2",
                    params![MAX_BYTES as i64 + 1, dest],
                )
                .unwrap();
            }
            13 => {
                conn.execute(
                    "UPDATE key_value SET value=replace(value,?1,?2) WHERE key=?3",
                    params![receipt.request_id, "0".repeat(64), state_key(&scope())],
                )
                .unwrap();
            }
            _ => unreachable!(),
        }
        drop(conn);

        let ds = fixture.open();
        conflict(ds.durable_sync_publication(first.clone()));
        conflict(ds.durable_sync_publication(next(&first, vec![])));
        ds.close();
    }

    let fixture = Fixture::new();
    let ds = fixture.initialized();
    let first = init(vec![]);
    let receipt = ds.durable_sync_publication(first.clone()).unwrap();
    let row = ds.get_bucket(&receipt.bucket_id).unwrap().bid.unwrap();
    ds.close();
    let conn = fixture.sql();
    conn.execute("UPDATE buckets SET id=id+100 WHERE id=?1", [row])
        .unwrap();
    drop(conn);
    let ds = fixture.open();
    conflict(ds.durable_sync_publication(first.clone()));
    conflict(ds.durable_sync_publication(next(&first, vec![])));
    ds.close();
}

#[test]
fn rollback_restores_existing_events_and_ledger_after_late_sql_error() {
    let fixture = Fixture::new();
    let ds = fixture.initialized();
    let first = init(vec![
        event(LARGE_ID, 1, "before"),
        event(LARGE_ID + 1, 2, "deleted"),
    ]);
    let receipt = ds.durable_sync_publication(first.clone()).unwrap();
    let second = next(
        &first,
        vec![
            event(LARGE_ID, 3, "after"),
            event(LARGE_ID + 2, 4, "inserted"),
        ],
    );
    ds.close();

    let conn = fixture.sql();
    conn.execute_batch("CREATE TRIGGER sync_test_fail_insert BEFORE INSERT ON events BEGIN SELECT RAISE(ABORT,'synthetic failure'); END;").unwrap();
    drop(conn);
    let ds = fixture.open();
    assert!(ds.durable_sync_publication(second.clone()).is_err());
    assert_replica(&ds, &first, &receipt);
    assert_eq!(ds.durable_sync_publication(first.clone()).unwrap(), receipt);
    ds.close();

    let conn = fixture.sql();
    conn.execute_batch("DROP TRIGGER sync_test_fail_insert")
        .unwrap();
    drop(conn);
    let ds = fixture.open();
    let updated = ds.durable_sync_publication(second.clone()).unwrap();
    assert_replica(&ds, &second, &updated);
    ds.close();
}

#[test]
fn init_rolls_back_bucket_and_events_when_ledger_write_fails() {
    let fixture = Fixture::new();
    let ds = fixture.initialized();
    ds.close();
    let conn = fixture.sql();
    conn.execute_batch("CREATE TRIGGER sync_test_fail_ledger BEFORE INSERT ON key_value WHEN NEW.key LIKE 'internal.native.sync.%' BEGIN SELECT RAISE(ABORT,'synthetic failure'); END;").unwrap();
    drop(conn);
    let ds = fixture.open();
    let first = init(vec![event(LARGE_ID, 0, "synthetic")]);
    assert!(ds.durable_sync_publication(first.clone()).is_err());
    assert!(ds.get_buckets().unwrap().is_empty());
    ds.close();
    let conn = fixture.sql();
    let count: i64 = conn
        .query_row("SELECT count(*) FROM events", [], |row| row.get(0))
        .unwrap();
    let ledger_count: i64 = conn
        .query_row(
            "SELECT count(*) FROM key_value WHERE key=?1",
            params![state_key(&scope())],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!((count, ledger_count), (0, 0));
    conn.execute_batch("DROP TRIGGER sync_test_fail_ledger")
        .unwrap();
    drop(conn);
    let ds = fixture.open();
    let receipt = ds.durable_sync_publication(first.clone()).unwrap();
    assert_replica(&ds, &first, &receipt);
    ds.close();
}

#[test]
fn privacy_rejects_drop_and_redaction_for_source_and_destination_on_init_update_and_replay() {
    let fixture = Fixture::new();
    let ds = fixture.initialized();
    let first = init(vec![event(LARGE_ID, 1, "synthetic-sensitive")]);
    let prefix = scope().bucket;
    let destination = scope().destination_bucket().unwrap();
    for bucket_prefix in [&prefix, &destination] {
        for action in ["drop", "redact"] {
            let rules = json!([{"enabled":true,"bucket_prefix":bucket_prefix,"field":"title","pattern":"synthetic-sensitive","action":action,"replacement":"masked"}]);
            ds.set_key_value_and_commit("settings.privacy_filters", &rules.to_string())
                .unwrap();
            conflict(ds.durable_sync_publication(first.clone()));
            assert!(ds.get_buckets().unwrap().is_empty());
        }
    }
    ds.delete_key_value("settings.privacy_filters").unwrap();
    let receipt = ds.durable_sync_publication(first.clone()).unwrap();
    // В целевой snapshot включено неизменённое событие, запрещённое новой политикой.
    let second = next(
        &first,
        vec![
            first.snapshot.events[0].clone(),
            event(LARGE_ID + 1, 2, "allowed"),
        ],
    );
    let rule = json!([{"enabled":true,"bucket_prefix":prefix,"field":"title","pattern":"synthetic-sensitive","action":"redact","replacement":"synthetic-sensitive"}]);
    ds.set_key_value_and_commit("settings.privacy_filters", &rule.to_string())
        .unwrap();
    conflict(ds.durable_sync_publication(first.clone()));
    conflict(ds.durable_sync_publication(second.clone()));
    assert_replica(&ds, &first, &receipt);
    ds.delete_key_value("settings.privacy_filters").unwrap();
    let updated = ds.durable_sync_publication(second.clone()).unwrap();
    assert_replica(&ds, &second, &updated);
    ds.close();
}

#[test]
fn event_limit_is_enforced_and_extra_physical_rows_are_conflicts() {
    let fixture = Fixture::new();
    let ds = fixture.initialized();
    let events: Vec<_> = (1..=MAX_EVENTS as i64)
        .map(|id| event(id, id, "synthetic"))
        .collect();
    let first = init(events);
    let mut too_many = first.clone();
    too_many
        .snapshot
        .events
        .push(event(MAX_EVENTS as i64 + 1, 0, "synthetic"));
    too_many.snapshot.revision = too_many.snapshot.revision().unwrap();
    assert!(matches!(
        ds.durable_sync_publication(too_many),
        Err(DatastoreError::InvalidEvent(_))
    ));
    assert!(ds.get_buckets().unwrap().is_empty());
    let receipt = ds.durable_sync_publication(first.clone()).unwrap();
    let row = ds.get_bucket(&receipt.bucket_id).unwrap().bid.unwrap();
    ds.close();
    let conn = fixture.sql();
    conn.execute(
        "INSERT INTO events(bucketrow,starttime,endtime,data) VALUES (?1,0,1,'{}')",
        [row],
    )
    .unwrap();
    drop(conn);
    let ds = fixture.open();
    conflict(ds.durable_sync_publication(first));
    ds.close();
}

#[test]
fn aggregate_payload_limit_rejects_individually_bounded_physical_rows() {
    let fixture = Fixture::new();
    let ds = fixture.initialized();
    let first = init(vec![event(1, 0, "first"), event(2, 1, "second")]);
    let receipt = ds.durable_sync_publication(first.clone()).unwrap();
    let row = ds.get_bucket(&receipt.bucket_id).unwrap().bid.unwrap();
    ds.close();

    let payload = json!({"title": "x".repeat(MAX_BYTES / 2)}).to_string();
    assert!(payload.len() < MAX_BYTES && 2 * payload.len() > MAX_BYTES);
    let conn = fixture.sql();
    assert_eq!(
        conn.execute(
            "UPDATE events SET data=?1 WHERE bucketrow=?2",
            params![payload, row]
        )
        .unwrap(),
        2
    );
    drop(conn);

    let ds = fixture.open();
    conflict(ds.durable_sync_publication(first.clone()));
    conflict(ds.durable_sync_publication(next(&first, vec![])));
    ds.close();
}
