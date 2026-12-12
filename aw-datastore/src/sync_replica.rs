//! Атомарная публикация explicit local sync в транзакции writer.

use std::collections::{BTreeMap, BTreeSet};

use aw_models::native_sync::{
    canonical_digest, parse_decimal, valid_revision, SyncEvent, SyncPublication, SyncReceipt,
    SyncScope, SyncSnapshot, MAX_BYTES, MAX_EVENTS,
};
use aw_models::Bucket;
use rusqlite::{Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::datastore::parse_event_row;
use crate::privacy_filter::{PrivacyFilterEngine, PrivacyFilterRule};
use crate::{DatastoreError, DatastoreInstance};

const KEY_PREFIX: &str = "internal.native.sync.";
const PROFILE_KEY: &str = "internal.native.profile_id";
const MAX_STATE_BYTES: usize = 128 * 1024;

pub(crate) fn is_internal_key(key: &str) -> bool {
    key.starts_with(KEY_PREFIX)
}

pub(crate) fn conflict() -> DatastoreError {
    DatastoreError::InvalidEvent("sync conflict".into())
}

fn sql_error(error: rusqlite::Error) -> DatastoreError {
    DatastoreError::InternalError(format!(
        "Sync SQLite operation failed: {:?}",
        error.sqlite_error_code()
    ))
}

fn digest(value: impl Serialize) -> Result<String, DatastoreError> {
    canonical_digest(value).map_err(|_| conflict())
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Mapping {
    source_id: i64,
    destination_id: i64,
    digest: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    bucket_row_id: i64,
    metadata_digest: String,
    receipt: SyncReceipt,
    mappings: Vec<Mapping>,
}

struct StoredBucket {
    row_id: i64,
    bucket_type: String,
    client: String,
    hostname: String,
    created: String,
    data: Map<String, Value>,
}

impl StoredBucket {
    fn metadata_digest(&self) -> Result<String, DatastoreError> {
        digest((
            self.row_id,
            &self.bucket_type,
            &self.client,
            &self.hostname,
            &self.created,
            &self.data,
        ))
    }

    fn matches(&self, data: &Map<String, Value>) -> bool {
        self.row_id > 0
            && self.client == "aw-sync"
            && self.hostname == "!local"
            && &self.data == data
    }
}

fn read_bucket(conn: &Connection, bucket: &str) -> Result<Option<StoredBucket>, DatastoreError> {
    let row = conn
        .query_row(
            "SELECT id, type, client, hostname, created, data FROM buckets WHERE name=?1",
            [bucket],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                ))
            },
        )
        .optional()
        .map_err(|error| match error {
            rusqlite::Error::InvalidColumnType(..)
            | rusqlite::Error::FromSqlConversionFailure(..) => conflict(),
            _ => sql_error(error),
        })?;
    row.map(|(row_id, bucket_type, client, hostname, created, raw)| {
        let data = serde_json::from_str(&raw).map_err(|_| conflict())?;
        Ok(StoredBucket {
            row_id,
            bucket_type,
            client,
            hostname,
            created,
            data,
        })
    })
    .transpose()
}

/// Читаем все строки bucket, в том числе события вне scope и повреждённые строки.
fn read_events(conn: &Connection, row_id: i64) -> Result<BTreeMap<i64, SyncEvent>, DatastoreError> {
    // Проверяем общий размер до десериализации даже при внешней правке БД.
    // LIMIT ограничивает число проверяемых строк при произвольном числе событий.
    let (count, bytes): (i64, i64) = conn
        .query_row(
            "SELECT count(*), coalesce(sum(length(CAST(data AS BLOB))), 0)
         FROM (SELECT data FROM events WHERE bucketrow=?1 LIMIT ?2)",
            rusqlite::params![row_id, (MAX_EVENTS + 1) as i64],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .map_err(sql_error)?;
    if count > MAX_EVENTS as i64 || bytes > MAX_BYTES as i64 {
        return Err(conflict());
    }
    let mut statement = conn.prepare_cached(
        "SELECT id, starttime, endtime, data FROM events WHERE bucketrow=?1 ORDER BY id LIMIT ?2",
    ).map_err(sql_error)?;
    let mut rows = statement
        .query(rusqlite::params![row_id, (MAX_EVENTS + 1) as i64])
        .map_err(sql_error)?;
    let mut events = BTreeMap::new();
    while let Some(row) = rows.next().map_err(sql_error)? {
        if events.len() == MAX_EVENTS {
            return Err(conflict());
        }
        let event = parse_event_row(row, None).map_err(|_| conflict())?;
        let event = SyncEvent::from_event(event).ok_or_else(conflict)?;
        if events.insert(event.id, event).is_some() {
            return Err(conflict());
        }
    }
    Ok(events)
}

fn read_key(conn: &Connection, key: &str) -> Result<Option<String>, DatastoreError> {
    conn.query_row("SELECT CASE WHEN length(CAST(value AS BLOB)) <= ?2 THEN value ELSE NULL END FROM key_value WHERE key=?1", rusqlite::params![key, MAX_STATE_BYTES as i64], |row| {
        row.get(0)
    })
    .optional()
    .map_err(|error| match error {
        rusqlite::Error::InvalidColumnType(..) | rusqlite::Error::FromSqlConversionFailure(..) => {
            conflict()
        }
        _ => sql_error(error),
    })
}

fn read_state(conn: &Connection, key: &str) -> Result<Option<State>, DatastoreError> {
    match read_key(conn, key)? {
        Some(raw) if raw.len() <= MAX_STATE_BYTES => {
            serde_json::from_str(&raw).map(Some).map_err(|_| conflict())
        }
        Some(_) => Err(conflict()),
        None => Ok(None),
    }
}

/// Сверяем receipt, полный набор физических ID, хеш каждого события и
/// реконструированную source-ревизию. Ledger не содержит исходных payload.
fn verify_state(
    conn: &Connection,
    scope: &SyncScope,
    bucket_id: &str,
    bucket: &StoredBucket,
    state: &State,
    data: &Map<String, Value>,
) -> Result<SyncSnapshot, DatastoreError> {
    let receipt = &state.receipt;
    // В раннем журнале хеш покрывал только метаданные бакета. Для новых
    // публикаций он также связывает request_id и порядок ID с репликой.
    // Старая запись читается до первой успешной дельты без перезаписи при replay.
    let metadata = bucket.metadata_digest()?;
    if state.bucket_row_id != bucket.row_id
        || !bucket.matches(data)
        || (state.metadata_digest != metadata
            && state.metadata_digest != digest((&metadata, receipt))?)
        || receipt.bucket_id != bucket_id
        || !valid_revision(&receipt.request_id)
        || !valid_revision(&receipt.revision)
        || state.mappings.len() > MAX_EVENTS
        || receipt.event_ids.len() != state.mappings.len()
    {
        return Err(conflict());
    }
    let mut stored = read_events(conn, bucket.row_id)?;
    if stored.len() != state.mappings.len() {
        return Err(conflict());
    }
    let mut source_events = Vec::with_capacity(state.mappings.len());
    for (mapping, id) in state.mappings.iter().zip(&receipt.event_ids) {
        if parse_decimal(id) != Some(mapping.destination_id) || mapping.destination_id <= 0 {
            return Err(conflict());
        }
        let mut event = stored
            .remove(&mapping.destination_id)
            .ok_or_else(conflict)?;
        event.id = mapping.source_id;
        if digest(&event)? != mapping.digest {
            return Err(conflict());
        }
        source_events.push(event);
    }
    let snapshot = SyncSnapshot::new(
        scope.clone(),
        receipt.generation,
        bucket.bucket_type.clone(),
        source_events,
    )
    .map_err(|_| conflict())?;
    if !stored.is_empty() || snapshot.revision != receipt.revision {
        return Err(conflict());
    }
    Ok(snapshot)
}

fn check_privacy(
    engine: &PrivacyFilterEngine,
    publication: &SyncPublication,
    bucket_id: &str,
) -> Result<(), DatastoreError> {
    // Учитываем даже redaction, которая совпала с исходным значением или
    // была отменена последующим правилом: такая публикация запрещена.
    let rules: Vec<PrivacyFilterRule> =
        serde_json::from_str(&engine.to_json().map_err(|_| conflict())?).map_err(|_| conflict())?;
    for source in &publication.snapshot.events {
        let event = source.clone().into_event(None).ok_or_else(conflict)?;
        for name in [publication.snapshot.scope.bucket.as_str(), bucket_id] {
            if rules.iter().any(|rule| rule.matches(name, &event)) {
                return Err(conflict());
            }
            let filtered = engine
                .filter_event(name, event.clone())
                .ok_or_else(conflict)?;
            if filtered.id != event.id || filtered != event {
                return Err(conflict());
            }
        }
    }
    Ok(())
}

pub(crate) fn publish(
    ds: &mut DatastoreInstance,
    conn: &Connection,
    engine: &PrivacyFilterEngine,
    publication: SyncPublication,
    cache_changed: &mut bool,
) -> Result<SyncReceipt, DatastoreError> {
    publication
        .validate()
        .map_err(|_| DatastoreError::InvalidEvent("invalid sync publication".into()))?;
    let target = &publication.snapshot;
    let scope = &target.scope;
    if read_key(conn, PROFILE_KEY)?.as_deref() != Some(scope.destination_profile.as_str()) {
        return Err(conflict());
    }
    let scope_hash = scope.identity().map_err(|_| conflict())?;
    let bucket_id = scope.destination_bucket().map_err(|_| conflict())?;
    let request_id = publication.request_id().map_err(|_| conflict())?;
    let key = format!("{KEY_PREFIX}{scope_hash}");
    let data = Map::from_iter([("scope_hash".into(), json!(scope_hash))]);
    check_privacy(engine, &publication, &bucket_id)?;

    let previous = read_state(conn, &key)?;
    let bucket = read_bucket(conn, &bucket_id)?;
    let mut old = BTreeMap::new();
    match (&previous, &bucket) {
        (None, None) if publication.base.is_none() => (),
        (Some(state), Some(bucket)) => {
            let current = verify_state(conn, scope, &bucket_id, bucket, state, &data)?;
            if state.receipt.request_id == request_id {
                if current != *target
                    || !state
                        .receipt
                        .matches(&publication)
                        .map_err(|_| conflict())?
                {
                    return Err(conflict());
                }
                return Ok(state.receipt.clone());
            }
            if publication.base.as_ref() != Some(&current.identity()) {
                return Err(conflict());
            }
            for mapping in &state.mappings {
                old.insert(mapping.source_id, mapping);
            }
        }
        _ => return Err(conflict()),
    }

    // Метаданные проверены непосредственно в SQLite. Перед обращением к
    // существующим методам записи обновляем их bucket cache.
    ds.reload_buckets(conn)?;
    *cache_changed = true;
    if let Some(bucket) = &bucket {
        if bucket.bucket_type != target.bucket_type {
            ds.update_bucket_metadata(
                conn,
                &bucket_id,
                "aw-sync".into(),
                target.bucket_type.clone(),
                data.clone(),
            )?;
        }
    } else {
        ds.create_bucket(
            conn,
            Bucket {
                bid: None,
                id: bucket_id.clone(),
                _type: target.bucket_type.clone(),
                client: "aw-sync".into(),
                hostname: "!local".into(),
                created: None,
                data: data.clone(),
                metadata: Default::default(),
                events: None,
                last_updated: None,
            },
        )?;
    }

    let retained: BTreeSet<i64> = target.events.iter().map(|event| event.id).collect();
    let deleted: Vec<i64> = old
        .iter()
        .filter(|(id, _)| !retained.contains(*id))
        .map(|(_, mapping)| mapping.destination_id)
        .collect();
    if !deleted.is_empty() {
        ds.delete_existing_events(conn, &bucket_id, deleted)?;
    }
    let mut mappings = Vec::with_capacity(target.events.len());
    for source in &target.events {
        let hash = digest(source)?;
        let destination_id = if let Some(mapping) = old.get(&source.id) {
            if mapping.digest != hash {
                let event = source
                    .clone()
                    .into_event(Some(mapping.destination_id))
                    .ok_or_else(conflict)?;
                ds.update_existing_event(conn, &bucket_id, &event)?;
            }
            mapping.destination_id
        } else {
            let event = source.clone().into_event(None).ok_or_else(conflict)?;
            ds.insert_events(conn, &bucket_id, vec![event])?
                .first()
                .and_then(|event| event.id)
                .filter(|id| *id > 0)
                .ok_or_else(conflict)?
        };
        mappings.push(Mapping {
            source_id: source.id,
            destination_id,
            digest: hash,
        });
    }

    let stored_bucket = read_bucket(conn, &bucket_id)?.ok_or_else(conflict)?;
    if let Some(previous_bucket) = &bucket {
        if stored_bucket.row_id != previous_bucket.row_id
            || stored_bucket.created != previous_bucket.created
        {
            return Err(conflict());
        }
    }
    let receipt = SyncReceipt {
        request_id,
        bucket_id: bucket_id.clone(),
        generation: target.generation,
        revision: target.revision.clone(),
        event_ids: mappings
            .iter()
            .map(|entry| entry.destination_id.to_string())
            .collect(),
    };
    let state = State {
        bucket_row_id: stored_bucket.row_id,
        metadata_digest: digest((stored_bucket.metadata_digest()?, &receipt))?,
        receipt,
        mappings,
    };
    let encoded = serde_json::to_string(&state).map_err(|_| conflict())?;
    if encoded.len() > MAX_STATE_BYTES {
        return Err(conflict());
    }
    ds.insert_key_value(conn, &key, &encoded)?;
    let stored_bucket = read_bucket(conn, &bucket_id)?.ok_or_else(conflict)?;
    if read_key(conn, &key)?.as_deref() != Some(encoded.as_str())
        || verify_state(conn, scope, &bucket_id, &stored_bucket, &state, &data)? != *target
        || !state
            .receipt
            .matches(&publication)
            .map_err(|_| conflict())?
    {
        return Err(conflict());
    }
    Ok(state.receipt)
}
