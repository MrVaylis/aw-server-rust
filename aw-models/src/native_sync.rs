//! Exact event representation for explicitly selected native sync intervals.

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::io;

use crate::Event;

pub const FILE_VERSION: u8 = 3;
pub const MAX_EVENTS: usize = 256;
pub const MAX_BYTES: usize = 8 * 1024 * 1024;

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

pub fn valid_revision(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn valid_key(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && !matches!(value, "." | "..")
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn valid_profile(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Hash the JSON representation of a typed protocol object. Event payloads
/// are already JSON Values; callers must not pass raw non-finite floats (serde
/// represents those as JSON null before this function can inspect numbers).
pub fn canonical_digest(value: impl Serialize) -> Result<String, serde_json::Error> {
    let canonical = serde_json::to_value(value)?;
    let mut hash = Sha256::new();
    hash.update(b"aw-sync-canonical-v3\0");
    hash_value(&mut hash, &canonical)?;
    Ok(format!("{:x}", hash.finalize()))
}

fn hash_sized(hash: &mut Sha256, tag: u8, value: &[u8]) {
    hash.update([tag]);
    hash.update((value.len() as u64).to_be_bytes());
    hash.update(value);
}

// The v3 digest is defined by typed, length-delimited values, not the JSON
// printer. Integers use decimal ASCII, finite binary64 values their exact
// big-endian bits (including signed zero), and object keys UTF-8 byte order.
fn hash_value(hash: &mut Sha256, value: &Value) -> Result<(), serde_json::Error> {
    match value {
        Value::Null => hash.update(b"N"),
        Value::Bool(true) => hash.update(b"T"),
        Value::Bool(false) => hash.update(b"F"),
        Value::Number(number) => {
            if let Some(value) = number.as_i64() {
                hash_sized(hash, b'I', value.to_string().as_bytes());
            } else if let Some(value) = number.as_u64() {
                hash_sized(hash, b'I', value.to_string().as_bytes());
            } else {
                // Only finite binary64 is supported by this format; reject
                // values from an unsupported numeric representation.
                let value = number
                    .as_f64()
                    .filter(|value| value.is_finite() && number.is_f64())
                    .ok_or_else(|| {
                        <serde_json::Error as serde::ser::Error>::custom("unsupported sync number")
                    })?;
                hash.update(b"D");
                hash.update(value.to_bits().to_be_bytes());
            }
        }
        Value::String(value) => hash_sized(hash, b'S', value.as_bytes()),
        Value::Array(values) => {
            hash.update(b"A");
            hash.update((values.len() as u64).to_be_bytes());
            for value in values {
                hash_value(hash, value)?;
            }
        }
        Value::Object(object) => {
            hash.update(b"O");
            hash.update((object.len() as u64).to_be_bytes());
            let mut keys: Vec<_> = object.keys().collect();
            keys.sort_unstable_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
            for key in keys {
                hash_sized(hash, b'S', key.as_bytes());
                hash_value(hash, &object[key])?;
            }
        }
    }
    Ok(())
}

pub fn exact_timestamp_ns(timestamp: DateTime<Utc>) -> Option<i64> {
    let nanos = timestamp.timestamp_nanos_opt()?;
    (DateTime::<Utc>::from_timestamp_nanos(nanos) == timestamp).then_some(nanos)
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SyncScope {
    pub source_profile: String,
    pub destination_profile: String,
    pub bucket: String,
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
}

impl SyncScope {
    pub fn validate(&self) -> io::Result<()> {
        if !valid_profile(&self.source_profile)
            || !valid_profile(&self.destination_profile)
            || self.source_profile == self.destination_profile
            || !valid_key(&self.bucket, 512)
            || exact_timestamp_ns(self.start).is_none()
            || exact_timestamp_ns(self.end).is_none()
            || self.start >= self.end
            || self.end.signed_duration_since(self.start) > Duration::days(31)
        {
            return Err(invalid("invalid native sync scope"));
        }
        Ok(())
    }

    pub fn identity(&self) -> io::Result<String> {
        self.validate()?;
        canonical_digest(("aw-sync-scope-v3", self)).map_err(io::Error::other)
    }

    pub fn destination_bucket(&self) -> io::Result<String> {
        Ok(format!("aw-sync.replica.{}", self.identity()?))
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SyncRevision {
    pub generation: u64,
    pub revision: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SyncSnapshot {
    pub version: u8,
    pub scope: SyncScope,
    pub generation: u64,
    pub bucket_type: String,
    pub events: Vec<SyncEvent>,
    pub revision: String,
}

pub fn validate_events(events: &[SyncEvent], scope: &SyncScope) -> io::Result<()> {
    if events.len() > MAX_EVENTS {
        return Err(invalid("sync event limit exceeded"));
    }
    let mut previous = 0;
    for event in events {
        let end = event.end().ok_or_else(|| invalid("invalid exact event"))?;
        if event.id <= previous || event.timestamp > scope.end || end < scope.start {
            return Err(invalid("invalid sync event identity or interval"));
        }
        previous = event.id;
    }
    Ok(())
}

impl SyncSnapshot {
    pub fn new(
        scope: SyncScope,
        generation: u64,
        bucket_type: String,
        events: Vec<SyncEvent>,
    ) -> io::Result<Self> {
        let mut snapshot = Self {
            version: FILE_VERSION,
            scope,
            generation,
            bucket_type,
            events,
            revision: String::new(),
        };
        snapshot.revision = snapshot.revision()?;
        snapshot.validate(&snapshot.scope)?;
        Ok(snapshot)
    }

    pub fn revision(&self) -> io::Result<String> {
        canonical_digest((
            "aw-sync-snapshot-v3",
            self.version,
            &self.scope,
            self.generation,
            &self.bucket_type,
            &self.events,
        ))
        .map_err(io::Error::other)
    }

    pub fn identity(&self) -> SyncRevision {
        SyncRevision {
            generation: self.generation,
            revision: self.revision.clone(),
        }
    }

    pub fn validate(&self, scope: &SyncScope) -> io::Result<()> {
        scope.validate()?;
        if self.version != FILE_VERSION
            || &self.scope != scope
            || self.generation == 0
            || !valid_key(&self.bucket_type, 128)
            || !valid_revision(&self.revision)
        {
            return Err(invalid("invalid sync snapshot schema or identity"));
        }
        validate_events(&self.events, scope)?;
        if serde_json::to_vec(self).map_err(io::Error::other)?.len() > MAX_BYTES
            || self.revision()? != self.revision
        {
            return Err(invalid("sync snapshot size or revision mismatch"));
        }
        Ok(())
    }
}

/// A full target snapshot and the one exact base revision it may replace.
/// The destination reconstructs the delta in its writer transaction.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SyncPublication {
    pub confirm_local_sync: bool,
    pub base: Option<SyncRevision>,
    pub snapshot: SyncSnapshot,
}

impl SyncPublication {
    pub fn validate(&self) -> io::Result<()> {
        self.snapshot.validate(&self.snapshot.scope)?;
        if !self.confirm_local_sync
            || self.base.as_ref().is_some_and(|base| {
                base.generation == 0
                    || !valid_revision(&base.revision)
                    || base.generation.checked_add(1) != Some(self.snapshot.generation)
            })
            || serde_json::to_vec(self).map_err(io::Error::other)?.len() > MAX_BYTES
        {
            return Err(invalid("invalid sync publication or base"));
        }
        Ok(())
    }

    pub fn request_id(&self) -> io::Result<String> {
        self.validate()?;
        canonical_digest(("aw-sync-publication-v3", self)).map_err(io::Error::other)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SyncReceipt {
    pub request_id: String,
    pub bucket_id: String,
    pub generation: u64,
    pub revision: String,
    /// Destination IDs in ascending source-ID order.
    pub event_ids: Vec<String>,
}

impl SyncReceipt {
    pub fn matches(&self, publication: &SyncPublication) -> io::Result<bool> {
        use std::collections::HashSet;
        let mut ids = HashSet::new();
        Ok(self.request_id == publication.request_id()?
            && self.bucket_id == publication.snapshot.scope.destination_bucket()?
            && self.generation == publication.snapshot.generation
            && self.revision == publication.snapshot.revision
            && self.event_ids.len() == publication.snapshot.events.len()
            && self
                .event_ids
                .iter()
                .all(|id| parse_decimal(id).is_some_and(|id| id > 0 && ids.insert(id))))
    }
}

/// File and native sync wire format. IDs and nanoseconds are canonical decimal
/// strings, so neither JavaScript nor a floating seconds conversion loses bits.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SyncEvent {
    #[serde(with = "decimal")]
    pub id: i64,
    pub timestamp: DateTime<Utc>,
    #[serde(with = "decimal")]
    pub duration_ns: i64,
    pub data: Map<String, Value>,
}

impl SyncEvent {
    pub fn from_event(event: Event) -> Option<Self> {
        let value = Self {
            id: event.id?,
            timestamp: event.timestamp,
            duration_ns: event.duration.num_nanoseconds()?,
            data: event.data,
        };
        value.end().map(|_| value)
    }

    /// Validate the complete representable native interval, not just its start.
    pub fn end(&self) -> Option<DateTime<Utc>> {
        if self.id <= 0 || self.duration_ns < 0 {
            return None;
        }
        exact_timestamp_ns(self.timestamp)?;
        self.timestamp
            .checked_add_signed(Duration::nanoseconds(self.duration_ns))
            .filter(|end| exact_timestamp_ns(*end).is_some())
    }

    /// Source IDs are never used as destination SQLite row IDs.
    pub fn into_event(self, destination_id: Option<i64>) -> Option<Event> {
        self.end()?;
        if destination_id.is_some_and(|id| id <= 0) {
            return None;
        }
        Some(Event {
            id: destination_id,
            timestamp: self.timestamp,
            duration: Duration::nanoseconds(self.duration_ns),
            data: self.data,
        })
    }
}

pub fn parse_decimal(value: &str) -> Option<i64> {
    let number = value.parse::<i64>().ok()?;
    (number.to_string() == value).then_some(number)
}

mod decimal {
    use super::*;

    pub fn serialize<S: serde::Serializer>(value: &i64, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&value.to_string())
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<i64, D::Error> {
        let value = String::deserialize(deserializer)?;
        parse_decimal(&value)
            .ok_or_else(|| serde::de::Error::custom("expected canonical i64 decimal"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn canonical_digest_is_independent_of_json_printing_and_object_order() {
        let value: Value = serde_json::from_str(r#"{"z":[null,true,false,-0.0,0.0,0.1,9007199254740993,18446744073709551615,-9223372036854775808,1.2345678901234567],"a":{"é":"漢字","alpha":1}}"#).unwrap();
        let expected = "3b07327300986cc30465d0a09f53407cb07e137e1a1315d7dbef701fd8244532";
        assert_eq!(canonical_digest(&value).unwrap(), expected);
        let roundtrip: Value =
            serde_json::from_slice(&serde_json::to_vec(&value).unwrap()).unwrap();
        assert_eq!(canonical_digest(roundtrip).unwrap(), expected);
        assert_ne!(
            canonical_digest(json!(-0.0)).unwrap(),
            canonical_digest(json!(0.0)).unwrap()
        );
        assert_ne!(
            canonical_digest(json!(1)).unwrap(),
            canonical_digest(json!(1.0)).unwrap()
        );
    }

    #[test]
    fn rejects_non_invertible_leap_second_timestamps() {
        let leap: DateTime<Utc> = "2016-12-31T23:59:60Z".parse().unwrap();
        assert!(leap.timestamp_nanos_opt().is_some());
        assert!(exact_timestamp_ns(leap).is_none());
        let mut scope = scope();
        scope.start = leap;
        scope.end = leap + Duration::seconds(1);
        assert!(scope.validate().is_err());
    }

    fn scope() -> SyncScope {
        let start = "2026-01-01T00:00:00Z".parse().unwrap();
        SyncScope {
            source_profile: "a".repeat(32),
            destination_profile: "b".repeat(32),
            bucket: "synthetic".into(),
            start,
            end: start + Duration::days(1),
        }
    }

    #[test]
    fn publication_is_scope_revision_and_explicit_consent_bound() {
        let snapshot = SyncSnapshot::new(scope(), 1, "currentwindow".into(), vec![]).unwrap();
        let mut publication = SyncPublication {
            confirm_local_sync: true,
            base: None,
            snapshot,
        };
        let first = publication.request_id().unwrap();
        let mut other = scope();
        other.destination_profile = "c".repeat(32);
        assert_ne!(
            other.destination_bucket().unwrap(),
            publication.snapshot.scope.destination_bucket().unwrap()
        );
        publication.confirm_local_sync = false;
        assert!(publication.request_id().is_err());
        publication.confirm_local_sync = true;
        let base = publication.snapshot.identity();
        publication.snapshot =
            SyncSnapshot::new(scope(), 2, "currentwindow".into(), vec![]).unwrap();
        publication.base = Some(base);
        assert_ne!(first, publication.request_id().unwrap());
        publication.base.as_mut().unwrap().generation = 2;
        assert!(publication.request_id().is_err());
    }

    #[test]
    fn snapshot_revision_covers_bucket_type_and_exact_event_bits() {
        let scope = scope();
        let mut event = SyncEvent {
            id: 9007199254740993,
            timestamp: scope.start,
            duration_ns: 9007199254740993,
            data: Map::new(),
        };
        let first = SyncSnapshot::new(
            scope.clone(),
            1,
            "currentwindow".into(),
            vec![event.clone()],
        )
        .unwrap();
        event.duration_ns -= 1;
        let second = SyncSnapshot::new(
            scope.clone(),
            1,
            "currentwindow".into(),
            vec![event.clone()],
        )
        .unwrap();
        assert_ne!(first.revision, second.revision);
        let other_type =
            SyncSnapshot::new(scope, 1, "web.tab.current".into(), vec![event]).unwrap();
        assert_ne!(second.revision, other_type.revision);
        let mut wrong = second;
        wrong.version = 2;
        assert!(wrong.validate(&wrong.scope).is_err());
    }

    #[test]
    fn sync_events_round_trip_exact_ids_and_durations() {
        let event = SyncEvent {
            id: 9_007_199_254_740_993,
            timestamp: "2026-01-01T00:00:00.123456789Z".parse().unwrap(),
            duration_ns: 9_007_199_254_740_993,
            data: Map::new(),
        };
        let wire = serde_json::to_value(&event).unwrap();
        assert_eq!(wire["id"], json!("9007199254740993"));
        assert_eq!(wire["duration_ns"], json!("9007199254740993"));
        assert_eq!(serde_json::from_value::<SyncEvent>(wire).unwrap(), event);
        let stored = event.clone().into_event(Some(42)).unwrap();
        assert_eq!(stored.id, Some(42));
        assert_eq!(stored.duration.num_nanoseconds(), Some(event.duration_ns));
    }

    #[test]
    fn sync_event_rejects_noncanonical_values_and_invalid_intervals() {
        for value in ["+1", "01", "-0", "9223372036854775808"] {
            assert!(parse_decimal(value).is_none());
        }
        let mut event = SyncEvent {
            id: 1,
            timestamp: DateTime::<Utc>::from_timestamp_nanos(i64::MAX - 1),
            duration_ns: 2,
            data: Map::new(),
        };
        assert!(event.end().is_none());
        event.duration_ns = 0;
        assert!(event.end().is_some());
        event.id = 0;
        assert!(event.end().is_none());
    }
}
