//! Локальный транспорт v1. Сбор данных и хранение очереди принадлежат вызывающему модулю.

use std::io::Read;
use std::time::Duration;

use aw_models::native_sync::{
    exact_timestamp_ns, parse_decimal, SyncEvent, SyncPublication, SyncReceipt,
    MAX_BYTES as MAX_SYNC_BYTES,
};
use aw_models::{Bucket, Event, Query};
use chrono::{DateTime, Utc};
use reqwest::blocking::{Client, Response};
use reqwest::{Method, StatusCode, Url};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

const MAX_BODY_BYTES: usize = 256 * 1024;
const MAX_ACK_BYTES: usize = 64 * 1024;
const MAX_EVENT_PAGE_BYTES: usize = 512 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum NativeError {
    #[error("Invalid native request")]
    InvalidRequest,
    #[error("Native connection failed or response was interrupted")]
    Transport,
    #[error("Native endpoint returned HTTP {0}")]
    Http(StatusCode),
    #[error("Native durable acknowledgement could not be verified")]
    InvalidAck,
}

impl NativeError {
    /// Повтор разрешён только с тем же payload и request_id в том же профиле.
    pub fn retryable(&self) -> bool {
        match self {
            Self::Transport => true,
            Self::Http(status) => {
                *status == StatusCode::REQUEST_TIMEOUT
                    || *status == StatusCode::TOO_MANY_REQUESTS
                    || status.is_server_error()
            }
            _ => false,
        }
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct NativeReceipt {
    pub request_id: String,
    pub accepted: usize,
    pub event_ids: Vec<String>,
}

/// Операция хранит неизменный сериализованный запрос. После неоднозначного
/// результата нужно сохранить её, а не создавать новый request_id.
#[derive(Clone)]
pub struct PreparedWrite {
    bucket: String,
    request_id: String,
    endpoint: &'static str,
    accepted: usize,
    body: Vec<u8>,
}

impl PreparedWrite {
    pub fn events(bucket: &str, request_id: &str, events: &[Event]) -> Result<Self, NativeError> {
        if events.is_empty() || events.len() > 16 || !events.iter().all(valid_event) {
            return Err(NativeError::InvalidRequest);
        }
        Self::new(
            bucket,
            request_id,
            "events",
            events.len(),
            &json!({"request_id": request_id, "events": events}),
        )
    }

    pub fn heartbeat(
        bucket: &str,
        request_id: &str,
        event: &Event,
        pulsetime: f64,
    ) -> Result<Self, NativeError> {
        if !valid_event(event) || !pulsetime.is_finite() || !(0.0..=60.0).contains(&pulsetime) {
            return Err(NativeError::InvalidRequest);
        }
        Self::new(
            bucket,
            request_id,
            "heartbeat",
            1,
            &json!({"request_id": request_id, "event": event, "pulsetime": pulsetime}),
        )
    }

    fn new(
        bucket: &str,
        request_id: &str,
        endpoint: &'static str,
        accepted: usize,
        payload: &Value,
    ) -> Result<Self, NativeError> {
        if !valid_key(bucket, 512) || !valid_key(request_id, 64) {
            return Err(NativeError::InvalidRequest);
        }
        let body = serde_json::to_vec(payload).map_err(|_| NativeError::InvalidRequest)?;
        if body.len() > MAX_BODY_BYTES {
            return Err(NativeError::InvalidRequest);
        }
        Ok(Self {
            bucket: bucket.into(),
            request_id: request_id.into(),
            endpoint,
            accepted,
            body,
        })
    }

    pub fn request_id(&self) -> &str {
        &self.request_id
    }
    pub fn body_len(&self) -> usize {
        self.body.len()
    }

    #[cfg(feature = "agent")]
    pub(crate) fn event_payload(&self) -> Result<(&str, &[u8]), NativeError> {
        if self.endpoint != "events" {
            return Err(NativeError::InvalidRequest);
        }
        Ok((&self.bucket, &self.body))
    }

    #[cfg(feature = "agent")]
    pub(crate) fn restore_events(bucket: &str, body: &[u8]) -> Result<Self, NativeError> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Payload {
            request_id: String,
            events: Vec<Event>,
        }
        if body.len() > MAX_BODY_BYTES {
            return Err(NativeError::InvalidRequest);
        }
        let payload: Payload =
            serde_json::from_slice(body).map_err(|_| NativeError::InvalidRequest)?;
        let write = Self::events(bucket, &payload.request_id, &payload.events)?;
        if write.body != body {
            return Err(NativeError::InvalidRequest);
        }
        Ok(write)
    }
}

fn valid_key(value: &str, max: usize) -> bool {
    !value.is_empty()
        && !matches!(value, "." | "..")
        && value.len() <= max
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn valid_event(event: &Event) -> bool {
    event.id.is_none()
        && event.duration >= chrono::Duration::zero()
        && event.timestamp.timestamp_nanos_opt().is_some()
        && event
            .timestamp
            .checked_add_signed(event.duration)
            .and_then(|end| end.timestamp_nanos_opt())
            .is_some()
}

#[derive(Deserialize)]
struct Envelope {
    api_version: String,
    mode: String,
}

impl Envelope {
    fn verify(&self) -> Result<(), NativeError> {
        if self.api_version == "v1" && self.mode == "durable" {
            Ok(())
        } else {
            Err(NativeError::InvalidAck)
        }
    }
}

#[derive(Deserialize)]
struct InfoAck {
    #[serde(flatten)]
    envelope: Envelope,
    durable_writes: bool,
    profile_id: Option<String>,
    #[serde(default)]
    embedded_webui: bool,
}

#[derive(Deserialize)]
struct BucketAck {
    #[serde(flatten)]
    envelope: Envelope,
    bucket: Bucket,
}

#[derive(Deserialize)]
struct SettingAck {
    #[serde(flatten)]
    envelope: Envelope,
    key: String,
    value: bool,
}

#[derive(Deserialize)]
struct QueryAck {
    #[serde(flatten)]
    envelope: Envelope,
    results: Vec<Value>,
}

#[derive(Deserialize)]
struct CountAck {
    #[serde(flatten)]
    envelope: Envelope,
    count: u64,
}

#[derive(Deserialize)]
struct PageAck {
    #[serde(flatten)]
    envelope: Envelope,
    events: Vec<PageEvent>,
    next_cursor: Option<String>,
}

#[derive(Deserialize)]
struct PageEvent {
    id: i64,
    id_str: Option<String>,
    timestamp: DateTime<Utc>,
    duration: f64,
    duration_ns: Option<String>,
    data: Map<String, Value>,
}

impl PageEvent {
    fn into_event(self, require_exact: bool) -> Result<Event, NativeError> {
        let (id, duration_ns) = match (&self.id_str, &self.duration_ns) {
            (Some(id), Some(duration)) => (
                parse_decimal(id).ok_or(NativeError::InvalidAck)?,
                parse_decimal(duration).ok_or(NativeError::InvalidAck)?,
            ),
            (None, None) if !require_exact => (
                self.id,
                aw_models::seconds_to_nanos(self.duration).ok_or(NativeError::InvalidAck)?,
            ),
            _ => return Err(NativeError::InvalidAck),
        };
        let seconds = duration_ns as f64 / 1e9;
        if id != self.id
            || !self.duration.is_finite()
            || self.duration < 0.0
            || (self.duration - seconds).abs() > seconds.abs().max(1.0) * f64::EPSILON
        {
            return Err(NativeError::InvalidAck);
        }
        SyncEvent {
            id,
            timestamp: self.timestamp,
            duration_ns,
            data: self.data,
        }
        .into_event(Some(id))
        .ok_or(NativeError::InvalidAck)
    }
}

type PagePosition = (std::cmp::Reverse<i64>, i64, i64);

fn page_position(event: &Event) -> Option<PagePosition> {
    let start = exact_timestamp_ns(event.timestamp)?;
    let end = exact_timestamp_ns(event.timestamp.checked_add_signed(event.duration)?)?;
    Some((std::cmp::Reverse(start), end, event.id?))
}

fn cursor_position(cursor: &str) -> Option<PagePosition> {
    let mut parts = cursor.split(':');
    let start = parse_decimal(parts.next()?)?;
    let end = parse_decimal(parts.next()?)?;
    let id = parse_decimal(parts.next()?)?;
    (parts.next().is_none() && start <= end && id > 0).then_some((
        std::cmp::Reverse(start),
        end,
        id,
    ))
}

fn validate_exact_page(events: &[Event], cursor: Option<&str>, next: Option<&str>) -> bool {
    let mut previous = match cursor {
        Some(value) => match cursor_position(value) {
            Some(position) => Some(position),
            None => return false,
        },
        None => None,
    };
    let mut ids = std::collections::HashSet::new();
    for event in events {
        let Some(position) = page_position(event) else {
            return false;
        };
        if !ids.insert(position.2) || previous.is_some_and(|last| last >= position) {
            return false;
        }
        previous = Some(position);
    }
    next.is_none_or(|value| {
        !events.is_empty()
            && cursor_position(value).is_some_and(|position| Some(position) == previous)
    })
}

pub struct NativeEventPage {
    pub events: Vec<Event>,
    pub next_cursor: Option<String>,
}

#[derive(Deserialize)]
struct WriteAck {
    #[serde(flatten)]
    envelope: Envelope,
    durable: bool,
    bucket_id: String,
    receipt: NativeReceipt,
}

#[derive(Deserialize)]
struct SyncAck {
    #[serde(flatten)]
    envelope: Envelope,
    durable: bool,
    profile_id: String,
    receipt: SyncReceipt,
}

impl SyncAck {
    fn verify(self, publication: &SyncPublication) -> Result<SyncReceipt, NativeError> {
        self.envelope.verify()?;
        if !self.durable
            || self.profile_id != publication.snapshot.scope.destination_profile
            || !self
                .receipt
                .matches(publication)
                .map_err(|_| NativeError::InvalidAck)?
        {
            return Err(NativeError::InvalidAck);
        }
        Ok(self.receipt)
    }
}

impl WriteAck {
    fn verify(self, write: &PreparedWrite) -> Result<NativeReceipt, NativeError> {
        self.envelope.verify()?;
        if !self.durable
            || self.bucket_id != write.bucket
            || self.receipt.request_id != write.request_id
            || self.receipt.accepted != write.accepted
            || self.receipt.event_ids.len() > write.accepted
            || self
                .receipt
                .event_ids
                .iter()
                .any(|id| id.parse::<i64>().is_err())
        {
            return Err(NativeError::InvalidAck);
        }
        Ok(self.receipt)
    }
}

/// Явно выбранный loopback-порт, без proxy, redirects или fallback на legacy.
/// Каждый вызов имеет конечный timeout. Автоматических повторов нет.
pub struct NativeClient {
    client: Client,
    base: Url,
    profile_id: Option<String>,
    #[cfg(all(feature = "agent", windows))]
    endpoint_guard: Option<Box<dyn Fn() -> bool + Send + Sync>>,
}

pub fn valid_profile_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

impl NativeClient {
    pub fn new(port: u16) -> Result<Self, NativeError> {
        Self::new_with_api_key(port, None)
    }

    pub fn new_with_api_key(port: u16, api_key: Option<&str>) -> Result<Self, NativeError> {
        Self::connect(port, None, api_key)
    }

    pub fn for_profile(port: u16, profile_id: &str) -> Result<Self, NativeError> {
        Self::for_profile_with_api_key(port, profile_id, None)
    }

    pub fn for_profile_with_api_key(
        port: u16,
        profile_id: &str,
        api_key: Option<&str>,
    ) -> Result<Self, NativeError> {
        if !valid_profile_id(profile_id) {
            return Err(NativeError::InvalidRequest);
        }
        Self::connect(port, Some(profile_id.to_owned()), api_key)
    }

    fn connect(
        port: u16,
        profile_id: Option<String>,
        api_key: Option<&str>,
    ) -> Result<Self, NativeError> {
        if port == 0 {
            return Err(NativeError::InvalidRequest);
        }
        let route = if profile_id.is_some() {
            "profile-bound/"
        } else {
            ""
        };
        let base = Url::parse(&format!("http://127.0.0.1:{port}/api/v1/{route}"))
            .map_err(|_| NativeError::InvalidRequest)?;
        let mut headers = reqwest::header::HeaderMap::new();
        if let Some(key) = api_key {
            if !(16..=256).contains(&key.len()) || !key.bytes().all(|byte| byte.is_ascii_graphic())
            {
                return Err(NativeError::InvalidRequest);
            }
            let mut authorization =
                reqwest::header::HeaderValue::from_str(&format!("Bearer {key}"))
                    .map_err(|_| NativeError::InvalidRequest)?;
            authorization.set_sensitive(true);
            headers.insert(reqwest::header::AUTHORIZATION, authorization);
        }
        let client = Client::builder()
            .default_headers(headers)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(1))
            .timeout(Duration::from_secs(5))
            .build()
            .map_err(|_| NativeError::Transport)?;
        Ok(Self {
            client,
            base,
            profile_id,
            #[cfg(all(feature = "agent", windows))]
            endpoint_guard: None,
        })
    }

    /// Штатный launcher проверяет владельца loopback listener перед каждым запросом.
    #[cfg(all(feature = "agent", windows))]
    pub(crate) fn guard_managed_endpoint(
        mut self,
        guard: impl Fn() -> bool + Send + Sync + 'static,
    ) -> Self {
        self.endpoint_guard = Some(Box::new(guard));
        self
    }

    #[cfg(all(feature = "agent", windows))]
    fn check_endpoint(&self) -> Result<(), NativeError> {
        if self.endpoint_guard.as_ref().is_some_and(|guard| !guard()) {
            return Err(NativeError::Transport);
        }
        Ok(())
    }

    pub fn expected_profile(&self) -> Option<&str> {
        self.profile_id.as_deref()
    }

    fn request<T: serde::de::DeserializeOwned>(
        &self,
        method: Method,
        segments: &[&str],
        body: Option<&[u8]>,
    ) -> Result<T, NativeError> {
        self.request_bounded(method, segments, body, &[], MAX_ACK_BYTES)
    }

    fn request_bounded<T: serde::de::DeserializeOwned>(
        &self,
        method: Method,
        segments: &[&str],
        body: Option<&[u8]>,
        parameters: &[(&str, String)],
        max_bytes: usize,
    ) -> Result<T, NativeError> {
        #[cfg(all(feature = "agent", windows))]
        self.check_endpoint()?;
        let mut url = self.base.clone();
        url.path_segments_mut()
            .map_err(|_| NativeError::InvalidRequest)?
            .pop_if_empty()
            .extend(segments);
        if !parameters.is_empty() {
            url.query_pairs_mut().extend_pairs(parameters);
        }
        let mut request = self
            .client
            .request(method, url)
            .timeout(Duration::from_secs(5));
        if let Some(id) = &self.profile_id {
            request = request.header("X-AW-Profile-Id", id);
        }
        if let Some(body) = body {
            request = request
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(body.to_vec());
        }
        let response = request.send().map_err(|_| NativeError::Transport)?;
        let result = decode_response(response, max_bytes);
        #[cfg(all(feature = "agent", windows))]
        self.check_endpoint()?;
        result
    }

    fn require_profile(&self) -> Result<(), NativeError> {
        self.expected_profile()
            .map(|_| ())
            .ok_or(NativeError::InvalidRequest)
    }

    /// Явная проверка внешнего native engine для desktop shell.
    pub fn verify_embedded_webui(&self) -> Result<(), NativeError> {
        self.require_profile()?;
        let ack: InfoAck = self.request(Method::GET, &["info"], None)?;
        ack.envelope.verify()?;
        if !ack.durable_writes
            || !ack.embedded_webui
            || ack.profile_id.as_deref() != self.expected_profile()
        {
            return Err(NativeError::InvalidAck);
        }
        Ok(())
    }

    /// Только явно разрешённые локальные уведомления. Отсутствие — false;
    /// ошибка профиля или транспорта никогда не разрешает уведомление.
    pub fn notifications_enabled(&self) -> Result<bool, NativeError> {
        self.require_profile()?;
        let ack: SettingAck =
            match self.request(Method::GET, &["settings", "aw-notify.enabled"], None) {
                Ok(ack) => ack,
                Err(NativeError::Http(StatusCode::NOT_FOUND)) => return Ok(false),
                Err(error) => return Err(error),
            };
        ack.envelope.verify()?;
        if ack.key != "aw-notify.enabled" {
            return Err(NativeError::InvalidAck);
        }
        Ok(ack.value)
    }

    pub fn query(&self, query: &Query) -> Result<Vec<Value>, NativeError> {
        self.require_profile()?;
        let body = serde_json::to_vec(query).map_err(|_| NativeError::InvalidRequest)?;
        if body.len() > 16 * 1024 || query.timeperiods.len() > 8 {
            return Err(NativeError::InvalidRequest);
        }
        let ack: QueryAck = self.request(Method::POST, &["query"], Some(&body))?;
        ack.envelope.verify()?;
        if ack.results.len() != query.timeperiods.len() {
            return Err(NativeError::InvalidAck);
        }
        Ok(ack.results)
    }

    pub fn get_bucket(&self, bucket: &str) -> Result<Bucket, NativeError> {
        self.require_profile()?;
        if !valid_key(bucket, 512) {
            return Err(NativeError::InvalidRequest);
        }
        let ack: BucketAck = self.request(Method::GET, &["buckets", bucket], None)?;
        ack.envelope.verify()?;
        if ack.bucket.id != bucket || ack.bucket.events.is_some() {
            return Err(NativeError::InvalidAck);
        }
        Ok(ack.bucket)
    }

    pub fn event_count(
        &self,
        bucket: &str,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> Result<u64, NativeError> {
        self.require_profile()?;
        if !valid_key(bucket, 512) || start > end {
            return Err(NativeError::InvalidRequest);
        }
        let parameters = [("start", start.to_rfc3339()), ("end", end.to_rfc3339())];
        let ack: CountAck = self.request_bounded(
            Method::GET,
            &["buckets", bucket, "events", "count"],
            None,
            &parameters,
            MAX_ACK_BYTES,
        )?;
        ack.envelope.verify()?;
        Ok(ack.count)
    }

    pub fn event_page(
        &self,
        bucket: &str,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
        limit: u64,
        cursor: Option<&str>,
    ) -> Result<NativeEventPage, NativeError> {
        self.event_page_impl(bucket, start, end, limit, cursor, false)
    }

    /// Strict exact-read contract for sync: old seconds-only engines cannot
    /// prove nanosecond fidelity, so do not accept their pages for publication.
    pub fn event_page_exact(
        &self,
        bucket: &str,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
        limit: u64,
        cursor: Option<&str>,
    ) -> Result<NativeEventPage, NativeError> {
        if exact_timestamp_ns(start).is_none()
            || exact_timestamp_ns(end).is_none()
            || cursor.is_some_and(|value| cursor_position(value).is_none())
        {
            return Err(NativeError::InvalidRequest);
        }
        self.event_page_impl(bucket, start, end, limit, cursor, true)
    }

    fn event_page_impl(
        &self,
        bucket: &str,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
        limit: u64,
        cursor: Option<&str>,
        require_exact: bool,
    ) -> Result<NativeEventPage, NativeError> {
        self.require_profile()?;
        if !valid_key(bucket, 512)
            || start > end
            || !(1..=100).contains(&limit)
            || cursor.is_some_and(|value| value.is_empty() || value.len() > 128)
        {
            return Err(NativeError::InvalidRequest);
        }
        let mut parameters = vec![
            ("start", start.to_rfc3339()),
            ("end", end.to_rfc3339()),
            ("limit", limit.to_string()),
        ];
        if let Some(value) = cursor {
            parameters.push(("cursor", value.to_owned()));
        }
        let ack: PageAck = self.request_bounded(
            Method::GET,
            &["buckets", bucket, "events"],
            None,
            &parameters,
            MAX_EVENT_PAGE_BYTES,
        )?;
        ack.envelope.verify()?;
        if ack.events.len() > limit as usize
            || ack.next_cursor.as_ref().is_some_and(|value| {
                value.is_empty()
                    || value.len() > 128
                    || Some(value.as_str()) == cursor
                    || ack.events.is_empty()
            })
        {
            return Err(NativeError::InvalidAck);
        }
        let events = ack
            .events
            .into_iter()
            .map(|event| event.into_event(require_exact))
            .collect::<Result<Vec<_>, _>>()?;
        if (require_exact && !validate_exact_page(&events, cursor, ack.next_cursor.as_deref()))
            || events.iter().any(|event| {
                event.id.is_none()
                    || event.duration < chrono::Duration::zero()
                    || event.timestamp > end
                    || event
                        .timestamp
                        .checked_add_signed(event.duration)
                        .is_none_or(|event_end| event_end < start)
            })
        {
            return Err(NativeError::InvalidAck);
        }
        Ok(NativeEventPage {
            events,
            next_cursor: ack.next_cursor,
        })
    }

    pub fn verify_durable(&self) -> Result<(), NativeError> {
        let ack: InfoAck = self.request(Method::GET, &["info"], None)?;
        ack.envelope.verify()?;
        if !ack.durable_writes
            || self
                .expected_profile()
                .is_some_and(|id| ack.profile_id.as_deref() != Some(id))
        {
            return Err(NativeError::InvalidAck);
        }
        Ok(())
    }

    /// Явное обнаружение идентичности перед созданием новой локальной очереди.
    /// Существующая очередь сохраняет исходный идентификатор при reconnect.
    pub fn profile_identity(&self) -> Result<String, NativeError> {
        let ack: InfoAck = self.request(Method::GET, &["info"], None)?;
        ack.envelope.verify()?;
        let id = ack
            .profile_id
            .filter(|id| valid_profile_id(id))
            .ok_or(NativeError::InvalidAck)?;
        if !ack.durable_writes
            || self
                .expected_profile()
                .is_some_and(|expected| expected != id)
        {
            return Err(NativeError::InvalidAck);
        }
        Ok(id)
    }

    /// Повторное создание допустимо только при совпадении metadata.
    pub fn create_bucket(
        &self,
        bucket: &str,
        client: &str,
        kind: &str,
        data: &Map<String, Value>,
    ) -> Result<(), NativeError> {
        if !valid_key(bucket, 512) || !valid_key(client, 128) || !valid_key(kind, 128) {
            return Err(NativeError::InvalidRequest);
        }
        #[derive(Serialize)]
        struct Create<'a> {
            client: &'a str,
            #[serde(rename = "type")]
            kind: &'a str,
            hostname: &'static str,
            data: &'a Map<String, Value>,
        }
        let body = serde_json::to_vec(&Create {
            client,
            kind,
            hostname: "!local",
            data,
        })
        .map_err(|_| NativeError::InvalidRequest)?;
        if body.len() > 16 * 1024 {
            return Err(NativeError::InvalidRequest);
        }
        let ack: BucketAck = self.request(Method::POST, &["buckets", bucket], Some(&body))?;
        ack.envelope.verify()?;
        if ack.bucket.id != bucket
            || ack.bucket.client != client
            || ack.bucket._type != kind
            || ack.bucket.hostname != "!local"
            || &ack.bucket.data != data
        {
            return Err(NativeError::InvalidAck);
        }
        Ok(())
    }

    /// Подтверждение сверяется с идентичностью запроса, включая число принятых
    /// событий. Privacy filtering может уменьшить число возвращённых IDs.
    pub fn send(&self, write: &PreparedWrite) -> Result<NativeReceipt, NativeError> {
        let ack: WriteAck = self.request(
            Method::POST,
            &["buckets", &write.bucket, write.endpoint],
            Some(&write.body),
        )?;
        ack.verify(write)
    }

    /// Explicit, bounded publication of an already validated local replica.
    /// The caller retries the same immutable publication after an uncertain
    /// response; this client never discovers a peer or retries automatically.
    pub fn publish_sync(&self, publication: &SyncPublication) -> Result<SyncReceipt, NativeError> {
        self.require_profile()?;
        if self.expected_profile() != Some(publication.snapshot.scope.destination_profile.as_str())
        {
            return Err(NativeError::InvalidRequest);
        }
        publication
            .validate()
            .map_err(|_| NativeError::InvalidRequest)?;
        let body = serde_json::to_vec(publication).map_err(|_| NativeError::InvalidRequest)?;
        if body.len() > MAX_SYNC_BYTES {
            return Err(NativeError::InvalidRequest);
        }
        let ack: SyncAck = self.request(Method::POST, &["sync", "publish"], Some(&body))?;
        ack.verify(publication)
    }
}

fn decode_response<T: serde::de::DeserializeOwned>(
    response: Response,
    max_bytes: usize,
) -> Result<T, NativeError> {
    if response.status() != StatusCode::OK {
        return Err(NativeError::Http(response.status()));
    }
    if response
        .content_length()
        .is_some_and(|len| len > max_bytes as u64)
    {
        return Err(NativeError::InvalidAck);
    }
    let mut bytes = Vec::new();
    response
        .take((max_bytes + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| NativeError::Transport)?;
    if bytes.len() > max_bytes {
        return Err(NativeError::InvalidAck);
    }
    serde_json::from_slice(&bytes).map_err(|_| NativeError::InvalidAck)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sync_ack_must_match_publication_scope_and_receipt() {
        use aw_models::native_sync::{SyncScope, SyncSnapshot};
        let start = "2026-01-01T00:00:00Z".parse().unwrap();
        let scope = SyncScope {
            source_profile: "a".repeat(32),
            destination_profile: "b".repeat(32),
            bucket: "synthetic".into(),
            start,
            end: start + chrono::Duration::days(1),
        };
        let publication = SyncPublication {
            confirm_local_sync: true,
            base: None,
            snapshot: SyncSnapshot::new(
                scope,
                1,
                "currentwindow".into(),
                vec![SyncEvent {
                    id: 9,
                    timestamp: start,
                    duration_ns: 1,
                    data: Map::new(),
                }],
            )
            .unwrap(),
        };
        let receipt = SyncReceipt {
            request_id: publication.request_id().unwrap(),
            bucket_id: publication.snapshot.scope.destination_bucket().unwrap(),
            generation: 1,
            revision: publication.snapshot.revision.clone(),
            event_ids: vec!["42".into()],
        };
        let ack = json!({"api_version":"v1","mode":"durable","durable":true,"profile_id":"b".repeat(32),"receipt":receipt});
        assert!(serde_json::from_value::<SyncAck>(ack.clone())
            .unwrap()
            .verify(&publication)
            .is_ok());
        let mut wrong = ack.clone();
        wrong["profile_id"] = json!("c".repeat(32));
        assert!(serde_json::from_value::<SyncAck>(wrong)
            .unwrap()
            .verify(&publication)
            .is_err());
        let mut wrong = ack;
        wrong["receipt"]["event_ids"] = json!(["042"]);
        assert!(serde_json::from_value::<SyncAck>(wrong)
            .unwrap()
            .verify(&publication)
            .is_err());
    }

    #[test]
    fn page_event_requires_consistent_exact_fields() {
        let exact = json!({"id":9007199254740993i64,"id_str":"9007199254740993",
            "timestamp":"2026-01-01T00:00:00Z","duration":9007199254740993i64 as f64 / 1e9,
            "duration_ns":"9007199254740993","data":{}});
        let event = serde_json::from_value::<PageEvent>(exact.clone())
            .unwrap()
            .into_event(true)
            .unwrap();
        assert_eq!(event.id, Some(9007199254740993));
        assert_eq!(event.duration.num_nanoseconds(), Some(9007199254740993));
        for (key, value) in [
            ("id_str", json!("9007199254740992")),
            ("duration_ns", json!("1")),
            ("duration_ns", json!("-1")),
        ] {
            let mut invalid = exact.clone();
            invalid[key] = value;
            assert!(serde_json::from_value::<PageEvent>(invalid)
                .unwrap()
                .into_event(true)
                .is_err());
        }
        let mut missing = exact;
        missing.as_object_mut().unwrap().remove("duration_ns");
        assert!(serde_json::from_value::<PageEvent>(missing)
            .unwrap()
            .into_event(true)
            .is_err());
        let legacy = json!({"id":9,"timestamp":"2026-01-01T00:00:00Z","duration":1.25,"data":{}});
        assert!(serde_json::from_value::<PageEvent>(legacy.clone())
            .unwrap()
            .into_event(true)
            .is_err());
        assert_eq!(
            serde_json::from_value::<PageEvent>(legacy)
                .unwrap()
                .into_event(false)
                .unwrap()
                .duration
                .num_nanoseconds(),
            Some(1_250_000_000)
        );
    }

    #[test]
    fn exact_page_validates_sort_order_ids_and_cursor() {
        let event = |id, start, duration| Event {
            id: Some(id),
            timestamp: DateTime::<Utc>::from_timestamp_nanos(start),
            duration: chrono::Duration::nanoseconds(duration),
            data: Map::new(),
        };
        let first = event(2, 20, 2);
        let second = event(3, 10, 4);
        assert!(validate_exact_page(
            &[first.clone(), second.clone()],
            None,
            Some("10:14:3")
        ));
        assert!(validate_exact_page(
            std::slice::from_ref(&second),
            Some("20:22:2"),
            None
        ));
        assert!(!validate_exact_page(
            &[second.clone(), first.clone()],
            None,
            None
        ));
        assert!(!validate_exact_page(
            &[first.clone(), event(2, 10, 4)],
            None,
            None
        ));
        assert!(!validate_exact_page(
            std::slice::from_ref(&second),
            Some("10:14:3"),
            None
        ));
        assert!(!validate_exact_page(
            &[first, second],
            None,
            Some("10:15:3")
        ));
    }

    #[test]
    fn prepared_write_is_bounded_and_keeps_identity() {
        let event = Event::default();
        let write =
            PreparedWrite::events("local.test", "stable-1", std::slice::from_ref(&event)).unwrap();
        assert_eq!(write.request_id(), "stable-1");
        assert_eq!(write.clone().body, write.body);
        assert!(PreparedWrite::events("local.test", "stable-1", &[]).is_err());
        assert!(
            PreparedWrite::events("local/test", "stable-1", std::slice::from_ref(&event)).is_err()
        );
        assert!(PreparedWrite::events("..", "stable-1", std::slice::from_ref(&event)).is_err());
        assert!(PreparedWrite::events("local.test", "stable-1", &vec![event.clone(); 17]).is_err());
        assert!(PreparedWrite::heartbeat("local.test", "stable-1", &event, f64::NAN).is_err());
        let mut large = event;
        large
            .data
            .insert("synthetic".into(), json!("x".repeat(MAX_BODY_BYTES)));
        assert!(PreparedWrite::events("local.test", "stable-1", &[large]).is_err());
    }

    #[test]
    fn ack_must_match_exact_operation_and_durable_mode() {
        let write = PreparedWrite::events("local.test", "stable-1", &[Event::default()]).unwrap();
        let valid = json!({"api_version":"v1","mode":"durable","durable":true,"bucket_id":"local.test","receipt":{"request_id":"stable-1","accepted":1,"event_ids":["1"]}});
        let verify = |value| {
            serde_json::from_value::<WriteAck>(value)
                .unwrap()
                .verify(&write)
        };
        assert_eq!(verify(valid.clone()).unwrap().event_ids, ["1"]);
        for (key, value) in [
            ("mode", json!("synthetic")),
            ("durable", json!(false)),
            ("bucket_id", json!("other")),
        ] {
            let mut invalid = valid.clone();
            invalid[key] = value;
            assert!(verify(invalid).is_err());
        }
        let mut invalid = valid.clone();
        invalid["receipt"]["request_id"] = json!("different");
        assert!(verify(invalid).is_err());
        let mut invalid = valid;
        invalid["receipt"]["accepted"] = json!(0);
        assert!(verify(invalid).is_err());
    }

    #[test]
    fn retry_classification_does_not_repeat_terminal_failures() {
        assert!(NativeError::Transport.retryable());
        for code in [408, 429, 500, 503, 504] {
            assert!(NativeError::Http(StatusCode::from_u16(code).unwrap()).retryable());
        }
        for code in [301, 400, 403, 404, 409] {
            assert!(!NativeError::Http(StatusCode::from_u16(code).unwrap()).retryable());
        }
        assert!(!NativeError::InvalidAck.retryable());
    }

    #[test]
    #[ignore = "requires AW_NATIVE_TEST_ENGINE pointing to a test aw-engine binary"]
    fn real_native_engine_durable_roundtrip() {
        use std::{
            fs,
            net::TcpListener,
            path::PathBuf,
            process::{Child, Command, Stdio},
            time::{Instant, SystemTime, UNIX_EPOCH},
        };

        struct TestEngine {
            child: Option<Child>,
            profile: PathBuf,
        }
        impl Drop for TestEngine {
            fn drop(&mut self) {
                if let Some(child) = self.child.as_mut() {
                    let _ = child.kill();
                    let _ = child.wait();
                }
                let _ = fs::remove_dir_all(&self.profile);
            }
        }

        let binary = fs::canonicalize(
            std::env::var_os("AW_NATIVE_TEST_ENGINE").expect("explicit test engine binary"),
        )
        .unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let profile = std::env::temp_dir().join(format!(
            "aw-client-native-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&profile).unwrap();
        let mut engine = TestEngine {
            child: None,
            profile,
        };
        let mut command = Command::new(binary);
        for (key, _) in std::env::vars_os() {
            if key.to_string_lossy().starts_with("AW_") {
                command.env_remove(key);
            }
        }
        command
            .current_dir(&engine.profile)
            .env("HOME", &engine.profile)
            .env("USERPROFILE", &engine.profile)
            .env("XDG_DATA_HOME", engine.profile.join("data"))
            .env("XDG_CONFIG_HOME", engine.profile.join("config"))
            .env("XDG_CACHE_HOME", engine.profile.join("cache"))
            .env("AW_ENGINE_WRITE_DIR", engine.profile.join("native"))
            .env("AW_ENGINE_PORT", port.to_string())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        drop(listener);
        engine.child = Some(command.spawn().unwrap());
        let client = NativeClient::new(port).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            assert!(engine.child.as_mut().unwrap().try_wait().unwrap().is_none());
            if client.verify_durable().is_ok() {
                break;
            }
            assert!(Instant::now() < deadline, "engine readiness timeout");
            std::thread::sleep(Duration::from_millis(25));
        }
        let bucket = "aw-client.native-test";
        client
            .create_bucket(bucket, "aw-client-test", "synthetic", &Map::new())
            .unwrap();
        client
            .create_bucket(bucket, "aw-client-test", "synthetic", &Map::new())
            .unwrap();
        let event = Event::default();
        let write = PreparedWrite::events(bucket, "batch-1", std::slice::from_ref(&event)).unwrap();
        let receipt = client.send(&write).unwrap();
        assert_eq!(receipt.event_ids.len(), 1);
        assert_eq!(client.send(&write).unwrap(), receipt);
        let mut changed = event.clone();
        changed.data.insert("synthetic".into(), json!(true));
        let conflicting = PreparedWrite::events(bucket, "batch-1", &[changed]).unwrap();
        assert!(matches!(
            client.send(&conflicting),
            Err(NativeError::Http(StatusCode::CONFLICT))
        ));
        let heartbeat = PreparedWrite::heartbeat(bucket, "pulse-1", &event, 5.0).unwrap();
        let receipt = client.send(&heartbeat).unwrap();
        assert_eq!(client.send(&heartbeat).unwrap(), receipt);
        let saved: Value = client
            .request(
                Method::GET,
                &["buckets", bucket, "receipts", "batch-1"],
                None,
            )
            .unwrap();
        assert_eq!(saved["receipt"]["request_id"], "batch-1");

        let identity = client.profile_identity().unwrap();
        let pinned = NativeClient::for_profile(port, &identity).unwrap();
        assert!(!pinned.notifications_enabled().unwrap());
        let ack: Value = pinned
            .request(
                Method::POST,
                &["settings", "aw-notify.enabled"],
                Some(br#"{"request_id":"notify-on","value":true}"#),
            )
            .unwrap();
        assert_eq!(ack["durable"], true);
        assert!(pinned.notifications_enabled().unwrap());
        assert_eq!(pinned.get_bucket(bucket).unwrap().id, bucket);
        let start = event.timestamp - chrono::Duration::seconds(1);
        let end = event.timestamp + chrono::Duration::seconds(10);
        let count = pinned.event_count(bucket, start, end).unwrap();
        assert!(count >= 1);
        let mut read = 0;
        let mut cursor = None;
        loop {
            let page = pinned
                .event_page(bucket, start, end, 1, cursor.as_deref())
                .unwrap();
            read += page.events.len() as u64;
            cursor = page.next_cursor;
            if cursor.is_none() {
                break;
            }
            assert!(read <= count);
        }
        assert_eq!(read, count);
        let query = Query {
            timeperiods: vec![aw_models::TimeInterval::new(start, end)],
            query: vec![format!(
                "events = query_bucket(\"{bucket}\"); RETURN = sum_durations(events);"
            )],
        };
        assert!(pinned.query(&query).unwrap()[0].as_f64().is_some());

        #[cfg(feature = "agent")]
        {
            use crate::agent_queue::{AgentQueue, QueueError};
            let profile_id = client.profile_identity().unwrap();
            let pinned = NativeClient::for_profile(port, &profile_id).unwrap();
            pinned.verify_durable().unwrap();
            let queue_path = engine.profile.join("agent-queue");
            let mut queue = AgentQueue::initialize(&queue_path, &profile_id).unwrap();
            let write =
                PreparedWrite::events(bucket, "queued-1", std::slice::from_ref(&event)).unwrap();
            assert!(queue.enqueue(&write).unwrap());
            drop(queue);
            let mut queue = AgentQueue::open(&queue_path).unwrap();
            // Моделируем потерю ACK после успешной записи: очередь всё ещё
            // содержит тот же immutable batch и повторяет его после restart.
            let first_ack = pinned.send(&write).unwrap();
            let child = engine.child.as_mut().unwrap();
            child.kill().unwrap();
            child.wait().unwrap();
            let offline = queue.flush_one(&pinned);
            assert!(matches!(
                offline,
                Err(QueueError::Native(NativeError::Transport))
            ));
            assert_eq!(queue.status().unwrap().pending_batches, 1);
            engine.child = Some(command.spawn().unwrap());
            let deadline = Instant::now() + Duration::from_secs(10);
            while pinned.verify_durable().is_err() {
                assert!(engine.child.as_mut().unwrap().try_wait().unwrap().is_none());
                assert!(Instant::now() < deadline, "engine restart timeout");
                std::thread::sleep(Duration::from_millis(25));
            }
            assert_eq!(pinned.profile_identity().unwrap(), profile_id);
            assert_eq!(queue.flush_one(&pinned).unwrap(), Some(first_ack));
            assert_eq!(queue.status().unwrap().pending_batches, 0);
            assert!(queue.flush_one(&pinned).unwrap().is_none());

            let wrong_id = if profile_id == "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" {
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
            } else {
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            };
            let mut wrong_queue =
                AgentQueue::initialize(&engine.profile.join("wrong-queue"), wrong_id).unwrap();
            let wrong = NativeClient::for_profile(port, wrong_id).unwrap();
            let write = PreparedWrite::events(bucket, "wrong-profile", &[event]).unwrap();
            assert!(wrong_queue.enqueue(&write).unwrap());
            assert!(matches!(
                wrong_queue.flush_one(&wrong),
                Err(QueueError::Native(NativeError::Http(StatusCode::CONFLICT)))
            ));
            assert_eq!(wrong_queue.status().unwrap().pending_batches, 1);
        }
    }
}
