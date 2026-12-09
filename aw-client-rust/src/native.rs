//! Локальный транспорт v1. Сбор данных и хранение очереди принадлежат вызывающему модулю.

use std::io::Read;
use std::time::Duration;

use aw_models::{Bucket, Event};
use reqwest::blocking::{Client, Response};
use reqwest::{Method, StatusCode, Url};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

const MAX_BODY_BYTES: usize = 256 * 1024;
const MAX_ACK_BYTES: usize = 64 * 1024;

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
}

#[derive(Deserialize)]
struct BucketAck {
    #[serde(flatten)]
    envelope: Envelope,
    bucket: Bucket,
}

#[derive(Deserialize)]
struct WriteAck {
    #[serde(flatten)]
    envelope: Envelope,
    durable: bool,
    bucket_id: String,
    receipt: NativeReceipt,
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
}

impl NativeClient {
    pub fn new(port: u16) -> Result<Self, NativeError> {
        if port == 0 {
            return Err(NativeError::InvalidRequest);
        }
        let base = Url::parse(&format!("http://127.0.0.1:{port}/api/v1/"))
            .map_err(|_| NativeError::InvalidRequest)?;
        let client = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(1))
            .timeout(Duration::from_secs(5))
            .build()
            .map_err(|_| NativeError::Transport)?;
        Ok(Self { client, base })
    }

    fn request<T: serde::de::DeserializeOwned>(
        &self,
        method: Method,
        segments: &[&str],
        body: Option<&[u8]>,
    ) -> Result<T, NativeError> {
        let mut url = self.base.clone();
        url.path_segments_mut()
            .map_err(|_| NativeError::InvalidRequest)?
            .pop_if_empty()
            .extend(segments);
        let mut request = self.client.request(method, url);
        if let Some(body) = body {
            request = request
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(body.to_vec());
        }
        let response = request.send().map_err(|_| NativeError::Transport)?;
        decode_response(response)
    }

    pub fn verify_durable(&self) -> Result<(), NativeError> {
        let ack: InfoAck = self.request(Method::GET, &["info"], None)?;
        ack.envelope.verify()?;
        if !ack.durable_writes {
            return Err(NativeError::InvalidAck);
        }
        Ok(())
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
}

fn decode_response<T: serde::de::DeserializeOwned>(response: Response) -> Result<T, NativeError> {
    if response.status() != StatusCode::OK {
        return Err(NativeError::Http(response.status()));
    }
    if response
        .content_length()
        .is_some_and(|len| len > MAX_ACK_BYTES as u64)
    {
        return Err(NativeError::InvalidAck);
    }
    let mut bytes = Vec::new();
    response
        .take((MAX_ACK_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| NativeError::Transport)?;
    if bytes.len() > MAX_ACK_BYTES {
        return Err(NativeError::InvalidAck);
    }
    serde_json::from_slice(&bytes).map_err(|_| NativeError::InvalidAck)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prepared_write_is_bounded_and_keeps_identity() {
        let event = Event::default();
        let write =
            PreparedWrite::events("local.test", "stable-1", std::slice::from_ref(&event)).unwrap();
        assert_eq!(write.request_id(), "stable-1");
        assert_eq!(write.clone().body, write.body);
        assert!(PreparedWrite::events("local.test", "stable-1", &[]).is_err());
        assert!(PreparedWrite::events("local/test", "stable-1", &[event.clone()]).is_err());
        assert!(PreparedWrite::events("..", "stable-1", &[event.clone()]).is_err());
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
    }
}
