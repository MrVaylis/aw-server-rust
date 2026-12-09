//! Ограниченная явная передача между двумя локальными native engine.
//! Legacy sync directories, credentials и фоновые задачи здесь не используются.

use std::collections::HashSet;
use std::error::Error;

use aw_client_rust::native::{NativeClient, PreparedWrite};
use chrono::{DateTime, Utc};
use clap::Args;
use serde_json::{json, Map};
use sha2::{Digest, Sha256};

const MAX_EVENTS: u64 = 256;
const MAX_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Args)]
pub struct NativeCopy {
    #[arg(long)]
    source_port: u16,
    #[arg(long)]
    source_profile: String,
    #[arg(long)]
    destination_port: u16,
    #[arg(long)]
    destination_profile: String,
    #[arg(long)]
    bucket: String,
    #[arg(long)]
    start: DateTime<Utc>,
    #[arg(long)]
    end: DateTime<Utc>,
    /// Read and validate the source; do not write to the destination.
    #[arg(long)]
    dry_run: bool,
}

fn identity(value: impl serde::Serialize) -> Result<String, Box<dyn Error>> {
    Ok(format!("{:x}", Sha256::digest(serde_json::to_vec(&value)?)))
}

fn destination_bucket(source_profile: &str, bucket: &str) -> Result<String, Box<dyn Error>> {
    Ok(format!(
        "aw-sync.{}",
        identity(("native-copy-v1", source_profile, bucket))?
    ))
}

fn request_id(source_profile: &str, bucket: &str, event_id: i64) -> Result<String, Box<dyn Error>> {
    identity(("native-copy-event-v1", source_profile, bucket, event_id))
}

fn validate(args: &NativeCopy) -> Result<(), Box<dyn Error>> {
    if args.source_port == args.destination_port || args.source_profile == args.destination_profile
    {
        return Err("source and destination must be different native profiles".into());
    }
    if args.start >= args.end
        || args.end.signed_duration_since(args.start) > chrono::Duration::days(31)
    {
        return Err("select a nonempty interval of at most 31 days".into());
    }
    Ok(())
}

pub fn run(args: &NativeCopy) -> Result<(), Box<dyn Error>> {
    validate(args)?;
    let source = NativeClient::for_profile(args.source_port, &args.source_profile)?;
    let destination = NativeClient::for_profile(args.destination_port, &args.destination_profile)?;
    source.verify_durable()?;
    destination.verify_durable()?;
    let bucket = source.get_bucket(&args.bucket)?;
    let count = source.event_count(&args.bucket, args.start, args.end)?;
    if count > MAX_EVENTS {
        return Err("interval exceeds 256 events; select a smaller interval".into());
    }
    let destination_id = destination_bucket(&args.source_profile, &args.bucket)?;
    let mut writes = Vec::new();
    let mut seen = HashSet::new();
    let mut cursors = HashSet::new();
    let mut cursor: Option<String> = None;
    let mut bytes = 0usize;
    loop {
        let page = source.event_page(&args.bucket, args.start, args.end, 100, cursor.as_deref())?;
        for mut event in page.events {
            let id = event.id.take().ok_or("source event has no ID")?;
            if id <= 0 || !seen.insert(id) || writes.len() >= MAX_EVENTS as usize {
                return Err("source changed or contains invalid event identities".into());
            }
            let request_id = request_id(&args.source_profile, &args.bucket, id)?;
            let write = PreparedWrite::events(&destination_id, &request_id, &[event])?;
            bytes = bytes
                .checked_add(write.body_len())
                .ok_or("payload limit exceeded")?;
            if bytes > MAX_BYTES {
                return Err("interval exceeds 8 MiB; select a smaller interval".into());
            }
            writes.push(write);
        }
        match page.next_cursor {
            Some(next) if cursors.insert(next.clone()) => cursor = Some(next),
            Some(_) => return Err("source returned a repeated cursor".into()),
            None => break,
        }
    }
    if writes.len() as u64 != count
        || source.event_count(&args.bucket, args.start, args.end)? != count
    {
        return Err("source count changed; retry with a stable historical interval".into());
    }
    if args.dry_run || writes.is_empty() {
        println!(
            "{}",
            json!({"dry_run": args.dry_run, "selected": writes.len(), "payload_bytes": bytes, "destination_bucket": destination_id})
        );
        return Ok(());
    }
    let data: Map<String, serde_json::Value> = Map::from_iter([
        ("source_profile".to_owned(), json!(args.source_profile)),
        ("source_bucket".to_owned(), json!(args.bucket)),
    ]);
    destination.create_bucket(&destination_id, "aw-sync", &bucket._type, &data)?;
    let mut confirmed = 0usize;
    let mut stored = 0usize;
    for write in &writes {
        match destination.send(write) {
            Ok(receipt) => {
                confirmed += 1;
                stored += receipt.event_ids.len();
            }
            Err(error) => {
                eprintln!("native copy interrupted after {confirmed} durable confirmations; repeat the same interval to resume");
                return Err(error.into());
            }
        }
    }
    println!(
        "{}",
        json!({"dry_run": false, "selected": writes.len(), "confirmed": confirmed, "stored_receipts": stored, "destination_bucket": destination_id})
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identities_are_stable_and_separate_origins() {
        assert_eq!(
            destination_bucket("a", "b").unwrap(),
            destination_bucket("a", "b").unwrap()
        );
        assert_ne!(
            destination_bucket("a", "b").unwrap(),
            destination_bucket("b", "a").unwrap()
        );
        assert_ne!(
            request_id("a", "b", 1).unwrap(),
            request_id("a", "b", 2).unwrap()
        );
        assert_eq!(request_id("a", "b", 1).unwrap().len(), 64);
    }

    #[test]
    fn same_profile_and_reversed_ranges_are_rejected() {
        let start = DateTime::parse_from_rfc3339("2025-01-01T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let mut args = NativeCopy {
            source_port: 1,
            source_profile: "a".into(),
            destination_port: 2,
            destination_profile: "a".into(),
            bucket: "test".into(),
            start,
            end: start + chrono::Duration::days(1),
            dry_run: true,
        };
        assert!(validate(&args).is_err());
        args.destination_profile = "b".into();
        assert!(validate(&args).is_ok());
        args.end = args.start;
        assert!(validate(&args).is_err());
    }
}
