//! Явно запускаемый агент доставки локальных batches через native v1.

use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::Duration;

use aw_client_rust::agent_queue::{AgentQueue, QueueError};
use aw_client_rust::native::{NativeClient, PreparedWrite};
use aw_models::Event;
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(about = "ActivityWatch native local event delivery")]
struct Cli {
    #[command(subcommand)]
    command: Operation,
}

#[derive(Subcommand)]
enum Operation {
    /// Discover a selected durable native profile on the loopback port.
    Profile {
        #[arg(long)]
        port: u16,
    },
    /// Initialize an empty dedicated directory bound to a known profile.
    Init {
        #[arg(long)]
        queue_dir: PathBuf,
        #[arg(long)]
        profile_id: String,
    },
    /// Show only profile identity and pending counts.
    Status {
        #[arg(long)]
        queue_dir: PathBuf,
    },
    /// Persist an explicitly supplied local JSON array of events.
    Enqueue {
        #[arg(long)]
        queue_dir: PathBuf,
        #[arg(long)]
        bucket: String,
        #[arg(long)]
        request_id: String,
        #[arg(long)]
        events: PathBuf,
    },
    /// Explicitly create a bucket on the profile selected by the queue.
    CreateBucket {
        #[arg(long)]
        queue_dir: PathBuf,
        #[arg(long)]
        port: u16,
        #[arg(long)]
        bucket: String,
        #[arg(long)]
        client: String,
        #[arg(long)]
        kind: String,
    },
    /// Attempt bounded FIFO delivery. Undelivered entries remain queued.
    Flush {
        #[arg(long)]
        queue_dir: PathBuf,
        #[arg(long)]
        port: u16,
        #[arg(long, default_value_t = 16, value_parser = clap::value_parser!(u32).range(1..=32))]
        max_batches: u32,
        #[arg(long, default_value_t = 3, value_parser = clap::value_parser!(u32).range(1..=5))]
        attempts: u32,
    },
}

fn read_events(path: &Path) -> Result<Vec<Event>, Box<dyn std::error::Error>> {
    const LIMIT: u64 = 256 * 1024;
    let mut bytes = Vec::new();
    File::open(path)?.take(LIMIT + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > LIMIT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Event file exceeds input limit",
        )
        .into());
    }
    serde_json::from_slice(&bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Invalid event JSON").into())
}

fn show_status(queue: &AgentQueue) -> Result<(), QueueError> {
    let status = queue.status()?;
    println!(
        "profile_id={} pending_batches={} pending_bytes={}",
        queue.profile_id(),
        status.pending_batches,
        status.pending_bytes
    );
    Ok(())
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    match Cli::parse().command {
        Operation::Profile { port } => println!("{}", NativeClient::new(port)?.profile_identity()?),
        Operation::Init {
            queue_dir,
            profile_id,
        } => show_status(&AgentQueue::initialize(&queue_dir, &profile_id)?)?,
        Operation::Status { queue_dir } => show_status(&AgentQueue::open(&queue_dir)?)?,
        Operation::Enqueue {
            queue_dir,
            bucket,
            request_id,
            events,
        } => {
            let write = PreparedWrite::events(&bucket, &request_id, &read_events(&events)?)?;
            let mut queue = AgentQueue::open(&queue_dir)?;
            let inserted = queue.enqueue(&write)?;
            println!(
                "{}",
                if inserted {
                    "batch persisted"
                } else {
                    "batch already pending"
                }
            );
            show_status(&queue)?;
        }
        Operation::CreateBucket {
            queue_dir,
            port,
            bucket,
            client,
            kind,
        } => {
            let queue = AgentQueue::open(&queue_dir)?;
            let transport = NativeClient::for_profile(port, queue.profile_id())?;
            transport.verify_durable()?;
            transport.create_bucket(&bucket, &client, &kind, &serde_json::Map::new())?;
            println!("bucket confirmed");
        }
        Operation::Flush {
            queue_dir,
            port,
            max_batches,
            attempts,
        } => {
            let mut queue = AgentQueue::open(&queue_dir)?;
            let transport = NativeClient::for_profile(port, queue.profile_id())?;
            for _ in 0..max_batches {
                let mut attempt = 1;
                loop {
                    match queue.flush_one(&transport) {
                        Ok(Some(_)) => break,
                        Ok(None) => {
                            show_status(&queue)?;
                            return Ok(());
                        }
                        Err(QueueError::Native(error))
                            if error.retryable() && attempt < attempts =>
                        {
                            std::thread::sleep(Duration::from_millis(100 * u64::from(attempt)));
                            attempt += 1;
                        }
                        Err(error) => {
                            show_status(&queue)?;
                            return Err(error.into());
                        }
                    }
                }
            }
            show_status(&queue)?;
        }
    }
    Ok(())
}

fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("aw-agent: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}
