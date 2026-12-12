//! Интерактивный локальный агент и операции доставки через native v1.

use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::Duration;

use aw_client_rust::agent_queue::{AgentQueue, QueueError};
use aw_client_rust::agent_runtime::{self, Policy};
use aw_client_rust::native::{NativeClient, PreparedWrite};
use aw_client_rust::single_instance::SingleInstance;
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
    /// Print the exact product version embedded at build time.
    ProductVersion,
    /// Show platform and privacy capabilities without starting collection.
    Capabilities,
    /// Launch sibling Engine and an interactive agent, initially paused.
    Launch {
        #[arg(long, default_value_t = if agent_runtime::research_edition() { "research".to_string() } else { "default".to_string() })]
        profile: String,
        #[arg(long, default_value_t = if agent_runtime::research_edition() { 5667u16 } else { 5600u16 }, value_parser = clap::value_parser!(u16).range(1..))]
        port: u16,
        /// Validate launch arguments and privacy filters without opening a profile or starting Engine.
        #[arg(long)]
        check_config: bool,
        /// Offer aggregate OS AFK status (default if no module is selected).
        #[arg(long)]
        collect_afk: bool,
        /// Offer allowlisted foreground application basenames only.
        #[arg(long)]
        collect_window: bool,
        /// Offer aggregate OS activity status (no raw input).
        #[arg(long)]
        collect_activity: bool,
        #[arg(long)]
        allow_app: Vec<String>,
        #[arg(long)]
        exclude_app: Vec<String>,
        /// Local JSON array of case-insensitive title substrings to exclude before queuing.
        #[arg(long, requires = "collect_window")]
        exclude_title_file: Option<PathBuf>,
        #[arg(long, default_value_t = 180, value_parser = clap::value_parser!(u32).range(15..=3600))]
        threshold_seconds: u32,
        #[arg(long, default_value_t = 5, value_parser = clap::value_parser!(u32).range(2..=30))]
        poll_seconds: u32,
        /// Deprecated compatibility flag; separate tray approval is always required.
        #[arg(long)]
        resume_pending: bool,
    },
    /// Start paused; enable selected local modules through the Windows tray.
    Run {
        #[arg(long)]
        queue_dir: PathBuf,
        #[arg(long)]
        port: u16,
        /// Explicitly bind a new or existing queue to this already running Engine profile.
        #[arg(long)]
        initialize_for_profile: Option<String>,
        /// Explicitly select aggregate OS AFK status.
        #[arg(long)]
        collect_afk: bool,
        /// Explicitly select allowlisted foreground application basenames only.
        #[arg(long)]
        collect_window: bool,
        /// Explicitly select aggregate OS activity status (no raw input).
        #[arg(long)]
        collect_activity: bool,
        /// Allowed executable basename; repeat for each allowed application.
        #[arg(long)]
        allow_app: Vec<String>,
        /// Excluded executable basename; exclusions take precedence.
        #[arg(long)]
        exclude_app: Vec<String>,
        /// Local JSON array of case-insensitive title substrings to exclude before queuing.
        #[arg(long, requires = "collect_window")]
        exclude_title_file: Option<PathBuf>,
        #[arg(long, default_value_t = 180, value_parser = clap::value_parser!(u32).range(15..=3600))]
        threshold_seconds: u32,
        #[arg(long, default_value_t = 5, value_parser = clap::value_parser!(u32).range(2..=30))]
        poll_seconds: u32,
        /// Deprecated compatibility flag; separate tray approval is always required.
        #[arg(long)]
        resume_pending: bool,
    },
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

fn with_title_file(policy: Policy, file: Option<PathBuf>) -> io::Result<Policy> {
    let Some(path) = file else { return Ok(policy) };
    const LIMIT: u64 = 64 * 1024;
    let invalid = || io::Error::new(io::ErrorKind::InvalidInput, "Invalid title exclusion file");
    let metadata = std::fs::symlink_metadata(&path)?;
    if !metadata.is_file() || metadata.len() > LIMIT {
        return Err(invalid());
    }
    let mut bytes = Vec::new();
    File::open(path)?.take(LIMIT + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > LIMIT {
        return Err(invalid());
    }
    let patterns = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
    policy.with_title_exclusions(patterns)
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

fn local_api_key() -> io::Result<Option<String>> {
    match std::env::var("AW_ENGINE_API_KEY") {
        Ok(key) => Ok(Some(key)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid local API key encoding",
        )),
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let command = Cli::parse().command;
    if !agent_runtime::research_edition()
        && matches!(&command, Operation::Launch { profile, .. } if profile.eq_ignore_ascii_case("research"))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "The research profile requires Research Edition",
        )
        .into());
    }
    if agent_runtime::research_edition()
        && !matches!(
            &command,
            Operation::ProductVersion | Operation::Capabilities
        )
        && !matches!(&command, Operation::Launch { profile, .. } if profile == "research")
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Research Edition requires the managed research profile",
        )
        .into());
    }
    match command {
        Operation::ProductVersion => println!("{}", agent_runtime::product_version()),
        Operation::Capabilities => {
            println!("interactive_windows_agent={}", cfg!(windows));
            let titles = if cfg!(windows) && agent_runtime::research_edition() {
                "local_filter_and_study_category"
            } else if cfg!(windows) {
                "opt_in_local_exclusion_only"
            } else {
                "unsupported"
            };
            let startup = if cfg!(windows) {
                "managed_paused_shortcut"
            } else {
                "unsupported"
            };
            println!("collection_default=paused remote_delivery=unsupported raw_input=unsupported window_titles={titles} autostart={startup}");
            println!(
                "engine_lifecycle=external_or_managed managed_engine_supervisor={}",
                cfg!(windows)
            );
        }
        Operation::Launch {
            profile,
            port,
            check_config,
            collect_afk,
            collect_window,
            collect_activity,
            allow_app,
            exclude_app,
            exclude_title_file,
            threshold_seconds,
            poll_seconds,
            resume_pending,
        } => {
            let policy = Policy::new(
                collect_afk || (!collect_window && !collect_activity),
                collect_window,
                collect_activity,
                allow_app,
                exclude_app,
                threshold_seconds,
                poll_seconds,
            )?;
            if !agent_runtime::valid_managed_profile_name(&profile) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Invalid managed profile name",
                )
                .into());
            }
            let policy = with_title_file(policy, exclude_title_file)?;
            if check_config {
                println!("launch_arguments=valid privacy_filters=valid collection_default=paused");
                return Ok(());
            }
            let key = local_api_key()?;
            agent_runtime::launch(&profile, port, policy, resume_pending, key.as_deref())?;
        }
        Operation::Run {
            queue_dir,
            port,
            initialize_for_profile,
            collect_afk,
            collect_window,
            collect_activity,
            allow_app,
            exclude_app,
            exclude_title_file,
            threshold_seconds,
            poll_seconds,
            resume_pending,
        } => {
            let policy = Policy::new(
                collect_afk,
                collect_window,
                collect_activity,
                allow_app,
                exclude_app,
                threshold_seconds,
                poll_seconds,
            )?;
            let policy = with_title_file(policy, exclude_title_file)?;
            let key = local_api_key()?;
            agent_runtime::run(
                &queue_dir,
                port,
                initialize_for_profile.as_deref(),
                policy,
                resume_pending,
                key.as_deref(),
            )?;
        }
        Operation::Profile { port } => println!(
            "{}",
            NativeClient::new_with_api_key(port, local_api_key()?.as_deref())?
                .profile_identity()?
        ),
        Operation::Init {
            queue_dir,
            profile_id,
        } => {
            let _instance = SingleInstance::for_agent_profile(&profile_id)?;
            show_status(&AgentQueue::initialize(&queue_dir, &profile_id)?)?;
        }
        Operation::Status { queue_dir } => show_status(&AgentQueue::open(&queue_dir)?)?,
        Operation::Enqueue {
            queue_dir,
            bucket,
            request_id,
            events,
        } => {
            let write = PreparedWrite::events(&bucket, &request_id, &read_events(&events)?)?;
            let mut queue = AgentQueue::open(&queue_dir)?;
            let _instance = SingleInstance::for_agent_profile(queue.profile_id())?;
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
            let _instance = SingleInstance::for_agent_profile(queue.profile_id())?;
            let transport = NativeClient::for_profile_with_api_key(
                port,
                queue.profile_id(),
                local_api_key()?.as_deref(),
            )?;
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
            let _instance = SingleInstance::for_agent_profile(queue.profile_id())?;
            let transport = NativeClient::for_profile_with_api_key(
                port,
                queue.profile_id(),
                local_api_key()?.as_deref(),
            )?;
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
