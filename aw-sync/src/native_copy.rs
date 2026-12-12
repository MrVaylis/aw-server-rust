//! Ограниченная явная передача между двумя локальными native engine.
//! Legacy sync directories, credentials и фоновые задачи здесь не используются.

use std::collections::{BTreeMap, HashSet};
use std::error::Error;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use aw_client_rust::native::{NativeClient, PreparedWrite};
use aw_models::native_sync::{
    canonical_digest, parse_decimal, valid_revision, validate_events, SyncEvent, SyncPublication,
    SyncRevision, SyncScope as FileScope, SyncSnapshot as FileSnapshot, FILE_VERSION, MAX_BYTES,
    MAX_EVENTS,
};
use aw_models::Event;
use chrono::{DateTime, Utc};
use clap::{Args, Subcommand};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map};
use sha2::{Digest, Sha256};

#[cfg(windows)]
#[path = "native_copy/windows_privacy.rs"]
mod windows_privacy;

/// Отдельный локальный протокол. Он не использует legacy sync directory,
/// переменные окружения, daemon или автоматическую загрузку в engine.
#[derive(Debug, Args)]
pub struct NativeFile {
    #[arg(long)]
    enable_local_sync: bool,
    #[arg(long)]
    source_profile: String,
    #[arg(long)]
    destination_profile: String,
    #[arg(long)]
    bucket: String,
    #[arg(long)]
    start: DateTime<Utc>,
    #[arg(long)]
    end: DateTime<Utc>,
    #[arg(long)]
    directory: PathBuf,
    #[arg(long)]
    dry_run: bool,
    #[command(subcommand)]
    action: FileAction,
}

#[derive(Debug, Subcommand)]
enum FileAction {
    /// Create a new private local directory; never change an existing ACL.
    PrepareDirectory,
    /// Capture one stable interval from an explicit loopback native profile.
    Capture {
        #[arg(long)]
        source_port: u16,
        #[arg(long)]
        generation: u64,
        #[arg(long)]
        output: String,
    },
    /// Produce a delta between successive snapshots of the same interval.
    Delta {
        #[arg(long)]
        base: String,
        /// Explicitly use the current replica as the base for conflict recovery.
        #[arg(long)]
        base_replica: bool,
        #[arg(long)]
        next: String,
        #[arg(long)]
        output: String,
    },
    /// Initialize a local replica from an explicit snapshot.
    Init {
        #[arg(long)]
        snapshot: String,
        #[arg(long)]
        replica: String,
    },
    /// Atomically apply a matching delta to a local replica.
    Apply {
        #[arg(long)]
        delta: String,
        #[arg(long)]
        replica: String,
    },
    /// Print revision and counts without exposing the event payload.
    Inspect {
        #[arg(long)]
        replica: String,
    },
    /// Explicitly publish the validated replica to its loopback destination profile.
    Publish {
        #[arg(long)]
        destination_port: u16,
        #[arg(long)]
        replica: String,
    },
}

fn scope_from_args(args: &NativeFile) -> Result<FileScope, Box<dyn Error>> {
    if !args.enable_local_sync {
        return Err("local file sync requires --enable-local-sync".into());
    }
    let scope = FileScope {
        source_profile: args.source_profile.clone(),
        destination_profile: args.destination_profile.clone(),
        bucket: args.bucket.clone(),
        start: args.start,
        end: args.end,
    };
    scope.validate()?;
    Ok(scope)
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileDelta {
    version: u8,
    scope: FileScope,
    base_generation: u64,
    base_revision: String,
    target_revision: String,
    upserts: Vec<SyncEvent>,
    #[serde(with = "decimal_ids")]
    deletions: Vec<i64>,
}

mod decimal_ids {
    use super::*;

    pub fn serialize<S: serde::Serializer>(ids: &[i64], serializer: S) -> Result<S::Ok, S::Error> {
        ids.iter()
            .map(i64::to_string)
            .collect::<Vec<_>>()
            .serialize(serializer)
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<i64>, D::Error> {
        Vec::<String>::deserialize(deserializer)?
            .iter()
            .map(|value| {
                parse_decimal(value).ok_or_else(|| {
                    serde::de::Error::custom("expected canonical i64 decimal tombstone")
                })
            })
            .collect()
    }
}

/// Receipt идентифицирует весь канонический delta, включая операции и scope.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct DeltaReceipt {
    base_generation: u64,
    base_revision: String,
    target_revision: String,
    delta_digest: String,
}

/// Snapshot и receipt публикуются одним атомарным изменением файла реплики.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileReplica {
    version: u8,
    snapshot: FileSnapshot,
    last_delta: Option<DeltaReceipt>,
    digest: String,
}

impl FileReplica {
    fn new(
        snapshot: FileSnapshot,
        last_delta: Option<DeltaReceipt>,
    ) -> Result<Self, Box<dyn Error>> {
        let mut replica = Self {
            version: FILE_VERSION,
            snapshot,
            last_delta,
            digest: String::new(),
        };
        replica.digest = replica.digest()?;
        replica.validate(&replica.snapshot.scope)?;
        Ok(replica)
    }

    fn digest(&self) -> Result<String, Box<dyn Error>> {
        Ok(canonical_digest((
            "aw-sync-replica-v3",
            self.version,
            &self.snapshot,
            &self.last_delta,
        ))?)
    }

    fn validate(&self, scope: &FileScope) -> Result<(), Box<dyn Error>> {
        self.snapshot.validate(scope)?;
        if self.version != FILE_VERSION
            || !valid_revision(&self.digest)
            || self.digest()? != self.digest
        {
            return Err("replica persisted digest mismatch".into());
        }
        if let Some(receipt) = &self.last_delta {
            if receipt.base_generation == 0
                || receipt.base_generation.checked_add(1) != Some(self.snapshot.generation)
                || !valid_revision(&receipt.base_revision)
                || !valid_revision(&receipt.delta_digest)
                || receipt.target_revision != self.snapshot.revision
            {
                return Err("replica receipt does not match snapshot".into());
            }
        }
        if serde_json::to_vec(self)?.len() > MAX_BYTES {
            return Err("replica byte limit exceeded".into());
        }
        Ok(())
    }

    fn publication(
        &self,
        scope: &FileScope,
        confirm: bool,
    ) -> Result<SyncPublication, Box<dyn Error>> {
        self.validate(scope)?;
        let publication = SyncPublication {
            confirm_local_sync: confirm,
            base: self.last_delta.as_ref().map(|receipt| SyncRevision {
                generation: receipt.base_generation,
                revision: receipt.base_revision.clone(),
            }),
            snapshot: self.snapshot.clone(),
        };
        publication.validate()?;
        Ok(publication)
    }
}

impl FileDelta {
    fn validate(&self, scope: &FileScope) -> Result<(), Box<dyn Error>> {
        scope.validate()?;
        if self.version != FILE_VERSION
            || &self.scope != scope
            || self.base_generation == 0
            || self.base_generation.checked_add(1).is_none()
            || !valid_revision(&self.base_revision)
            || !valid_revision(&self.target_revision)
            || self.deletions.len() > MAX_EVENTS
            || self.deletions.first().is_some_and(|id| *id <= 0)
            || self.deletions.windows(2).any(|pair| pair[0] >= pair[1])
        {
            return Err("invalid delta schema, identity, generation or tombstones".into());
        }
        validate_events(&self.upserts, scope)?;
        if self
            .upserts
            .iter()
            .any(|event| self.deletions.binary_search(&event.id).is_ok())
        {
            return Err("delta contains both an upsert and deletion for one event".into());
        }
        if serde_json::to_vec(self)?.len() > MAX_BYTES {
            return Err("delta byte limit exceeded".into());
        }
        Ok(())
    }

    fn receipt(&self) -> Result<DeltaReceipt, Box<dyn Error>> {
        Ok(DeltaReceipt {
            base_generation: self.base_generation,
            base_revision: self.base_revision.clone(),
            target_revision: self.target_revision.clone(),
            delta_digest: canonical_digest(("aw-sync-delta-v3", self))?,
        })
    }
}

fn create_delta(base: &FileSnapshot, next: &FileSnapshot) -> Result<FileDelta, Box<dyn Error>> {
    base.validate(&base.scope)?;
    next.validate(&base.scope)?;
    if base.generation.checked_add(1) != Some(next.generation) {
        return Err("delta requires consecutive generations".into());
    }
    if base.bucket_type != next.bucket_type {
        return Err("delta requires the same bucket type".into());
    }
    let before: BTreeMap<_, _> = base.events.iter().map(|event| (event.id, event)).collect();
    let after: BTreeMap<_, _> = next.events.iter().map(|event| (event.id, event)).collect();
    let mut upserts = Vec::new();
    for (&id, &event) in &after {
        if let Some(previous) = before.get(&id) {
            // Сравниваем по тому же точному контракту, что и revision.
            // serde_json::Number считает -0.0 и +0.0 равными, а digest — нет.
            if canonical_digest(*previous)? == canonical_digest(event)? {
                continue;
            }
        }
        upserts.push((*event).clone());
    }
    let deletions = before
        .keys()
        .filter(|id| !after.contains_key(*id))
        .copied()
        .collect();
    let delta = FileDelta {
        version: FILE_VERSION,
        scope: base.scope.clone(),
        base_generation: base.generation,
        base_revision: base.revision()?,
        target_revision: next.revision()?,
        upserts,
        deletions,
    };
    delta.validate(&base.scope)?;
    Ok(delta)
}

/// Повтор признаётся только по receipt точно этого delta. Конфликт не меняет state.
fn apply_delta(
    current: &FileReplica,
    delta: &FileDelta,
) -> Result<Option<FileReplica>, Box<dyn Error>> {
    current.validate(&current.snapshot.scope)?;
    delta.validate(&current.snapshot.scope)?;
    let receipt = delta.receipt()?;
    let snapshot = &current.snapshot;
    let generation = delta
        .base_generation
        .checked_add(1)
        .ok_or("generation overflow")?;
    let revision = &snapshot.revision;
    if snapshot.generation == generation && revision == &delta.target_revision {
        if current.last_delta.as_ref() == Some(&receipt) {
            return Ok(None);
        }
        return Err("conflict: target exists without an exact matching delta receipt".into());
    }
    if snapshot.generation != delta.base_generation || revision != &delta.base_revision {
        return Err(
            "conflict: replica base differs; inspect and explicitly generate a new delta".into(),
        );
    }
    let mut events: BTreeMap<_, _> = snapshot
        .events
        .iter()
        .map(|event| (event.id, event.clone()))
        .collect();
    for id in &delta.deletions {
        if events.remove(id).is_none() {
            return Err("delta deletes an unknown identity".into());
        }
    }
    for event in &delta.upserts {
        events.insert(event.id, event.clone());
    }
    let next = FileSnapshot::new(
        snapshot.scope.clone(),
        generation,
        snapshot.bucket_type.clone(),
        events.into_values().collect(),
    )?;
    if next.revision != delta.target_revision {
        return Err("delta target revision mismatch".into());
    }
    Ok(Some(FileReplica::new(next, Some(receipt))?))
}

struct LocalDirectory {
    path: PathBuf,
    #[cfg(windows)]
    original: windows_privacy::DirectoryGuard,
    #[cfg(windows)]
    canonical: windows_privacy::DirectoryGuard,
}

impl LocalDirectory {
    fn open(path: &Path, private: bool) -> Result<Self, Box<dyn Error>> {
        if !path.is_absolute() {
            return Err("local sync directory must be absolute".into());
        }
        #[cfg(windows)]
        let original = {
            require_local_disk(path)?;
            windows_privacy::DirectoryGuard::open(path, private)?
        };
        #[cfg(not(windows))]
        check_directory_chain(path)?;
        let path = path.canonicalize()?;
        #[cfg(windows)]
        let canonical = {
            require_local_disk(&path)?;
            windows_privacy::DirectoryGuard::open(&path, private)?
        };
        #[cfg(not(windows))]
        check_directory_chain(&path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if private && fs::symlink_metadata(&path)?.mode() & 0o077 != 0 {
                return Err("local sync directory must be private".into());
            }
        }
        let directory = Self {
            path,
            #[cfg(windows)]
            original,
            #[cfg(windows)]
            canonical,
        };
        directory.verify()?;
        Ok(directory)
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn verify(&self) -> Result<(), Box<dyn Error>> {
        #[cfg(windows)]
        self.original.verify_same_leaf(&self.canonical)?;
        Ok(())
    }

    fn verify_child(&self, path: &Path) -> Result<(), Box<dyn Error>> {
        if path.parent() != Some(self.path()) {
            return Err("local sync file outside the selected directory".into());
        }
        self.verify()
    }
}

fn prepare_private_directory(path: &Path, dry_run: bool) -> Result<(), Box<dyn Error>> {
    if !path.is_absolute()
        || path.file_name().is_none()
        || path
            .components()
            .any(|part| matches!(part, std::path::Component::ParentDir))
    {
        return Err("select a new absolute local Sync directory".into());
    }
    let parent = LocalDirectory::open(
        path.parent().ok_or("local Sync directory parent missing")?,
        false,
    )?;
    let target = parent
        .path()
        .join(path.file_name().ok_or("invalid directory name")?);
    match fs::symlink_metadata(&target) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Ok(_) => {
            return Err("local Sync directory already exists; permissions were not changed".into())
        }
        Err(error) => return Err(error.into()),
    }
    if dry_run {
        return Ok(());
    }
    #[cfg(windows)]
    {
        parent.verify()?;
        windows_privacy::create_directory(&target)?;
        parent.verify()?;
    }
    #[cfg(not(windows))]
    {
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&target)?;
    }
    LocalDirectory::open(&target, true)?;
    parent.verify()?;
    Ok(())
}

#[cfg(not(windows))]
fn check_directory_chain(path: &Path) -> Result<(), Box<dyn Error>> {
    if path
        .components()
        .any(|part| matches!(part, std::path::Component::ParentDir))
    {
        return Err("local sync directory cannot contain parent traversal".into());
    }
    let ancestors: Vec<_> = path.ancestors().filter(|part| part.has_root()).collect();
    for ancestor in ancestors.into_iter().rev() {
        let metadata = fs::symlink_metadata(ancestor)?;
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            return Err("local sync requires ordinary directories".into());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            // Разрешаем sticky-каталоги вроде /tmp, но не обычные общие writable roots.
            if metadata.mode() & 0o022 != 0 && metadata.mode() & 0o1000 == 0 {
                return Err("local sync directory has an untrusted writable ancestor".into());
            }
        }
    }
    Ok(())
}

#[cfg(windows)]
fn require_local_disk(path: &Path) -> Result<(), Box<dyn Error>> {
    use std::path::{Component, Prefix};
    let drive = match path.components().next() {
        Some(Component::Prefix(prefix)) => match prefix.kind() {
            Prefix::Disk(drive) | Prefix::VerbatimDisk(drive) => drive,
            _ => return Err("local sync requires a local disk".into()),
        },
        _ => return Err("local sync requires a local disk".into()),
    };
    let root: Vec<u16> = format!("{}:\\", char::from(drive))
        .encode_utf16()
        .chain(Some(0))
        .collect();
    // SAFETY: root is a NUL-terminated UTF-16 drive root.
    let kind = unsafe { windows_sys::Win32::Storage::FileSystem::GetDriveTypeW(root.as_ptr()) };
    // DRIVE_REMOVABLE = 2, DRIVE_FIXED = 3. Не допускаем UNC/mapped remote drives.
    if !matches!(kind, 2 | 3) {
        return Err("local sync requires a local disk".into());
    }
    Ok(())
}

fn local_path(dir: &Path, role: &str, name: &str) -> Result<PathBuf, Box<dyn Error>> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err("invalid local sync file name".into());
    }
    Ok(dir.join(format!("aw-sync-local-{role}-{name}.json")))
}

fn regular_file(path: &Path) -> Result<bool, Box<dyn Error>> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if metadata.mode() & 0o077 != 0 || metadata.nlink() != 1 {
                    return Err("local sync requires private single-link files".into());
                }
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                if metadata.file_attributes() & 0x400 != 0 {
                    return Err("local sync file cannot be a reparse point".into());
                }
            }
            Ok(true)
        }
        Ok(_) => Err("local sync requires regular files".into()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

impl LocalDirectory {
    fn open_local_file(&self, path: &Path, lock: bool) -> Result<File, Box<dyn Error>> {
        self.verify_child(path)?;
        let exists = regular_file(path)?;
        if !exists && !lock {
            return Err("local sync input is missing".into());
        }
        let mut options = OpenOptions::new();
        options.read(true).write(lock);
        #[cfg(not(windows))]
        let file = {
            options.create(lock);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            options.open(path)?
        };
        #[cfg(windows)]
        let file = if exists {
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::{
                FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
            };
            options
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .share_mode(
                    FILE_SHARE_READ | FILE_SHARE_WRITE | if lock { 0 } else { FILE_SHARE_DELETE },
                )
                .open(path)?
        } else {
            // Только новый lock. При гонке CREATE_NEW не меняет чужой файл.
            windows_privacy::create_file(path)?
        };
        self.verify()?;
        if !file.metadata()?.is_file() || !regular_file(path)? {
            return Err("invalid local sync file".into());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let opened = file.metadata()?;
            let named = fs::symlink_metadata(path)?;
            if opened.dev() != named.dev() || opened.ino() != named.ino() || opened.nlink() != 1 {
                return Err("local sync file identity changed".into());
            }
        }
        #[cfg(windows)]
        windows_privacy::verify_file(&file)?;
        Ok(file)
    }

    fn read_local<T: serde::de::DeserializeOwned>(&self, path: &Path) -> Result<T, Box<dyn Error>> {
        let mut bytes = Vec::new();
        self.open_local_file(path, false)?
            .take((MAX_BYTES + 1) as u64)
            .read_to_end(&mut bytes)?;
        self.verify()?;
        if bytes.len() > MAX_BYTES {
            return Err("local sync input exceeds byte limit".into());
        }
        decode_local(&bytes)
    }
}

fn decode_local<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, Box<dyn Error>> {
    #[derive(Deserialize)]
    struct Header {
        version: u8,
    }
    let header: Header =
        serde_json::from_slice(bytes).map_err(|_| "invalid local sync file header")?;
    if header.version == 2 {
        return Err(
            "local sync file v2 is unsupported; capture a new v3 snapshot (no lossy upgrade)"
                .into(),
        );
    }
    if header.version != FILE_VERSION {
        return Err("unsupported local sync file version".into());
    }
    serde_json::from_slice(bytes).map_err(|_| "invalid local sync file".into())
}

impl LocalDirectory {
    fn write_local<T: Serialize + serde::de::DeserializeOwned>(
        &self,
        path: &Path,
        value: &T,
        replace: bool,
        dry_run: bool,
    ) -> Result<(), Box<dyn Error>> {
        self.verify_child(path)?;
        let bytes = serde_json::to_vec(value)?;
        if bytes.len() > MAX_BYTES {
            return Err("local sync output exceeds byte limit".into());
        }
        // Проверяем до публикации, что persisted JSON сохраняет каноническую identity.
        let decoded: T = decode_local(&bytes)?;
        if canonical_digest(value)? != canonical_digest(&decoded)? {
            return Err("local sync serialization changes the canonical identity".into());
        }
        let exists = regular_file(path)?;
        if exists != replace {
            return Err("local sync output already exists or replica disappeared".into());
        }
        #[cfg(windows)]
        if replace {
            self.open_local_file(path, false)?;
        }
        if dry_run {
            return Ok(());
        }
        let tmp = path.with_extension(format!(
            "tmp-{}-{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().ok_or("invalid clock")?
        ));
        #[cfg(windows)]
        let mut file = {
            self.verify()?;
            windows_privacy::create_file(&tmp)?
        };
        #[cfg(not(windows))]
        let mut file = {
            let mut options = OpenOptions::new();
            options.read(true).write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            options.open(&tmp)?
        };
        let result = (|| -> Result<(), Box<dyn Error>> {
            // Не записываем даже первый байт данных, пока ACL открытого файла не проверена.
            #[cfg(windows)]
            {
                self.verify()?;
                windows_privacy::verify_file(&file)?;
            }
            file.write_all(&bytes)?;
            file.sync_all()?;
            #[cfg(windows)]
            {
                use std::os::windows::ffi::OsStrExt;
                use windows_sys::Win32::Storage::FileSystem::{
                    MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
                };
                let from: Vec<u16> = tmp.as_os_str().encode_wide().chain(Some(0)).collect();
                let to: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
                let flags = MOVEFILE_WRITE_THROUGH
                    | if replace {
                        MOVEFILE_REPLACE_EXISTING
                    } else {
                        0
                    };
                windows_privacy::verify_file(&file)?;
                self.verify()?;
                drop(file);
                // SAFETY: оба пути представлены буферами UTF-16 с завершающим NUL.
                if unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), flags) } == 0 {
                    return Err(std::io::Error::last_os_error().into());
                }
            }
            #[cfg(not(windows))]
            {
                drop(file);
                if replace {
                    fs::rename(&tmp, path)?;
                } else {
                    fs::hard_link(&tmp, path)?;
                    fs::remove_file(&tmp)?;
                }
            }
            #[cfg(unix)]
            File::open(path.parent().ok_or("missing local sync directory")?)?.sync_all()?;
            Ok(())
        })();
        if result.is_err() && self.verify().is_ok() {
            let _ = fs::remove_file(&tmp);
        }
        result
    }
}

fn read_interval(
    client: &NativeClient,
    scope: &FileScope,
    generation: u64,
) -> Result<FileSnapshot, Box<dyn Error>> {
    let bucket_type = client.get_bucket(&scope.bucket)?._type;
    let count = client.event_count(&scope.bucket, scope.start, scope.end)?;
    if count > MAX_EVENTS as u64 {
        return Err("event limit exceeded; select a smaller interval".into());
    }
    let mut events = BTreeMap::new();
    let mut cursor = None;
    let mut seen = HashSet::new();
    let mut bytes = 0usize;
    for _ in 0..=MAX_EVENTS {
        let page = client.event_page_exact(
            &scope.bucket,
            scope.start,
            scope.end,
            100,
            cursor.as_deref(),
        )?;
        if page.events.is_empty() && page.next_cursor.is_some() {
            return Err("source returned an empty nonterminal page".into());
        }
        for event in page.events {
            let event = SyncEvent::from_event(event).ok_or("invalid exact source event")?;
            let id = event.id;
            bytes = bytes
                .checked_add(serde_json::to_vec(&event)?.len())
                .ok_or("byte limit exceeded")?;
            if id <= 0
                || bytes > MAX_BYTES
                || events.len() >= MAX_EVENTS
                || events.insert(id, event).is_some()
            {
                return Err(
                    "source interval exceeds limits or contains conflicting identities".into(),
                );
            }
        }
        match page.next_cursor {
            Some(next) if seen.insert(next.clone()) => cursor = Some(next),
            Some(_) => return Err("repeated source cursor".into()),
            None => {
                if events.len() as u64 != count
                    || client.event_count(&scope.bucket, scope.start, scope.end)? != count
                    || client.get_bucket(&scope.bucket)?._type != bucket_type
                {
                    return Err("source interval or bucket type changed".into());
                }
                return Ok(FileSnapshot::new(
                    scope.clone(),
                    generation,
                    bucket_type,
                    events.into_values().collect(),
                )?);
            }
        }
    }
    Err("source page limit exceeded".into())
}

fn report_snapshot(
    snapshot: &FileSnapshot,
    dry_run: bool,
    replay: bool,
) -> Result<(), Box<dyn Error>> {
    println!(
        "{}",
        json!({"dry_run": dry_run, "replay": replay, "generation": snapshot.generation, "revision": snapshot.revision()?, "bucket_type": snapshot.bucket_type, "events": snapshot.events.len()})
    );
    Ok(())
}

fn report_replica(replica: &FileReplica, action: &str, dry_run: bool, replay: bool) {
    println!(
        "{}",
        json!({
            "action": action, "dry_run": dry_run, "replay": replay,
            "generation": replica.snapshot.generation, "revision": replica.snapshot.revision,
            "replica_digest": replica.digest, "bucket_type": replica.snapshot.bucket_type, "events": replica.snapshot.events.len(),
            "last_delta": replica.last_delta,
            "receipt_persisted": replica.last_delta.is_some() && (action == "inspect" || replay || !dry_run)
        })
    );
}

pub fn run_file(args: &NativeFile) -> Result<(), Box<dyn Error>> {
    let scope = scope_from_args(args)?;
    if matches!(&args.action, FileAction::PrepareDirectory) {
        prepare_private_directory(&args.directory, args.dry_run)?;
        println!(
            "{}",
            json!({"action": "prepare-directory", "dry_run": args.dry_run, "created": !args.dry_run})
        );
        return Ok(());
    }
    // Обе цепочки дескрипторов живут до освобождения блокировки и конца операции.
    let dir = LocalDirectory::open(&args.directory, true)?;
    // Кооперативная блокировка всех изменений каталога. ОС освобождает её
    // после crash; файл блокировки не заменяется. Dry-run не пишет файлы.
    let _lock = if args.dry_run || matches!(&args.action, FileAction::Inspect { .. }) {
        None
    } else {
        let path = dir.path().join("aw-sync-local.lock");
        let file = dir.open_local_file(&path, true)?;
        file.try_lock()
            .map_err(|_| "local sync directory is locked or locking is unavailable")?;
        dir.verify()?;
        Some(file)
    };
    let snapshot = |name: &str| -> Result<FileSnapshot, Box<dyn Error>> {
        let value: FileSnapshot = dir.read_local(&local_path(dir.path(), "snapshot", name)?)?;
        value.validate(&scope)?;
        Ok(value)
    };
    let replica = |name: &str| -> Result<FileReplica, Box<dyn Error>> {
        let value: FileReplica = dir.read_local(&local_path(dir.path(), "replica", name)?)?;
        value.validate(&scope)?;
        Ok(value)
    };
    match &args.action {
        FileAction::PrepareDirectory => unreachable!("handled before opening existing directory"),
        FileAction::Capture {
            source_port,
            generation,
            output,
        } => {
            if *generation == 0 {
                return Err("generation must be positive".into());
            }
            let path = local_path(dir.path(), "snapshot", output)?;
            if regular_file(&path)? {
                return Err("local sync output already exists".into());
            }
            let client = NativeClient::for_profile(*source_port, &scope.source_profile)?;
            client.verify_durable()?;
            let first = read_interval(&client, &scope, *generation)?;
            let second = read_interval(&client, &scope, *generation)?;
            first.validate(&scope)?;
            second.validate(&scope)?;
            if first != second {
                return Err("source changed during capture; retry a stable interval".into());
            }
            dir.write_local(&path, &second, false, args.dry_run)?;
            report_snapshot(&second, args.dry_run, false)?;
        }
        FileAction::Delta {
            base,
            base_replica,
            next,
            output,
        } => {
            let base = if *base_replica {
                replica(base)?.snapshot
            } else {
                snapshot(base)?
            };
            let delta = create_delta(&base, &snapshot(next)?)?;
            dir.write_local(
                &local_path(dir.path(), "delta", output)?,
                &delta,
                false,
                args.dry_run,
            )?;
            println!(
                "{}",
                json!({"dry_run": args.dry_run, "base_revision": delta.base_revision, "target_revision": delta.target_revision, "delta_digest": delta.receipt()?.delta_digest, "upserts": delta.upserts.len(), "deletions": delta.deletions.len()})
            );
        }
        FileAction::Init {
            snapshot: name,
            replica: replica_name,
        } => {
            let path = local_path(dir.path(), "replica", replica_name)?;
            let initial = snapshot(name)?;
            if regular_file(&path)? {
                let current = replica(replica_name)?;
                if current.snapshot != initial || current.last_delta.is_some() {
                    return Err("conflict: existing replica is not an exact init replay".into());
                }
                report_replica(&current, "init", args.dry_run, true);
            } else {
                let initial = FileReplica::new(initial, None)?;
                dir.write_local(&path, &initial, false, args.dry_run)?;
                report_replica(&initial, "init", args.dry_run, false);
            }
        }
        FileAction::Apply {
            delta,
            replica: replica_name,
        } => {
            let current = replica(replica_name)?;
            let delta: FileDelta = dir.read_local(&local_path(dir.path(), "delta", delta)?)?;
            if let Some(next) = apply_delta(&current, &delta)? {
                dir.write_local(
                    &local_path(dir.path(), "replica", replica_name)?,
                    &next,
                    true,
                    args.dry_run,
                )?;
                report_replica(&next, "apply", args.dry_run, false);
            } else {
                report_replica(&current, "apply", args.dry_run, true);
            }
        }
        FileAction::Inspect {
            replica: replica_name,
        } => {
            report_replica(&replica(replica_name)?, "inspect", args.dry_run, false);
        }
        FileAction::Publish {
            destination_port,
            replica: replica_name,
        } => {
            if *destination_port == 0 {
                return Err("destination port must be positive".into());
            }
            let publication = replica(replica_name)?.publication(&scope, args.enable_local_sync)?;
            let request_id = publication.request_id()?;
            let bucket_id = scope.destination_bucket()?;
            let receipt = if args.dry_run {
                None
            } else {
                let destination =
                    NativeClient::for_profile(*destination_port, &scope.destination_profile)?;
                destination.verify_durable()?;
                dir.verify()?;
                let receipt = destination.publish_sync(&publication)?;
                if !receipt.matches(&publication)? {
                    return Err("destination sync receipt mismatch".into());
                }
                Some(receipt)
            };
            println!(
                "{}",
                json!({
                    "action": "publish", "dry_run": args.dry_run,
                    "request_id": request_id, "destination_bucket": bucket_id,
                    "base": publication.base, "generation": publication.snapshot.generation,
                    "revision": publication.snapshot.revision, "bucket_type": publication.snapshot.bucket_type,
                    "events": publication.snapshot.events.len(),
                    "confirmed": receipt.is_some(), "stored_events": receipt.as_ref().map(|value| value.event_ids.len())
                })
            );
        }
    }
    Ok(())
}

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

fn validate_legacy_duration(event: &Event) -> Result<(), Box<dyn Error>> {
    // PreparedWrite использует JSON с дробными секундами. Проверяем тот же
    // путь сериализации до любых изменений назначения.
    let wire = serde_json::to_vec(&serde_json::to_value(event)?)?;
    let decoded: Event = serde_json::from_slice(&wire)?;
    if decoded.duration != event.duration {
        return Err(
            "legacy native copy cannot represent the exact duration; use file sync v3".into(),
        );
    }
    Ok(())
}

pub fn run(args: &NativeCopy) -> Result<(), Box<dyn Error>> {
    validate(args)?;
    let source = NativeClient::for_profile(args.source_port, &args.source_profile)?;
    let destination = NativeClient::for_profile(args.destination_port, &args.destination_profile)?;
    source.verify_durable()?;
    let bucket = source.get_bucket(&args.bucket)?;
    let count = source.event_count(&args.bucket, args.start, args.end)?;
    if count > MAX_EVENTS as u64 {
        return Err("interval exceeds 256 events; select a smaller interval".into());
    }
    let destination_id = destination_bucket(&args.source_profile, &args.bucket)?;
    let mut writes = Vec::new();
    let mut seen = HashSet::new();
    let mut cursors = HashSet::new();
    let mut cursor: Option<String> = None;
    let mut bytes = 0usize;
    loop {
        let page =
            source.event_page_exact(&args.bucket, args.start, args.end, 100, cursor.as_deref())?;
        for mut event in page.events {
            let id = event.id.take().ok_or("source event has no ID")?;
            if id <= 0 || !seen.insert(id) || writes.len() >= MAX_EVENTS {
                return Err("source changed or contains invalid event identities".into());
            }
            validate_legacy_duration(&event)?;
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
    destination.verify_durable()?;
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

    fn private_fixture() -> (tempfile::TempDir, LocalDirectory) {
        let parent = tempfile::tempdir().unwrap();
        let path = parent.path().canonicalize().unwrap().join("private");
        prepare_private_directory(&path, false).unwrap();
        (parent, LocalDirectory::open(&path, true).unwrap())
    }

    #[test]
    fn directory_preparation_is_create_only_and_dry_run_does_not_write() {
        let parent = tempfile::tempdir().unwrap();
        let path = parent.path().canonicalize().unwrap().join("private");
        prepare_private_directory(&path, true).unwrap();
        assert!(!path.exists());
        prepare_private_directory(&path, false).unwrap();
        assert!(LocalDirectory::open(&path, true).is_ok());
        let before = fs::symlink_metadata(&path).unwrap();
        assert!(prepare_private_directory(&path, false).is_err());
        assert_eq!(
            fs::symlink_metadata(&path).unwrap().is_dir(),
            before.is_dir()
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_directory_guard_pins_ancestors_and_rejects_a_different_leaf() {
        let parent = tempfile::tempdir().unwrap();
        let root = parent.path().canonicalize().unwrap();
        let ancestor = root.join("ancestor");
        fs::create_dir(&ancestor).unwrap();
        let path = ancestor.join("private");
        prepare_private_directory(&path, false).unwrap();
        let dir = LocalDirectory::open(&path, true).unwrap();
        let sibling = ancestor.join("sibling");
        prepare_private_directory(&sibling, false).unwrap();
        let other = LocalDirectory::open(&sibling, true).unwrap();
        assert!(dir.original.verify_same_leaf(&other.canonical).is_err());
        assert!(dir
            .open_local_file(&sibling.join("aw-sync-local.lock"), true)
            .is_err());
        assert!(!sibling.join("aw-sync-local.lock").exists());
        drop(other);
        let renamed = root.join("renamed");
        assert!(fs::rename(&ancestor, &renamed).is_err());
        dir.verify().unwrap();
        drop(dir);
        fs::rename(&ancestor, &renamed).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn windows_lock_is_private_create_only_and_reusable() {
        let (_parent, dir) = private_fixture();
        let path = dir.path().join("aw-sync-local.lock");
        let mut file = dir.open_local_file(&path, true).unwrap();
        file.try_lock().unwrap();
        file.write_all(b"existing").unwrap();
        drop(file);
        assert_eq!(
            windows_privacy::create_file(&path).unwrap_err().kind(),
            std::io::ErrorKind::AlreadyExists
        );
        let mut reopened = dir.open_local_file(&path, true).unwrap();
        reopened.try_lock().unwrap();
        let mut contents = Vec::new();
        reopened.read_to_end(&mut contents).unwrap();
        assert_eq!(contents.as_slice(), b"existing");
    }

    fn fixture() -> FileSnapshot {
        let start = "2026-01-01T00:00:00Z".parse().unwrap();
        let event = |id| SyncEvent {
            id,
            timestamp: start,
            duration_ns: 1_000_000_000,
            data: Map::new(),
        };
        FileSnapshot::new(
            FileScope {
                source_profile: "a".repeat(32),
                destination_profile: "b".repeat(32),
                bucket: "synthetic".into(),
                start,
                end: start + chrono::Duration::days(1),
            },
            1,
            "currentwindow".into(),
            vec![event(1), event(2)],
        )
        .unwrap()
    }

    #[test]
    fn local_delta_applies_updates_and_deletions_and_replays() {
        let base = fixture();
        let mut next = base.clone();
        next.generation += 1;
        next.events.remove(0);
        next.events[0].duration_ns = 5_000_000_000;
        next.revision = next.revision().unwrap();
        let delta = create_delta(&base, &next).unwrap();
        assert_eq!(delta.deletions, vec![1]);
        assert_eq!(delta.upserts.len(), 1);
        let initial = FileReplica::new(base.clone(), None).unwrap();
        let applied = apply_delta(&initial, &delta).unwrap().unwrap();
        assert_eq!(applied.snapshot.revision, next.revision);
        assert_eq!(applied.last_delta, Some(delta.receipt().unwrap()));
        assert!(apply_delta(&applied, &delta).unwrap().is_none());
        // Совпадение target revision без точного receipt не разрешает replay.
        assert!(apply_delta(&FileReplica::new(next, None).unwrap(), &delta).is_err());
        let mut altered = create_delta(&base, &applied.snapshot).unwrap();
        altered.deletions.push(99);
        assert!(apply_delta(&applied, &altered).is_err());
        let mut divergent = base.clone();
        divergent.events[0].duration_ns = 2_000_000_000;
        divergent.revision = divergent.revision().unwrap();
        assert!(apply_delta(&FileReplica::new(divergent.clone(), None).unwrap(), &delta).is_err());
        assert_eq!(divergent.generation, 1);
    }

    #[test]
    fn signed_zero_transition_is_an_exact_delta_and_publication() {
        let mut base = fixture();
        base.events[0].data.insert("value".into(), json!(-0.0));
        base.revision = base.revision().unwrap();
        let mut next = base.clone();
        next.generation += 1;
        next.events[0].data.insert("value".into(), json!(0.0));
        next.revision = next.revision().unwrap();
        assert_ne!(
            canonical_digest(&base.events[0]).unwrap(),
            canonical_digest(&next.events[0]).unwrap()
        );
        let delta = create_delta(&base, &next).unwrap();
        assert_eq!(delta.upserts.len(), 1);
        assert_eq!(
            canonical_digest(&delta.upserts[0]).unwrap(),
            canonical_digest(&next.events[0]).unwrap()
        );
        let initial = FileReplica::new(base.clone(), None).unwrap();
        let applied = apply_delta(&initial, &delta).unwrap().unwrap();
        let publication = applied.publication(&base.scope, true).unwrap();
        assert_eq!(publication.base, Some(base.identity()));
        assert_eq!(publication.snapshot.revision, next.revision);
        assert_eq!(
            publication.snapshot.events[0].data["value"]
                .as_f64()
                .unwrap()
                .to_bits(),
            0.0f64.to_bits()
        );
        assert!(apply_delta(&applied, &delta).unwrap().is_none());
    }

    #[test]
    fn local_delta_rejects_unknown_deletion_scope_and_bad_target() {
        let base = fixture();
        let mut next = base.clone();
        next.generation += 1;
        next.revision = next.revision().unwrap();
        let mut delta = create_delta(&base, &next).unwrap();
        let base = FileReplica::new(base, None).unwrap();
        delta.deletions = vec![99];
        assert!(apply_delta(&base, &delta).is_err());
        delta.deletions.clear();
        delta.target_revision = "0".repeat(64);
        assert!(apply_delta(&base, &delta).is_err());
        delta.scope.destination_profile = "c".repeat(32);
        assert!(apply_delta(&base, &delta).is_err());
    }

    #[test]
    fn local_snapshot_digest_and_replica_receipt_survive_readback() {
        let base = fixture();
        let mut corrupted = base.clone();
        corrupted.events[0].duration_ns = 7_000_000_000;
        assert!(corrupted.validate(&base.scope).is_err());
        let next = FileSnapshot::new(
            base.scope.clone(),
            2,
            base.bucket_type.clone(),
            base.events.clone(),
        )
        .unwrap();
        let delta = create_delta(&base, &next).unwrap();
        let initial = FileReplica::new(base, None).unwrap();
        let applied = apply_delta(&initial, &delta).unwrap().unwrap();
        let (_parent, dir) = private_fixture();
        let path = local_path(dir.path(), "replica", "receipt").unwrap();
        dir.write_local(&path, &initial, false, false).unwrap();
        dir.write_local(&path, &applied, true, false).unwrap();
        let mut read: FileReplica = dir.read_local(&path).unwrap();
        read.validate(&next.scope).unwrap();
        assert!(apply_delta(&read, &delta).unwrap().is_none());
        read.last_delta.as_mut().unwrap().delta_digest = "0".repeat(64);
        assert!(read.validate(&next.scope).is_err());
    }

    #[test]
    fn local_file_roles_and_create_only_output_are_separate() {
        let (_parent, dir) = private_fixture();
        let base = fixture();
        let snapshot = local_path(dir.path(), "snapshot", "test").unwrap();
        let replica = local_path(dir.path(), "replica", "test").unwrap();
        assert_ne!(snapshot, replica);
        assert!(local_path(dir.path(), "snapshot", "../escape").is_err());
        dir.write_local(&snapshot, &base, false, false).unwrap();
        assert!(dir.write_local(&snapshot, &base, false, false).is_err());
        dir.write_local(
            &replica,
            &FileReplica::new(base.clone(), None).unwrap(),
            false,
            true,
        )
        .unwrap();
        assert!(!replica.exists());
        let read: FileSnapshot = dir.read_local(&snapshot).unwrap();
        read.validate(&base.scope).unwrap();
        assert_eq!(read.revision().unwrap(), base.revision().unwrap());
    }

    #[test]
    fn v3_exact_events_and_tombstones_survive_delta_and_replica_readback() {
        let mut base = fixture();
        let large_id = 9_007_199_254_740_993;
        let long_duration = 9_007_199_254_740_993;
        let event = SyncEvent::from_event(Event {
            id: Some(large_id),
            timestamp: base.scope.start,
            duration: chrono::Duration::nanoseconds(long_duration),
            data: Map::new(),
        })
        .unwrap();
        base.events[1] = event.clone();
        base.revision = base.revision().unwrap();
        base.validate(&base.scope).unwrap();
        let wire = serde_json::to_value(&base).unwrap();
        assert_eq!(wire["events"][1]["id"], json!("9007199254740993"));
        assert_eq!(wire["events"][1]["duration_ns"], json!("9007199254740993"));
        let decoded: FileSnapshot = decode_local(&serde_json::to_vec(&base).unwrap()).unwrap();
        assert_eq!(decoded, base);

        let mut next = base.clone();
        next.generation += 1;
        next.events[1].duration_ns += 1;
        next.revision = next.revision().unwrap();
        let delta = create_delta(&base, &next).unwrap();
        assert_eq!(delta.upserts[0].duration_ns, long_duration + 1);
        let initial = FileReplica::new(base.clone(), None).unwrap();
        let updated = apply_delta(&initial, &delta).unwrap().unwrap();
        assert_eq!(updated.snapshot, next);
        let mut final_snapshot = next.clone();
        final_snapshot.generation += 1;
        final_snapshot.events.clear();
        final_snapshot.revision = final_snapshot.revision().unwrap();
        let delta = create_delta(&next, &final_snapshot).unwrap();
        assert_eq!(delta.deletions, vec![1, large_id]);
        let wire = serde_json::to_value(&delta).unwrap();
        assert_eq!(wire["deletions"], json!(["1", "9007199254740993"]));
        let decoded: FileDelta = decode_local(&serde_json::to_vec(&delta).unwrap()).unwrap();
        assert_eq!(decoded.receipt().unwrap(), delta.receipt().unwrap());
        let deleted = apply_delta(&updated, &decoded).unwrap().unwrap();
        assert_eq!(deleted.snapshot, final_snapshot);
        assert!(apply_delta(&deleted, &decoded).unwrap().is_none());
        let (_parent, dir) = private_fixture();
        let path = local_path(dir.path(), "replica", "exact").unwrap();
        dir.write_local(&path, &updated, false, false).unwrap();
        let persisted: FileReplica = dir.read_local(&path).unwrap();
        persisted.validate(&base.scope).unwrap();
        assert_eq!(persisted.snapshot, next);

        for invalid in [
            json!(large_id),
            json!("09007199254740993"),
            json!("+1"),
            json!("9223372036854775808"),
        ] {
            let mut bad = wire.clone();
            bad["deletions"][1] = invalid;
            assert!(decode_local::<FileDelta>(&serde_json::to_vec(&bad).unwrap()).is_err());
        }
        for invalid in [vec![0], vec![-1], vec![large_id, 1], vec![1, 1]] {
            let mut bad: FileDelta = serde_json::from_value(wire.clone()).unwrap();
            bad.deletions = invalid;
            assert!(bad.validate(&base.scope).is_err());
        }
    }

    #[test]
    fn v2_files_are_rejected_before_decoding_payload() {
        let base = fixture();
        let next = FileSnapshot::new(
            base.scope.clone(),
            2,
            base.bucket_type.clone(),
            base.events.clone(),
        )
        .unwrap();
        let mut snapshot = serde_json::to_value(&base).unwrap();
        snapshot["version"] = json!(2);
        snapshot.as_object_mut().unwrap().remove("bucket_type");
        snapshot["events"][0]["id"] = json!(1);
        assert!(
            decode_local::<FileSnapshot>(&serde_json::to_vec(&snapshot).unwrap())
                .unwrap_err()
                .to_string()
                .contains("v2 is unsupported")
        );
        let mut delta = serde_json::to_value(create_delta(&base, &next).unwrap()).unwrap();
        delta["version"] = json!(2);
        delta["deletions"] = json!([1]);
        assert!(
            decode_local::<FileDelta>(&serde_json::to_vec(&delta).unwrap())
                .unwrap_err()
                .to_string()
                .contains("v2 is unsupported")
        );
        let mut replica = serde_json::to_value(FileReplica::new(base, None).unwrap()).unwrap();
        replica["version"] = json!(2);
        replica["snapshot"] = snapshot;
        assert!(
            decode_local::<FileReplica>(&serde_json::to_vec(&replica).unwrap())
                .unwrap_err()
                .to_string()
                .contains("v2 is unsupported")
        );
    }

    #[test]
    fn bucket_type_is_bound_to_snapshot_revision_and_delta_target() {
        let base = fixture();
        let mut next = FileSnapshot::new(
            base.scope.clone(),
            2,
            base.bucket_type.clone(),
            base.events.clone(),
        )
        .unwrap();
        let revision = next.revision.clone();
        next.bucket_type = "afkstatus".into();
        assert!(next.validate(&base.scope).is_err());
        next.revision = next.revision().unwrap();
        assert_ne!(next.revision, revision);
        assert!(create_delta(&base, &next).is_err());
        let mut matching = next.clone();
        matching.bucket_type = base.bucket_type.clone();
        matching.revision = matching.revision().unwrap();
        let mut delta = create_delta(&base, &matching).unwrap();
        delta.target_revision = next.revision;
        assert!(apply_delta(&FileReplica::new(base, None).unwrap(), &delta).is_err());
    }

    #[test]
    fn publication_uses_only_validated_replica_and_exact_delta_base() {
        let base = fixture();
        let initial = FileReplica::new(base.clone(), None).unwrap();
        let publication = initial.publication(&base.scope, true).unwrap();
        assert!(publication.confirm_local_sync);
        assert_eq!(publication.base, None);
        assert_eq!(publication.snapshot, base);
        assert!(initial.publication(&base.scope, false).is_err());
        let next = FileSnapshot::new(
            base.scope.clone(),
            2,
            base.bucket_type.clone(),
            base.events.clone(),
        )
        .unwrap();
        let delta = create_delta(&base, &next).unwrap();
        let mut applied = apply_delta(&initial, &delta).unwrap().unwrap();
        let publication = applied.publication(&base.scope, true).unwrap();
        assert_eq!(publication.base, Some(base.identity()));
        assert_eq!(publication.snapshot, next);
        assert_eq!(
            publication.request_id().unwrap(),
            applied
                .publication(&base.scope, true)
                .unwrap()
                .request_id()
                .unwrap()
        );
        let mut wrong_scope = base.scope.clone();
        wrong_scope.destination_profile = "c".repeat(32);
        assert!(applied.publication(&wrong_scope, true).is_err());
        applied.last_delta.as_mut().unwrap().base_revision = "0".repeat(64);
        assert!(applied.publication(&base.scope, true).is_err());
    }

    #[test]
    fn publish_dry_run_requires_confirmation_and_preserves_replica() {
        let (_parent, dir) = private_fixture();
        let base = fixture();
        let replica = FileReplica::new(base.clone(), None).unwrap();
        let path = local_path(dir.path(), "replica", "test").unwrap();
        dir.write_local(&path, &replica, false, false).unwrap();
        let before = fs::read(&path).unwrap();
        let mut args = NativeFile {
            enable_local_sync: false,
            source_profile: base.scope.source_profile.clone(),
            destination_profile: base.scope.destination_profile.clone(),
            bucket: base.scope.bucket.clone(),
            start: base.scope.start,
            end: base.scope.end,
            directory: dir.path().canonicalize().unwrap(),
            dry_run: true,
            action: FileAction::Publish {
                destination_port: 1,
                replica: "test".into(),
            },
        };
        assert!(run_file(&args).is_err());
        args.enable_local_sync = true;
        run_file(&args).unwrap();
        assert_eq!(fs::read(path).unwrap(), before);
        assert!(!dir.path().join("aw-sync-local.lock").exists());
    }

    #[test]
    fn init_replay_requires_an_exact_initial_replica() {
        let (_parent, dir) = private_fixture();
        let base = fixture();
        let next = FileSnapshot::new(
            base.scope.clone(),
            2,
            base.bucket_type.clone(),
            base.events.clone(),
        )
        .unwrap();
        let delta = create_delta(&base, &next).unwrap();
        let initial = FileReplica::new(base, None).unwrap();
        let applied = apply_delta(&initial, &delta).unwrap().unwrap();
        let snapshot_path = local_path(dir.path(), "snapshot", "test").unwrap();
        let replica_path = local_path(dir.path(), "replica", "test").unwrap();
        dir.write_local(&snapshot_path, &next, false, false)
            .unwrap();
        dir.write_local(
            &replica_path,
            &FileReplica::new(next.clone(), None).unwrap(),
            false,
            false,
        )
        .unwrap();
        let args = NativeFile {
            enable_local_sync: true,
            source_profile: next.scope.source_profile.clone(),
            destination_profile: next.scope.destination_profile.clone(),
            bucket: next.scope.bucket.clone(),
            start: next.scope.start,
            end: next.scope.end,
            directory: dir.path().canonicalize().unwrap(),
            dry_run: true,
            action: FileAction::Init {
                snapshot: "test".into(),
                replica: "test".into(),
            },
        };
        run_file(&args).unwrap();
        dir.write_local(&replica_path, &applied, true, false)
            .unwrap();
        let before = fs::read(&replica_path).unwrap();
        assert!(run_file(&args).is_err());
        assert_eq!(fs::read(replica_path).unwrap(), before);
    }

    #[test]
    fn legacy_copy_rejects_lossy_float_duration() {
        let mut event = Event::new(
            fixture().scope.start,
            chrono::Duration::nanoseconds(1_234_567_890),
            Map::new(),
        );
        validate_legacy_duration(&event).unwrap();
        event.duration = chrono::Duration::nanoseconds(9_007_199_254_740_993);
        assert!(validate_legacy_duration(&event).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn local_file_rejects_directory_alias() {
        use std::os::unix::fs::symlink;
        let (_parent, dir) = private_fixture();
        let alias = dir.path().join("alias");
        symlink(dir.path(), &alias).unwrap();
        assert!(check_directory_chain(&alias).is_err());
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn local_file_rejects_hard_link() {
        let (_parent, dir) = private_fixture();
        let path = local_path(dir.path(), "snapshot", "source").unwrap();
        dir.write_local(&path, &fixture(), false, false).unwrap();
        let link = dir.path().join("second-link");
        fs::hard_link(&path, &link).unwrap();
        assert!(dir.read_local::<FileSnapshot>(&path).is_err());
        fs::remove_file(link).unwrap();
        assert!(dir.read_local::<FileSnapshot>(&path).is_ok());
    }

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
