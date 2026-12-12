//! Владение дочерним Engine и согласованный локальный профиль.

use super::super::{product_version, valid_managed_profile_name};
use crate::agent_queue::{AgentQueue, QueueError};
use crate::native::{NativeClient, NativeError};
use serde::Deserialize;
use std::ffi::{c_void, OsStr};
use std::fs;
use std::io::{self, Read};
use std::os::windows::fs::MetadataExt;
use std::os::windows::process::CommandExt;
use std::path::{Component, Path, PathBuf, Prefix};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const MAX_METADATA: u64 = 64 * 1024;
const METADATA_TIMEOUT: Duration = Duration::from_secs(10);
const STARTUP_TIMEOUT: Duration = Duration::from_secs(30);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_RESTARTS: u32 = 2;

#[link(name = "iphlpapi")]
extern "system" {
    fn GetExtendedTcpTable(
        table: *mut c_void,
        size: *mut u32,
        order: i32,
        family: u32,
        class: u32,
        reserved: u32,
    ) -> u32;
}

#[link(name = "kernel32")]
extern "system" {
    fn GetDriveTypeW(root: *const u16) -> u32;
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn cancelled() -> io::Error {
    io::Error::new(
        io::ErrorKind::Interrupted,
        "Managed engine startup cancelled",
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Listener {
    Free,
    Owned(u32),
    Conflict,
}

fn decode_listener_table(words: &[u32], port: u16) -> io::Result<Listener> {
    let count = *words
        .first()
        .ok_or_else(|| invalid("Invalid TCP listener table"))? as usize;
    let end = count
        .checked_mul(6)
        .and_then(|n| n.checked_add(1))
        .ok_or_else(|| invalid("Invalid TCP listener count"))?;
    let rows = words
        .get(1..end)
        .ok_or_else(|| invalid("Truncated TCP listener table"))?;
    let mut result = Listener::Free;
    for row in rows.chunks_exact(6) {
        // MIB_TCPROW_OWNER_PID: state, local address/port, remote address/port, PID.
        if row[0] != 2 || u16::from_be(row[2] as u16) != port {
            continue;
        }
        if row[1].to_ne_bytes() != [127, 0, 0, 1] || row[5] == 0 || result != Listener::Free {
            return Ok(Listener::Conflict);
        }
        result = Listener::Owned(row[5]);
    }
    Ok(result)
}

fn listener(port: u16) -> io::Result<Listener> {
    // AF_INET, TCP_TABLE_OWNER_PID_LISTENER. Буфер выровнен по DWORD.
    let mut size = 0u32;
    let code = unsafe { GetExtendedTcpTable(std::ptr::null_mut(), &mut size, 0, 2, 3, 0) };
    if code != 122 && code != 0 {
        return Err(io::Error::from_raw_os_error(code as i32));
    }
    for _ in 0..3 {
        if !(4..=1024 * 1024).contains(&size) {
            return Err(invalid("TCP listener table exceeds bound"));
        }
        let mut words = vec![0u32; (size as usize + 3) / 4];
        let code = unsafe { GetExtendedTcpTable(words.as_mut_ptr().cast(), &mut size, 0, 2, 3, 0) };
        if code == 0 {
            let used = size as usize / 4;
            return decode_listener_table(
                words
                    .get(..used)
                    .ok_or_else(|| invalid("Invalid TCP listener buffer size"))?,
                port,
            );
        }
        if code != 122 {
            return Err(io::Error::from_raw_os_error(code as i32));
        }
    }
    Err(invalid("TCP listener table changed repeatedly"))
}

fn owned_listener(port: u16, pid: u32) -> bool {
    matches!(listener(port), Ok(Listener::Owned(owner)) if owner == pid)
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct ModulePaths {
    data: PathBuf,
    config: PathBuf,
    logs: PathBuf,
    cache: PathBuf,
}

impl ModulePaths {
    fn all(&self) -> [&Path; 4] {
        [&self.data, &self.config, &self.logs, &self.cache]
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct Modules {
    #[serde(rename = "aw-engine")]
    engine: ModulePaths,
    #[serde(rename = "aw-agent")]
    agent: ModulePaths,
    #[serde(rename = "aw-notify")]
    notify: ModulePaths,
    #[serde(rename = "aw-sync")]
    sync: ModulePaths,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct Paths {
    schema: u32,
    profile: String,
    modules: Modules,
}

fn redirected(metadata: &fs::Metadata) -> bool {
    metadata.file_type().is_symlink() || metadata.file_attributes() & 0x400 != 0
}

fn fixed_drive(path: &Path) -> bool {
    let mut components = path.components();
    let drive = match components.next() {
        Some(Component::Prefix(prefix)) => match prefix.kind() {
            Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => letter,
            _ => return false,
        },
        _ => return false,
    };
    if components.next() != Some(Component::RootDir)
        || components.any(|part| !matches!(part, Component::Normal(_)))
    {
        return false;
    }
    let root = [u16::from(drive), b':' as u16, b'\\' as u16, 0];
    // DRIVE_FIXED: не допускаем сетевые или перенаправленные тома.
    (unsafe { GetDriveTypeW(root.as_ptr()) }) == 3
}

fn project_directory(path: &Path) -> io::Result<PathBuf> {
    if !path.is_absolute() || !fixed_drive(path) {
        return Err(invalid(
            "Managed profile requires an absolute local fixed-drive path",
        ));
    }
    let ancestors: Vec<_> = path
        .ancestors()
        .take_while(|part| part.is_absolute())
        .collect();
    let mut existing = None;
    for ancestor in ancestors.into_iter().rev() {
        match fs::symlink_metadata(ancestor) {
            Ok(metadata) if metadata.is_dir() && !redirected(&metadata) => {
                existing = Some(ancestor)
            }
            Ok(_) => {
                return Err(invalid(
                    "Managed profile contains a redirected or non-directory path",
                ))
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let parent =
                    existing.ok_or_else(|| invalid("Managed profile volume unavailable"))?;
                return Ok(fs::canonicalize(parent)?.join(
                    path.strip_prefix(parent)
                        .map_err(|_| invalid("Invalid managed profile path"))?,
                ));
            }
            Err(error) => return Err(error),
        }
    }
    fs::canonicalize(path)
}

pub(super) fn existing_directory(path: &Path) -> bool {
    path.is_dir() && project_directory(path).is_ok()
}

fn overlap(left: &Path, right: &Path) -> bool {
    let left = PathBuf::from(left.to_string_lossy().to_lowercase());
    let right = PathBuf::from(right.to_string_lossy().to_lowercase());
    left.starts_with(&right) || right.starts_with(&left)
}

impl Paths {
    fn parse(bytes: &[u8], profile: &str) -> io::Result<Self> {
        let paths: Self =
            serde_json::from_slice(bytes).map_err(|_| invalid("Invalid native-paths JSON"))?;
        if paths.schema != 1 || paths.profile != profile || !valid_managed_profile_name(profile) {
            return Err(invalid("Native paths schema or profile mismatch"));
        }
        Ok(paths)
    }

    fn queue(&self) -> PathBuf {
        self.modules.agent.data.join("queue")
    }

    fn validate(&self) -> io::Result<()> {
        let modules = [
            &self.modules.engine,
            &self.modules.agent,
            &self.modules.notify,
            &self.modules.sync,
        ];
        let mut previous = Vec::new();
        for (index, module) in modules.into_iter().enumerate() {
            for path in module.all() {
                let physical = project_directory(path)?;
                if previous.iter().any(|(owner, other): &(usize, PathBuf)| {
                    *owner != index && overlap(&physical, other)
                }) {
                    return Err(invalid("Managed module directories overlap"));
                }
                previous.push((index, physical));
            }
        }
        let queue = project_directory(&self.queue())?;
        if previous
            .iter()
            .any(|(owner, other)| *owner != 1 && overlap(&queue, other))
        {
            return Err(invalid("Managed queue overlaps another module"));
        }
        Ok(())
    }
}

fn sibling_engine() -> io::Result<PathBuf> {
    let agent = std::env::current_exe()?.canonicalize()?;
    let directory = agent
        .parent()
        .ok_or_else(|| invalid("Agent executable directory unavailable"))?;
    let engine = directory.join("aw-engine.exe");
    let metadata = fs::symlink_metadata(&engine)?;
    if !metadata.is_file()
        || redirected(&metadata)
        || engine.canonicalize()?.parent() != Some(directory)
    {
        return Err(invalid("Expected a regular sibling aw-engine.exe"));
    }
    Ok(engine)
}

fn command(engine: &Path) -> Command {
    let mut command = Command::new(engine);
    if let Some(directory) = engine.parent() {
        command.current_dir(directory);
    }
    command
}

fn wait_for_exit(child: &mut Child, timeout: Duration) -> io::Result<ExitStatus> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Owned process did not exit within the deadline",
            ));
        }
        thread::sleep(Duration::from_millis(100));
    }
}

fn metadata(engine: &Path, args: &[&OsStr]) -> io::Result<Vec<u8>> {
    let mut child = command(engine)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| invalid("Engine metadata stdout missing"))?;
    let (sender, receiver) = std::sync::mpsc::sync_channel(1);
    let reader = thread::Builder::new()
        .name("aw-engine-metadata".into())
        .spawn(move || {
            let mut bytes = Vec::new();
            let result = stdout
                .take(MAX_METADATA + 1)
                .read_to_end(&mut bytes)
                .map(|_| bytes);
            let _ = sender.send(result);
        });
    if let Err(error) = reader {
        // Только короткоживущий собственный metadata helper, не runtime Engine.
        let _ = child.kill();
        let _ = wait_for_exit(&mut child, Duration::from_secs(2));
        return Err(error);
    }
    let started = Instant::now();
    let status = match wait_for_exit(&mut child, METADATA_TIMEOUT) {
        Ok(status) => status,
        Err(error) => {
            let _ = child.kill();
            let _ = wait_for_exit(&mut child, Duration::from_secs(2));
            return Err(error);
        }
    };
    if !status.success() {
        return Err(invalid("Engine metadata command failed"));
    }
    let bytes = receiver
        .recv_timeout(METADATA_TIMEOUT.saturating_sub(started.elapsed()))
        .map_err(|_| invalid("Engine metadata stdout unavailable"))??;
    if bytes.len() as u64 > MAX_METADATA {
        return Err(invalid("Engine metadata exceeds bound"));
    }
    Ok(bytes)
}

fn check_version(engine: &Path) -> io::Result<()> {
    let bytes = metadata(engine, &[OsStr::new("product-version")])?;
    let version =
        std::str::from_utf8(&bytes).map_err(|_| invalid("Invalid Engine product version"))?;
    if version.trim_end_matches(['\r', '\n']) != product_version() {
        return Err(invalid("Engine and Agent product versions differ"));
    }
    Ok(())
}

fn native_paths(engine: &Path, profile: &str) -> io::Result<Paths> {
    let bytes = metadata(engine, &[OsStr::new("native-paths"), OsStr::new(profile)])?;
    let paths = Paths::parse(&bytes, profile)?;
    paths.validate()?;
    Ok(paths)
}

fn regular_file(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() && !redirected(&metadata) => Ok(true),
        Ok(_) => Err(invalid(
            "Managed profile contains a redirected or non-file entry",
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

pub(super) fn validate_queue_directory(directory: &Path) -> io::Result<()> {
    project_directory(directory)?;
    if !directory.exists() {
        return Ok(());
    }
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        if !regular_file(&entry.path())? {
            return Err(invalid("Managed queue entry disappeared"));
        }
    }
    Ok(())
}

pub(super) fn validate_lock_path(path: &Path) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| invalid("Lock directory unavailable"))?;
    project_directory(parent)?;
    regular_file(path)?;
    Ok(())
}

pub(super) struct ManagedEngine {
    executable: PathBuf,
    paths: Paths,
    port: u16,
    api_key: Option<String>,
    child: Option<Child>,
    restarts: u32,
}

impl ManagedEngine {
    pub(super) fn profile_directories(&self) -> [PathBuf; 2] {
        [
            self.paths.modules.agent.config.clone(),
            self.paths.modules.agent.logs.clone(),
        ]
    }

    pub(super) fn running(&self) -> bool {
        self.child.is_some()
    }

    pub(super) fn prepare(profile: &str, port: u16, api_key: Option<&str>) -> io::Result<Self> {
        if !valid_managed_profile_name(profile) || port == 0 {
            return Err(invalid("Invalid managed profile name or port"));
        }
        let executable = sibling_engine()?;
        check_version(&executable)?;
        let paths = native_paths(&executable, profile)?;
        let _ = NativeClient::new_with_api_key(port, api_key).map_err(native_io)?;
        Ok(Self {
            executable,
            paths,
            port,
            api_key: api_key.map(str::to_owned),
            child: None,
            restarts: 0,
        })
    }

    fn recheck_paths(&self) -> io::Result<()> {
        if native_paths(&self.executable, &self.paths.profile)? != self.paths {
            return Err(invalid(
                "Native profile paths changed; restart launch explicitly",
            ));
        }
        validate_queue_directory(&self.paths.queue())
    }

    pub(super) fn open_queue(&self, profile_id: &str) -> io::Result<AgentQueue> {
        self.recheck_paths()?;
        let directory = self.paths.queue();
        fs::create_dir_all(&self.paths.modules.agent.data)?;
        let queue_path = project_directory(&directory)?;
        for path in self.profile_directories() {
            let projected = project_directory(&path)?;
            if Path::new(&projected.to_string_lossy().to_lowercase())
                .starts_with(queue_path.to_string_lossy().to_lowercase())
            {
                return Err(invalid("Agent directory is inside the queue"));
            }
            fs::create_dir_all(&path)?;
            if project_directory(&path)? != projected || !path.is_dir() {
                return Err(invalid("Agent directory changed during creation"));
            }
        }
        self.paths.validate()?;
        validate_queue_directory(&directory)?;
        let queue = match AgentQueue::initialize(&directory, profile_id) {
            Ok(queue) => queue,
            Err(QueueError::ExistingDirectory) => AgentQueue::open(&directory).map_err(queue_io)?,
            Err(error) => return Err(queue_io(error)),
        };
        if queue.profile_id() != profile_id {
            return Err(invalid(
                "Managed queue belongs to a different Engine profile",
            ));
        }
        Ok(queue)
    }

    fn check_existing_profile(&self, expected: Option<&str>) -> io::Result<()> {
        let queue = self.paths.queue().join("queue.sqlite3");
        if expected.is_some() || regular_file(&queue)? {
            let data = &self.paths.modules.engine.data;
            if !regular_file(&data.join("aw-engine-v1.profile"))?
                || !regular_file(&data.join("engine.sqlite3"))?
            {
                return Err(invalid(
                    "Existing queue/profile requires its original Engine database",
                ));
            }
        }
        Ok(())
    }

    pub(super) fn start(
        &mut self,
        expected: Option<&str>,
        permitted: impl Fn() -> bool,
    ) -> io::Result<(String, NativeClient)> {
        if self.child.is_some() {
            return Err(invalid("Managed Engine already owns a child"));
        }
        if !permitted() {
            return Err(cancelled());
        }
        if sibling_engine()? != self.executable {
            return Err(invalid("Sibling Engine changed"));
        }
        check_version(&self.executable)?;
        self.recheck_paths()?;
        self.check_existing_profile(expected)?;
        if listener(self.port)? != Listener::Free {
            return Err(invalid(
                "Managed Engine port is already in use; no attachment to foreign listener",
            ));
        }
        if !permitted() {
            return Err(cancelled());
        }
        let mut command = command(&self.executable);
        command
            .arg("serve-managed")
            .arg(&self.paths.profile)
            .arg(&self.paths.modules.engine.data)
            .env("AW_ENGINE_PORT", self.port.to_string())
            // Сохраняем видимую консоль, но отделяем Ctrl+C родителя от Engine.
            // CREATE_NEW_PROCESS_GROUP не скрывает и не отсоединяет консоль.
            .creation_flags(0x0000_0200)
            .stdin(Stdio::piped())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());
        if let Some(key) = &self.api_key {
            command.env("AW_ENGINE_API_KEY", key);
        } else {
            command.env_remove("AW_ENGINE_API_KEY");
        }
        self.child = Some(command.spawn()?);
        let child = self.child.as_mut().expect("owned child");
        if child.stdin.is_none() {
            return Err(invalid("Managed Engine private stdin missing"));
        }
        let pid = child.id();
        let port = self.port;
        let discovery = NativeClient::new_with_api_key(port, None)
            .map_err(native_io)?
            .guard_managed_endpoint(move || owned_listener(port, pid));
        let deadline = Instant::now() + STARTUP_TIMEOUT;
        loop {
            if !permitted() {
                return Err(cancelled());
            }
            if child.try_wait()?.is_some() {
                return Err(invalid("Managed Engine exited before readiness"));
            }
            match listener(port)? {
                Listener::Free => (),
                Listener::Owned(owner) if owner == pid => match discovery.profile_identity() {
                    Ok(id) => {
                        if expected.is_some_and(|expected| expected != id) {
                            return Err(invalid("Managed Engine profile identity changed"));
                        }
                        let bound = NativeClient::for_profile_with_api_key(
                            port,
                            &id,
                            self.api_key.as_deref(),
                        )
                        .map_err(native_io)?
                        .guard_managed_endpoint(move || owned_listener(port, pid));
                        match bound.verify_durable() {
                            Ok(()) if child.try_wait()?.is_none() && permitted() => {
                                return Ok((id, bound));
                            }
                            Ok(()) => return Err(cancelled()),
                            Err(NativeError::Transport) => (),
                            Err(error) => return Err(native_io(error)),
                        }
                    }
                    Err(NativeError::Transport) => (),
                    Err(error) => return Err(native_io(error)),
                },
                _ => return Err(invalid("Managed port belongs to another process")),
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "Managed Engine readiness timed out",
                ));
            }
            thread::sleep(Duration::from_millis(200));
        }
    }

    pub(super) fn exit_status(&mut self) -> io::Result<Option<ExitStatus>> {
        self.child
            .as_mut()
            .ok_or_else(|| invalid("Managed Engine child missing"))?
            .try_wait()
    }

    pub(super) fn endpoint_owned(&self) -> bool {
        self.child
            .as_ref()
            .is_some_and(|child| owned_listener(self.port, child.id()))
    }

    pub(super) fn restart(
        &mut self,
        status: ExitStatus,
        profile_id: &str,
        permitted: impl Fn() -> bool,
    ) -> io::Result<NativeClient> {
        // Перезапуск только после наблюдаемого аварийного выхода ранее готового child.
        if status.success() || self.restarts >= MAX_RESTARTS || !permitted() {
            return Err(invalid(
                "Managed Engine stopped; automatic restart unavailable",
            ));
        }
        self.child.take();
        loop {
            self.restarts += 1;
            let deadline = Instant::now() + Duration::from_secs(u64::from(self.restarts));
            while Instant::now() < deadline {
                if !permitted() {
                    return Err(cancelled());
                }
                thread::sleep(Duration::from_millis(100));
            }
            match self.start(Some(profile_id), &permitted) {
                Ok((_, client)) => return Ok(client),
                Err(error) => {
                    // Повторяем только при подтверждённом аварийном выходе child.
                    // Смена профиля, конфликт порта и живой child исключают повтор.
                    if self.restarts >= MAX_RESTARTS
                        || !permitted()
                        || self.child.is_none()
                        || !self.exit_status()?.is_some_and(|status| !status.success())
                    {
                        return Err(error);
                    }
                    self.child.take();
                }
            }
        }
    }

    pub(super) fn shutdown(&mut self, on_delay: impl FnOnce()) -> io::Result<()> {
        let Some(child) = self.child.as_mut() else {
            return Ok(());
        };
        // EOF на собственном pipe. Не посылаем Ctrl+C и не вызываем kill для Engine.
        drop(child.stdin.take());
        let status = match wait_for_exit(child, SHUTDOWN_TIMEOUT) {
            Ok(status) => status,
            Err(error) => {
                eprintln!(
                    "Managed Engine shutdown unconfirmed: {error}; retaining ownership until exit"
                );
                on_delay();
                // После таймаута не отдаём Child и не освобождаем профильные
                // блокировки. Сбор уже остановлен; ждём именно собственный handle.
                loop {
                    if let Ok(status) = child.wait() {
                        break status;
                    }
                    thread::sleep(Duration::from_secs(1));
                }
            }
        };
        self.child.take();
        if !status.success() {
            return Err(invalid("Managed Engine exited with an error"));
        }
        Ok(())
    }
}

impl Drop for ManagedEngine {
    fn drop(&mut self) {
        if let Err(error) = self.shutdown(|| {}) {
            eprintln!("Managed Engine graceful shutdown unconfirmed: {error}");
        }
    }
}

fn native_io(error: NativeError) -> io::Error {
    io::Error::other(error)
}
fn queue_io(error: QueueError) -> io::Error {
    io::Error::other(error)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interactive_queue_rejects_relative_and_network_paths() {
        assert!(validate_queue_directory(Path::new("relative/queue")).is_err());
        assert!(validate_queue_directory(Path::new(r"\\server\share\queue")).is_err());
        assert!(validate_lock_path(Path::new("relative/lock")).is_err());
    }

    #[test]
    fn listener_must_be_unique_loopback_owner() {
        let port = u32::from(5600u16.to_be());
        let addr = u32::from_ne_bytes([127, 0, 0, 1]);
        let row = [2, addr, port, 0, 0, 42];
        assert_eq!(decode_listener_table(&[0], 5600).unwrap(), Listener::Free);
        let mut words = vec![1];
        words.extend_from_slice(&row);
        assert_eq!(
            decode_listener_table(&words, 5600).unwrap(),
            Listener::Owned(42)
        );
        words[0] = 2;
        words.extend_from_slice(&row);
        assert_eq!(
            decode_listener_table(&words, 5600).unwrap(),
            Listener::Conflict
        );
        assert_eq!(
            decode_listener_table(&[1, 2, 0, port, 0, 0, 42], 5600).unwrap(),
            Listener::Conflict
        );
        assert!(decode_listener_table(&[1], 5600).is_err());
    }

    #[test]
    fn profile_names_fail_closed() {
        assert!(valid_managed_profile_name("default"));
        assert!(valid_managed_profile_name("testing-1"));
        for name in ["", "../default", "Default", "con", "lpt1", "-x"] {
            assert!(!valid_managed_profile_name(name));
        }
    }

    #[test]
    fn paths_contract_requires_exact_schema_and_profile() {
        use serde_json::json;
        let module = |name| {
            json!({
                "data": format!("C:/synthetic/{name}/data"),
                "config": format!("C:/synthetic/{name}/config"),
                "logs": format!("C:/synthetic/{name}/logs"),
                "cache": format!("C:/synthetic/{name}/cache"),
            })
        };
        let mut value = json!({ "schema": 1, "profile": "default", "modules": {
            "aw-engine": module("engine"), "aw-agent": module("agent"),
            "aw-notify": module("notify"), "aw-sync": module("sync")
        }});
        let bytes = serde_json::to_vec(&value).unwrap();
        let paths = Paths::parse(&bytes, "default").unwrap();
        assert_eq!(paths.queue(), paths.modules.agent.data.join("queue"));
        assert!(Paths::parse(&bytes, "other").is_err());
        value["schema"] = json!(2);
        assert!(Paths::parse(&serde_json::to_vec(&value).unwrap(), "default").is_err());
        value["schema"] = json!(1);
        value["modules"].as_object_mut().unwrap().remove("aw-sync");
        assert!(Paths::parse(&serde_json::to_vec(&value).unwrap(), "default").is_err());
    }

    #[test]
    #[ignore = "requires sibling aw-engine.exe and an explicitly isolated synthetic fixture"]
    fn managed_engine_process_lifecycle_and_profile_isolation() {
        use crate::native::PreparedWrite;
        use aw_models::Event;
        use std::net::TcpListener;

        // Запуск только отдельным процессом тестов, с пустым деревом данных.
        // Никакие реальные Windows-сеансы, сборщики и автозапуск не затрагиваются.
        let root = PathBuf::from(
            std::env::var_os("AW_MANAGED_TEST_ROOT").expect("explicit synthetic fixture root"),
        );
        let root = project_directory(&root).expect("local fixture root");
        assert!(root.is_dir());
        let home = root.join("home");
        let config = root.join("paths.toml");
        assert_eq!(
            project_directory(Path::new(&std::env::var_os("AW_HOME").expect("AW_HOME"))).unwrap(),
            home
        );
        assert_eq!(
            fs::canonicalize(std::env::var_os("AW_PATHS_FILE").expect("AW_PATHS_FILE")).unwrap(),
            config
        );
        assert_eq!(fs::read_to_string(&config).unwrap().trim(), "[paths]");
        assert!(!home.exists(), "fixture home must be unused");

        let reserved = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = reserved.local_addr().unwrap().port();
        let mut a = ManagedEngine::prepare("fixture-a", port, None).unwrap();
        let mut b = ManagedEngine::prepare("fixture-b", port, None).unwrap();
        for engine in [&a, &b] {
            for module in [
                &engine.paths.modules.engine,
                &engine.paths.modules.agent,
                &engine.paths.modules.notify,
                &engine.paths.modules.sync,
            ] {
                for path in module.all() {
                    let projected = project_directory(path).unwrap();
                    assert!(projected.starts_with(&home));
                    assert!(!path.exists(), "fixture module already exists");
                }
            }
        }

        assert!(a.start(None, || false).is_err());
        assert!(!a.running());
        assert!(a.start(None, || true).is_err());
        assert!(!a.running());
        assert_eq!(listener(port).unwrap(), Listener::Owned(std::process::id()));
        drop(reserved);
        eprintln!("fixture: cancellation and occupied port rejected before spawn");

        let started = Instant::now();
        let (id_a, client_a) = a.start(None, || true).unwrap();
        assert!(a.endpoint_owned());
        assert_eq!(client_a.profile_identity().unwrap(), id_a);
        eprintln!(
            "fixture: engine A ready pid={} elapsed_ms={}",
            a.child.as_ref().unwrap().id(),
            started.elapsed().as_millis()
        );
        assert!(a.start(None, || true).is_err());
        assert!(b.start(None, || true).is_err());
        assert!(!b.running());

        let bucket = "local.fixture";
        client_a
            .create_bucket(bucket, "fixture", "synthetic", &serde_json::Map::new())
            .unwrap();
        let mut queue = a.open_queue(&id_a).unwrap();
        let write = PreparedWrite::events(bucket, "stable-fixture", &[Event::default()]).unwrap();
        assert!(queue.enqueue(&write).unwrap());
        // Сервер подтвердил запись, но локальное удаление не выполнено.
        let first = client_a.send(&write).unwrap();
        assert_eq!(queue.status().unwrap().pending_batches, 1);
        drop(queue);
        a.shutdown(|| panic!("fixture shutdown delayed")).unwrap();
        assert!(!a.running());
        assert_eq!(listener(port).unwrap(), Listener::Free);
        assert!(client_a.verify_durable().is_err());

        let (id_b, client_b) = b.start(None, || true).unwrap();
        assert_ne!(id_a, id_b);
        assert!(client_a.verify_durable().is_err());
        let mut old_queue = AgentQueue::open(&a.paths.queue()).unwrap();
        assert!(matches!(
            old_queue.flush_one(&client_b),
            Err(QueueError::ProfileMismatch)
        ));
        assert_eq!(old_queue.status().unwrap().pending_batches, 1);
        drop(old_queue);
        let b_queue = b.open_queue(&id_b).unwrap();
        assert_eq!(b_queue.status().unwrap().pending_batches, 0);
        drop(b_queue);
        b.shutdown(|| panic!("fixture shutdown delayed")).unwrap();
        assert_eq!(listener(port).unwrap(), Listener::Free);
        eprintln!("fixture: clean shutdown and different profile on reused port");

        let (same_id, mut client) = a.start(Some(&id_a), || true).unwrap();
        assert_eq!(same_id, id_a);
        let mut queue = a.open_queue(&id_a).unwrap();
        assert_eq!(queue.flush_one(&client).unwrap(), Some(first));
        assert_eq!(queue.status().unwrap().pending_batches, 0);
        drop(queue);
        for attempt in 0..MAX_RESTARTS {
            let child = a.child.as_mut().unwrap();
            // Только собственный синтетический дочерний Engine.
            child.kill().unwrap();
            let status = child.wait().unwrap();
            assert!(!status.success());
            assert!(client.verify_durable().is_err());
            client = a.restart(status, &id_a, || true).unwrap();
            assert!(a.endpoint_owned());
            assert_eq!(client.profile_identity().unwrap(), id_a);
            assert_eq!(a.restarts, attempt + 1);
            eprintln!("fixture: bounded restart {} verified", attempt + 1);
        }
        let child = a.child.as_mut().unwrap();
        child.kill().unwrap();
        let status = child.wait().unwrap();
        assert!(a.restart(status, &id_a, || true).is_err());
        assert_eq!(a.restarts, MAX_RESTARTS);
        assert!(a.shutdown(|| panic!("fixture shutdown delayed")).is_err());
        assert!(!a.running());
        assert_eq!(listener(port).unwrap(), Listener::Free);
        eprintln!("fixture: restart budget exhausted; no owned process or listener remains");
    }
}
