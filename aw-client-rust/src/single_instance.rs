use dirs::cache_dir;
use fs4::fs_std::FileExt;
use log::debug;
use std::fs::{File, OpenOptions};
use std::io;
use std::path::Path;

#[cfg(windows)]
#[path = "windows_privacy.rs"]
pub(crate) mod windows_privacy;

#[derive(Debug)]
pub struct SingleInstance {
    // Блокировка освобождается ОС при закрытии дескриптора, в том числе после сбоя.
    _file: File,
    #[cfg(windows)]
    _directory: File,
}

#[derive(Debug, thiserror::Error)]
pub enum SingleInstanceError {
    #[error("Another instance is already running")]
    AlreadyRunning,
    #[error("IO error: {0}")]
    Io(#[from] io::Error),
    #[error("Failed to create lock directory")]
    LockDirCreation,
}

impl SingleInstance {
    pub fn new(client_name: &str) -> Result<SingleInstance, SingleInstanceError> {
        use aw_models::paths::{configured_root, env_appname, PathKind};
        let root = match configured_root(PathKind::Cache, &env_appname()) {
            Some(root) => root,
            None => cache_dir()
                .ok_or(SingleInstanceError::LockDirCreation)?
                .join("activitywatch"),
        };
        let lock_dir = root.join("client_locks");
        #[cfg(windows)]
        let _creation_guard = {
            std::fs::create_dir_all(&root).map_err(|_| SingleInstanceError::LockDirCreation)?;
            windows_privacy::create_directory(&lock_dir)?
        };
        #[cfg(not(windows))]
        std::fs::create_dir_all(&lock_dir).map_err(|_| SingleInstanceError::LockDirCreation)?;

        Self::acquire(&lock_dir.join(client_name))
    }

    /// Один штатный агент на локальный профиль, независимо от пути очереди и порта.
    #[cfg(feature = "agent")]
    pub fn for_agent_profile(profile_id: &str) -> Result<Self, SingleInstanceError> {
        if !crate::native::valid_profile_id(profile_id) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "Invalid profile ID").into());
        }
        let directory = dirs::data_local_dir()
            .ok_or(SingleInstanceError::LockDirCreation)?
            .join("activitywatch")
            .join("native-agent-locks");
        Self::acquire_agent_lock(&directory, profile_id)
    }

    /// Блокирует параллельный launch до появления durable profile ID.
    #[cfg(all(feature = "agent", windows))]
    pub(crate) fn for_managed_profile_name(profile: &str) -> Result<Self, SingleInstanceError> {
        if !crate::agent_runtime::valid_managed_profile_name(profile) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "Invalid profile name").into());
        }
        let directory = dirs::data_local_dir()
            .ok_or(SingleInstanceError::LockDirCreation)?
            .join("activitywatch")
            .join("native-launch-locks");
        Self::acquire_agent_lock(&directory, profile)
    }

    #[cfg(feature = "agent")]
    fn acquire_agent_lock(directory: &Path, name: &str) -> Result<Self, SingleInstanceError> {
        let path = directory.join(name);
        #[cfg(windows)]
        crate::agent_runtime::validate_lock_path(&path)?;
        #[cfg(windows)]
        let _creation_guard = {
            let parent = directory
                .parent()
                .ok_or(SingleInstanceError::LockDirCreation)?;
            std::fs::create_dir_all(parent).map_err(|_| SingleInstanceError::LockDirCreation)?;
            windows_privacy::create_directory(directory)?
        };
        #[cfg(not(windows))]
        std::fs::create_dir_all(&directory).map_err(|_| SingleInstanceError::LockDirCreation)?;
        #[cfg(windows)]
        crate::agent_runtime::validate_lock_path(&path)?;
        Self::acquire(&path)
    }

    fn acquire(path: &Path) -> Result<Self, SingleInstanceError> {
        debug!("SingleInstance acquiring lock");
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(windows)]
        let directory =
            windows_privacy::directory(path.parent().ok_or(SingleInstanceError::LockDirCreation)?)?;
        #[cfg(windows)]
        let file = windows_privacy::open_file(path, &mut options)?;
        #[cfg(not(windows))]
        let file = options.open(path)?;
        // Не удаляем файл: удаление/пересоздание позволяет блокировать разные inode.
        match FileExt::try_lock_exclusive(&file)? {
            true => Ok(Self {
                _file: file,
                #[cfg(windows)]
                _directory: directory,
            }),
            false => Err(SingleInstanceError::AlreadyRunning),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lock_survives_file_and_releases_on_drop() {
        let directory = tempfile::tempdir().unwrap();
        let lock_dir = directory.path().join("private");
        #[cfg(windows)]
        let _guard = windows_privacy::create_directory(&lock_dir).unwrap();
        #[cfg(not(windows))]
        std::fs::create_dir(&lock_dir).unwrap();
        let path = lock_dir.join("agent.lock");
        let lock = SingleInstance::acquire(&path).unwrap();
        assert!(matches!(
            SingleInstance::acquire(&path),
            Err(SingleInstanceError::AlreadyRunning)
        ));
        drop(lock);
        assert!(path.is_file());
        let _next = SingleInstance::acquire(&path).unwrap();
    }
}
