//! Единый контракт размещения файлов, совместимый с aw_core.paths.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

#[derive(Clone, Copy)]
pub enum PathKind {
    Data,
    Config,
    Logs,
    Cache,
}

impl PathKind {
    fn key(self) -> &'static str {
        match self {
            Self::Data => "data",
            Self::Config => "config",
            Self::Logs => "logs",
            Self::Cache => "cache",
        }
    }

    fn env(self) -> &'static str {
        match self {
            Self::Data => "AW_DATA_DIR",
            Self::Config => "AW_CONFIG_DIR",
            Self::Logs => "AW_LOG_DIR",
            Self::Cache => "AW_CACHE_DIR",
        }
    }
}

fn absolute(path: PathBuf, name: &str) -> PathBuf {
    assert!(path.is_absolute(), "{name}: expected an absolute path");
    path
}

fn env_path(name: &str) -> Option<PathBuf> {
    std::env::var_os(name).map(|path| absolute(PathBuf::from(path), name))
}

fn paths_file() -> (Option<PathBuf>, bool) {
    if let Some(path) = env_path("AW_PATHS_FILE") {
        return (Some(path), true);
    }
    let config = if cfg!(windows) {
        dirs::data_local_dir()
    } else {
        dirs::config_dir()
    };
    (
        config.map(|p| p.join("activitywatch").join("paths.toml")),
        false,
    )
}

fn load_paths(path: &Path, explicit: bool) -> toml::Table {
    let raw = match std::fs::read_to_string(path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && !explicit => {
            return toml::Table::new();
        }
        Err(e) => panic!(
            "Unable to read storage configuration {}: {e}",
            path.display()
        ),
    };
    let mut table: toml::Table = raw
        .parse()
        .unwrap_or_else(|_| panic!("Invalid storage configuration: {}", path.display()));
    let Some(paths) = table.remove("paths") else {
        return toml::Table::new();
    };
    let paths = paths.as_table().expect("[paths] must be a table").clone();
    for name in paths.keys() {
        assert!(
            ["root", "data", "config", "logs", "cache"].contains(&name.as_str()),
            "Unknown storage category"
        );
        let _ = table_path(&paths, name);
    }
    paths
}

fn table_path(table: &toml::Table, name: &str) -> Option<PathBuf> {
    table.get(name).map(|value| {
        let path = value
            .as_str()
            .unwrap_or_else(|| panic!("[paths].{name}: expected an absolute path string"));
        absolute(PathBuf::from(path), name)
    })
}

fn profile_root(root: PathBuf, appname: &str) -> PathBuf {
    if appname == "activitywatch" {
        return root;
    }
    let profile = appname
        .strip_prefix("activitywatch-")
        .expect("Invalid ActivityWatch profile");
    assert!(
        !profile.is_empty()
            && profile.len() <= 32
            && profile.as_bytes()[0].is_ascii_alphanumeric()
            && profile
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_'),
        "Invalid ActivityWatch profile"
    );
    root.join("profiles").join(profile)
}

/// Переменные окружения переопределяют файл. Категория имеет приоритет над
/// общим корнем внутри каждого уровня. None сохраняет штатный путь.
pub fn configured_root(kind: PathKind, appname: &str) -> Option<PathBuf> {
    static SETTINGS: OnceLock<toml::Table> = OnceLock::new();
    let settings = SETTINGS.get_or_init(|| {
        let (path, explicit) = paths_file();
        path.map(|p| load_paths(&p, explicit)).unwrap_or_default()
    });
    let root = env_path(kind.env())
        .or_else(|| env_path("AW_HOME").map(|p| p.join(kind.key())))
        .or_else(|| table_path(settings, kind.key()))
        .or_else(|| table_path(settings, "root").map(|p| p.join(kind.key())))?;
    Some(profile_root(root, appname))
}

/// Имя профиля для компонентов, получающих AW_PROFILE от менеджера.
pub fn env_appname() -> String {
    match std::env::var("AW_PROFILE").as_deref() {
        Ok("") | Ok("default") | Err(_) => "activitywatch".into(),
        Ok(profile) => format!("activitywatch-{profile}"),
    }
}

/// При полном переносе конфигурации и данных testing получает отдельный каталог.
pub fn isolated_testing_storage() -> bool {
    configured_root(PathKind::Data, "activitywatch-testing").is_some()
        && configured_root(PathKind::Config, "activitywatch-testing").is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn named_profile_is_separated() {
        let base = PathBuf::from("storage");
        assert_eq!(profile_root(base.clone(), "activitywatch"), base);
        assert_eq!(
            profile_root(base.clone(), "activitywatch-research"),
            base.join("profiles").join("research")
        );
    }

    #[test]
    #[should_panic(expected = "Invalid ActivityWatch profile")]
    fn invalid_profile_cannot_escape_root() {
        profile_root(PathBuf::from("storage"), "activitywatch-../escape");
    }
}
