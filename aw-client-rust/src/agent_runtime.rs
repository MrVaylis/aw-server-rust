//! Штатный локальный агент: явное согласие, минимальные события и существующая durable очередь.

#![cfg_attr(not(windows), allow(dead_code))]

use std::collections::BTreeSet;
use std::io;
use std::path::Path;
use std::time::Duration;

use aw_models::Event;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{json, Map};

mod research;
#[cfg(windows)]
mod windows;

pub fn research_edition() -> bool {
    product_version().ends_with("-research")
}

fn permitted_title(app: &str, title: &str) -> bool {
    if !research_edition() || !research::browser(app) {
        return title.is_empty();
    }
    title == "excluded" || research::LABELS.contains(&title)
}

#[cfg(windows)]
pub(crate) fn validate_lock_path(path: &Path) -> io::Result<()> {
    windows::validate_lock_path(path)
}

/// Общая версия продукта для сравнения бинарников одной поставки.
pub fn product_version() -> &'static str {
    option_env!("AW_VERSION")
        .map(|version| version.strip_prefix('v').unwrap_or(version))
        .filter(|version| !version.is_empty())
        .unwrap_or(env!("CARGO_PKG_VERSION"))
}

pub fn valid_managed_profile_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 32
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(*b, b'-' | b'_'))
        && !matches!(name, "con" | "prn" | "aux" | "nul")
        && !(bytes.len() == 4
            && (name.starts_with("com") || name.starts_with("lpt"))
            && matches!(bytes[3], b'1'..=b'9'))
}

const AFK_BUCKET: &str = "aw-watcher-afk_local";
const WINDOW_BUCKET: &str = "aw-watcher-window_local";
const ACTIVITY_BUCKET: &str = "aw-watcher-activity_local";

/// Раздельное согласие на каждый источник. Названия окон, URL и сырой ввод
/// не входят в модель; неизвестные приложения по умолчанию исключаются.
pub struct Policy {
    afk: bool,
    window: bool,
    activity: bool,
    allowed_apps: BTreeSet<String>,
    excluded_apps: BTreeSet<String>,
    excluded_titles: BTreeSet<String>,
    threshold_ms: u64,
    period: Duration,
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn app_label(value: &str) -> Option<String> {
    if value.is_empty()
        || value.len() > 256
        || value.trim() != value
        || value
            .chars()
            .any(|c| c.is_control() || matches!(c, '/' | '\\' | ':'))
        || matches!(value, "." | "..")
    {
        return None;
    }
    let label = value.to_lowercase();
    (label.len() <= 256 && label.ends_with(".exe")).then_some(label)
}

fn app_set(values: Vec<String>) -> io::Result<BTreeSet<String>> {
    if values.len() > 128 {
        return Err(invalid("Too many application filters"));
    }
    values
        .iter()
        .map(|value| app_label(value).ok_or_else(|| invalid("Use executable basenames only")))
        .collect()
}

impl Policy {
    pub fn new(
        afk: bool,
        window: bool,
        activity: bool,
        allowed_apps: Vec<String>,
        excluded_apps: Vec<String>,
        threshold_seconds: u32,
        poll_seconds: u32,
    ) -> io::Result<Self> {
        if !afk && !window && !activity {
            return Err(invalid("Select at least one collection module explicitly"));
        }
        if !(15..=3600).contains(&threshold_seconds) || !(2..=30).contains(&poll_seconds) {
            return Err(invalid("Invalid idle threshold or polling period"));
        }
        let allowed_apps = app_set(allowed_apps)?;
        let excluded_apps = app_set(excluded_apps)?;
        if window && !allowed_apps.iter().any(|app| !excluded_apps.contains(app)) {
            return Err(invalid(
                "Window collection requires a nonempty application allowlist",
            ));
        }
        if !window && (!allowed_apps.is_empty() || !excluded_apps.is_empty()) {
            return Err(invalid(
                "Application filters require explicit window consent",
            ));
        }
        Ok(Self {
            afk,
            window,
            activity,
            allowed_apps,
            excluded_apps,
            excluded_titles: BTreeSet::new(),
            threshold_ms: u64::from(threshold_seconds) * 1000,
            period: Duration::from_secs(u64::from(poll_seconds)),
        })
    }

    /// Исключения действуют до создания события. Сохраняется только basename.
    pub fn with_title_exclusions(mut self, patterns: Vec<String>) -> io::Result<Self> {
        if !self.window || patterns.is_empty() || patterns.len() > 128 {
            return Err(invalid(
                "Title exclusions require window consent and 1-128 patterns",
            ));
        }
        for pattern in patterns {
            if pattern.trim().is_empty()
                || pattern.len() > 256
                || pattern.chars().any(char::is_control)
            {
                return Err(invalid("Invalid title exclusion"));
            }
            self.excluded_titles.insert(pattern.to_lowercase());
        }
        Ok(self)
    }

    fn excludes_title(&self, title: &str) -> bool {
        if self.excluded_titles.is_empty() {
            return false;
        }
        let text = title.to_lowercase();
        text.trim().is_empty()
            || self
                .excluded_titles
                .iter()
                .any(|pattern| text.contains(pattern.as_str()))
    }

    fn needs_idle(&self) -> bool {
        self.afk || self.activity
    }

    fn allowed_app(&self, basename: &str) -> Option<String> {
        if !self.window {
            return None;
        }
        let label = app_label(basename)?;
        (self.allowed_apps.contains(&label) && !self.excluded_apps.contains(&label))
            .then_some(label)
    }

    fn buckets(&self) -> impl Iterator<Item = (&'static str, &'static str, &'static str)> {
        [
            (self.afk, AFK_BUCKET, "aw-watcher-afk", "afkstatus"),
            (
                self.window,
                WINDOW_BUCKET,
                "aw-watcher-window",
                "currentwindow",
            ),
            (
                self.activity,
                ACTIVITY_BUCKET,
                "aw-watcher-activity",
                "activity",
            ),
        ]
        .into_iter()
        .filter_map(|(enabled, bucket, client, kind)| enabled.then_some((bucket, client, kind)))
    }

    fn permits_event(&self, bucket: &str, event: &Event) -> bool {
        if event.id.is_some()
            || event.duration <= chrono::Duration::zero()
            || event.duration > chrono::Duration::seconds(60)
        {
            return false;
        }
        let data = &event.data;
        match bucket {
            AFK_BUCKET if self.afk => {
                data.len() == 1
                    && matches!(
                        data.get("status").and_then(|v| v.as_str()),
                        Some("afk" | "not-afk")
                    )
            }
            ACTIVITY_BUCKET if self.activity => {
                data.len() == 1 && data.get("active").and_then(|v| v.as_bool()).is_some()
            }
            WINDOW_BUCKET if self.window => {
                data.len() == 2
                    && data.get("app").and_then(|v| v.as_str()).is_some_and(|app| {
                        self.allowed_app(app).as_deref() == Some(app)
                            && data
                                .get("title")
                                .and_then(|v| v.as_str())
                                .is_some_and(|title| permitted_title(app, title))
                    })
            }
            _ => false,
        }
    }

    fn permits_pending(&self, bucket: &str, body: &[u8]) -> bool {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Payload {
            request_id: String,
            events: Vec<Event>,
        }
        serde_json::from_slice::<Payload>(body).is_ok_and(|payload| {
            // Интерактивный агент генерирует только случайные 128-битные ID.
            // Произвольные пользовательские метки из CLI не пересылаются из трея.
            payload.request_id.len() == 32
                && payload
                    .request_id
                    .bytes()
                    .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
                && !payload.events.is_empty()
                && payload
                    .events
                    .iter()
                    .all(|event| self.permits_event(bucket, event))
        })
    }

    fn append_idle_intervals(
        &self,
        events: &mut Vec<(&'static str, Event)>,
        start: DateTime<Utc>,
        duration: chrono::Duration,
        initial_idle_ms: u64,
    ) {
        // При непрерывном OS idle-clock порог однозначно задаёт границу AFK.
        let remaining = self.threshold_ms.saturating_sub(initial_idle_ms);
        let active = duration.min(chrono::Duration::milliseconds(remaining as i64));
        for (afk, timestamp, span) in [
            (false, start, active),
            (true, start + active, duration - active),
        ] {
            if span <= chrono::Duration::zero() {
                continue;
            }
            if self.afk {
                let event = Event::new(
                    timestamp,
                    span,
                    Map::from_iter([("status".into(), json!(if afk { "afk" } else { "not-afk" }))]),
                );
                if self.permits_event(AFK_BUCKET, &event) {
                    events.push((AFK_BUCKET, event));
                }
            }
        }
    }
}

struct Sample {
    wall: DateTime<Utc>,
    tick_ms: u64,
    awake_ms: u64,
    idle_ms: Option<u64>,
    app: Option<String>,
    study_category: Option<&'static str>,
}

#[derive(Default)]
struct Planner {
    previous: Option<Sample>,
}

impl Planner {
    fn reset(&mut self) {
        self.previous = None;
    }

    fn observe(&mut self, policy: &Policy, sample: Sample) -> Vec<(&'static str, Event)> {
        let previous = self.previous.take();
        let mut events = Vec::new();
        if let Some(previous) = previous.as_ref() {
            let wall = sample.wall.signed_duration_since(previous.wall);
            let tick = sample.tick_ms.checked_sub(previous.tick_ms);
            let awake = sample.awake_ms.checked_sub(previous.awake_ms);
            // Не интерполируем интервалы через сон, остановку процесса, смену
            // системных часов или задержку доставки. Граница — новая выборка.
            let max_gap = policy.period.as_millis() as u64 * 2;
            if let (Ok(wall_ms), Some(tick_ms), Some(awake_ms)) =
                (u64::try_from(wall.num_milliseconds()), tick, awake)
            {
                if wall_ms > 0
                    && tick_ms > 0
                    && tick_ms <= max_gap
                    && wall_ms.abs_diff(tick_ms) <= 500
                    && awake_ms.abs_diff(tick_ms) <= 100
                {
                    if let (Some(old_idle), Some(new_idle)) = (previous.idle_ms, sample.idle_ms) {
                        let unchanged = old_idle.checked_add(tick_ms) == Some(new_idle);
                        // Один бит на интервал. Время конкретного ввода, его тип и
                        // последовательность в событие не попадают.
                        if policy.activity && (unchanged || new_idle <= tick_ms) {
                            let event = Event::new(
                                previous.wall,
                                wall,
                                Map::from_iter([("active".into(), json!(!unchanged))]),
                            );
                            if policy.permits_event(ACTIVITY_BUCKET, &event) {
                                events.push((ACTIVITY_BUCKET, event));
                            }
                        }
                        if unchanged {
                            policy.append_idle_intervals(
                                &mut events,
                                previous.wall,
                                wall,
                                old_idle,
                            );
                        } else if new_idle <= tick_ms {
                            if old_idle
                                .checked_add(tick_ms)
                                .is_some_and(|age| age <= policy.threshold_ms)
                                && new_idle < policy.threshold_ms
                            {
                                // Даже без нового сигнала весь интервал был бы активным.
                                policy.append_idle_intervals(&mut events, previous.wall, wall, 0);
                            } else {
                                // Известна лишь граница последней OS-активности; более раннюю часть не выдумываем.
                                let tail =
                                    wall.min(chrono::Duration::milliseconds(new_idle as i64));
                                policy.append_idle_intervals(
                                    &mut events,
                                    sample.wall - tail,
                                    tail,
                                    0,
                                );
                            }
                        }
                    }
                    if let Some(app) = sample.app.as_deref().filter(|app| {
                        previous.app.as_deref() == Some(*app)
                            && previous.study_category == sample.study_category
                    }) {
                        if let Some(label) = policy.allowed_app(app) {
                            let event = Event::new(
                                previous.wall,
                                wall,
                                Map::from_iter([
                                    ("app".into(), json!(label)),
                                    ("title".into(), json!(sample.study_category.unwrap_or(""))),
                                ]),
                            );
                            if policy.permits_event(WINDOW_BUCKET, &event) {
                                events.push((WINDOW_BUCKET, event));
                            }
                        }
                    }
                }
            }
        }
        self.previous = Some(sample);
        events
    }
}

/// Вне Windows штатный агент сообщает unsupported. Linux-сборщики остаются в awatcher.
pub fn run(
    queue_dir: &Path,
    port: u16,
    initialize_for_profile: Option<&str>,
    policy: Policy,
    resume_pending: bool,
    api_key: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(windows)]
    {
        windows::run(
            queue_dir,
            port,
            initialize_for_profile,
            policy,
            resume_pending,
            api_key,
        )
    }
    #[cfg(not(windows))]
    {
        let _ = (
            queue_dir,
            port,
            initialize_for_profile,
            policy,
            resume_pending,
            api_key,
        );
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Native interactive agent is supported only on Windows",
        )
        .into())
    }
}

/// Запускает только sibling Engine с общим именованным профилем.
pub fn launch(
    profile: &str,
    port: u16,
    policy: Policy,
    resume_pending: bool,
    api_key: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(windows)]
    {
        windows::launch(profile, port, policy, resume_pending, api_key)
    }
    #[cfg(not(windows))]
    {
        let _ = (profile, port, policy, resume_pending, api_key);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Managed interactive agent is supported only on Windows",
        )
        .into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> Policy {
        Policy::new(
            true,
            true,
            true,
            vec!["editor.exe".into(), "private.exe".into()],
            vec!["private.exe".into()],
            15,
            5,
        )
        .unwrap()
    }

    fn sample(tick_ms: u64, idle_ms: u64, app: &str) -> Sample {
        Sample {
            wall: DateTime::from_timestamp_millis(1_700_000_000_000 + tick_ms as i64).unwrap(),
            tick_ms,
            awake_ms: tick_ms,
            idle_ms: Some(idle_ms),
            app: Some(app.into()),
            study_category: None,
        }
    }

    #[test]
    fn consent_and_privacy_fail_closed() {
        assert!(Policy::new(false, false, false, vec![], vec![], 15, 5).is_err());
        assert!(Policy::new(false, true, false, vec![], vec![], 15, 5).is_err());
        assert_eq!(
            policy().allowed_app("EDITOR.EXE").as_deref(),
            Some("editor.exe")
        );
        assert!(policy().allowed_app("private.exe").is_none());
        assert!(policy().allowed_app("C:\\private\\editor.exe").is_none());
        assert!(policy().allowed_app("unknown.exe").is_none());
    }

    #[test]
    fn threshold_discontinuity_and_redaction() {
        let policy = policy();
        let mut planner = Planner::default();
        assert!(planner
            .observe(&policy, sample(0, 14999, "editor.exe"))
            .is_empty());
        let transition = planner.observe(&policy, sample(5000, 15000, "editor.exe"));
        assert_eq!(transition.len(), 1);
        assert_eq!(transition[0].0, WINDOW_BUCKET);
        assert_eq!(transition[0].1.data["title"], json!(""));
        let steady = planner.observe(&policy, sample(10000, 20000, "editor.exe"));
        assert_eq!(steady.len(), 3);
        assert_eq!(steady[1].1.data["status"], json!("afk"));
        assert!(planner
            .observe(&policy, sample(60000, 70000, "editor.exe"))
            .is_empty());
        planner.reset();
        assert!(planner
            .observe(&policy, sample(65000, 0, "private.exe"))
            .is_empty());
    }

    #[test]
    fn title_exclusions_are_local_and_require_window_consent() {
        let afk = Policy::new(true, false, false, vec![], vec![], 180, 5).unwrap();
        assert!(afk.with_title_exclusions(vec!["private".into()]).is_err());
        assert!(policy().with_title_exclusions(vec![" ".into()]).is_err());
        let filtered = policy()
            .with_title_exclusions(vec!["Личное".into()])
            .unwrap();
        assert!(filtered.excludes_title("ЛИЧНОЕ — редактор"));
        assert!(filtered.excludes_title(""));
        assert!(!filtered.excludes_title("Документ"));
        let mut planner = Planner::default();
        planner.observe(&filtered, sample(0, 0, "editor.exe"));
        let mut excluded = sample(5000, 0, "editor.exe");
        excluded.app = None;
        let before = planner.observe(&filtered, excluded);
        let after = planner.observe(&filtered, sample(10000, 0, "editor.exe"));
        assert!(before
            .iter()
            .chain(&after)
            .all(|(bucket, _)| *bucket != WINDOW_BUCKET));
    }

    #[test]
    fn activity_counts_intervals_with_input_independently_of_afk() {
        let policy = Policy::new(false, false, true, vec![], vec![], 180, 5).unwrap();
        let mut planner = Planner::default();
        planner.observe(&policy, sample(0, 0, "private.exe"));
        for (tick, age, active) in [(5000, 5000, false), (10000, 50, true)] {
            let events = planner.observe(&policy, sample(tick, age, "private.exe"));
            assert_eq!(events.len(), 1);
            assert_eq!(events[0].0, ACTIVITY_BUCKET);
            assert_eq!(
                events[0].1.data,
                Map::from_iter([("active".into(), json!(active))])
            );
            assert_eq!(events[0].1.duration.num_seconds(), 5);
        }
        assert!(planner
            .observe(&policy, sample(15000, 9000, "private.exe"))
            .is_empty());
    }

    #[test]
    fn pending_policy_rejects_sensitive_or_disabled_fields() {
        let policy = policy();
        let mut planner = Planner::default();
        planner.observe(&policy, sample(0, 0, "editor.exe"));
        let mut events = planner.observe(&policy, sample(5000, 5000, "editor.exe"));
        let (bucket, mut event) = events.pop().unwrap();
        assert!(policy.permits_event(bucket, &event));
        let pending = |id: &str, event: &Event| {
            serde_json::to_vec(&json!({"request_id": id, "events": [event]})).unwrap()
        };
        let id = "0123456789abcdef0123456789abcdef";
        assert!(policy.permits_pending(bucket, &pending(id, &event)));
        assert!(!policy.permits_pending(bucket, &pending("user-label", &event)));
        event.data.insert("url".into(), json!("synthetic"));
        assert!(!policy.permits_event(bucket, &event));
        assert!(!policy.permits_pending(bucket, &pending(id, &event)));
    }

    #[test]
    fn splits_known_threshold_and_rejects_sleep_gap() {
        let policy = policy();
        let mut planner = Planner::default();
        planner.observe(&policy, sample(0, 14000, "editor.exe"));
        let crossing = planner.observe(&policy, sample(5000, 19000, "editor.exe"));
        let afk: Vec<_> = crossing
            .iter()
            .filter(|(bucket, _)| *bucket == AFK_BUCKET)
            .collect();
        assert_eq!(afk.len(), 2);
        assert_eq!(afk[0].1.data["status"], json!("not-afk"));
        assert_eq!(afk[0].1.duration.num_milliseconds(), 1000);
        assert_eq!(afk[1].1.data["status"], json!("afk"));
        assert_eq!(afk[1].1.duration.num_milliseconds(), 4000);
        let mut slept = sample(10000, 24000, "editor.exe");
        slept.awake_ms = 5100;
        assert!(planner.observe(&policy, slept).is_empty());
    }
}
