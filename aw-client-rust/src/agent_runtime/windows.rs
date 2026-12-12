//! Windows: только интерактивный локальный сеанс и документированные агрегированные API.

use super::{Planner, Policy, Sample};
use crate::agent_queue::{AgentQueue, QueueError};
use crate::native::{NativeClient, NativeError, PreparedWrite};
use crate::single_instance::SingleInstance;
use chrono::Utc;
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::ffi::c_void;
use std::io;
use std::mem::{size_of, zeroed};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

mod managed;
mod startup;
use managed::ManagedEngine;

pub(super) fn validate_lock_path(path: &Path) -> io::Result<()> {
    managed::validate_lock_path(path)
}

type Handle = *mut c_void;
type Hwnd = Handle;

#[repr(C)]
struct LastInputInfo {
    size: u32,
    time: u32,
}

#[repr(C)]
struct Point {
    x: i32,
    y: i32,
}

#[repr(C)]
struct Message {
    hwnd: Hwnd,
    message: u32,
    wparam: usize,
    lparam: isize,
    time: u32,
    point: Point,
    private: u32,
}

#[repr(C)]
struct WindowClass {
    style: u32,
    proc: Option<unsafe extern "system" fn(Hwnd, u32, usize, isize) -> isize>,
    class_extra: i32,
    window_extra: i32,
    instance: Handle,
    icon: Handle,
    cursor: Handle,
    background: Handle,
    menu_name: *const u16,
    class_name: *const u16,
}

#[repr(C)]
struct NotifyIcon {
    size: u32,
    hwnd: Hwnd,
    id: u32,
    flags: u32,
    callback: u32,
    icon: Handle,
    tip: [u16; 128],
    state: u32,
    state_mask: u32,
    info: [u16; 256],
    timeout_or_version: u32,
    info_title: [u16; 64],
    info_flags: u32,
    guid: [u32; 4],
    balloon_icon: Handle,
}

#[link(name = "kernel32")]
extern "system" {
    fn GetTickCount64() -> u64;
    fn QueryUnbiasedInterruptTime(time: *mut u64) -> i32;
    fn GetCurrentProcessId() -> u32;
    fn ProcessIdToSessionId(pid: u32, session: *mut u32) -> i32;
    fn WTSGetActiveConsoleSessionId() -> u32;
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> Handle;
    fn QueryFullProcessImageNameW(
        process: Handle,
        flags: u32,
        name: *mut u16,
        len: *mut u32,
    ) -> i32;
    fn CloseHandle(handle: Handle) -> i32;
    fn GetModuleHandleW(name: *const u16) -> Handle;
    fn GetStdHandle(kind: u32) -> Handle;
    fn GetConsoleMode(handle: Handle, mode: *mut u32) -> i32;
    fn SetConsoleCtrlHandler(
        handler: Option<unsafe extern "system" fn(u32) -> i32>,
        add: i32,
    ) -> i32;
}

#[link(name = "user32")]
extern "system" {
    fn GetLastInputInfo(info: *mut LastInputInfo) -> i32;
    fn OpenInputDesktop(flags: u32, inherit: i32, access: u32) -> Handle;
    fn GetUserObjectInformationW(
        object: Handle,
        index: i32,
        data: *mut c_void,
        size: u32,
        needed: *mut u32,
    ) -> i32;
    fn CloseDesktop(desktop: Handle) -> i32;
    fn GetForegroundWindow() -> Hwnd;
    fn GetWindowTextW(window: Hwnd, text: *mut u16, count: i32) -> i32;
    fn GetWindowThreadProcessId(hwnd: Hwnd, pid: *mut u32) -> u32;
    fn RegisterClassW(class: *const WindowClass) -> u16;
    fn CreateWindowExW(
        ex_style: u32,
        class: *const u16,
        name: *const u16,
        style: u32,
        x: i32,
        y: i32,
        width: i32,
        height: i32,
        parent: Hwnd,
        menu: Handle,
        instance: Handle,
        param: *mut c_void,
    ) -> Hwnd;
    fn DefWindowProcW(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> isize;
    fn DestroyWindow(hwnd: Hwnd) -> i32;
    fn IsWindow(hwnd: Hwnd) -> i32;
    fn GetMessageW(message: *mut Message, hwnd: Hwnd, min: u32, max: u32) -> i32;
    fn TranslateMessage(message: *const Message) -> i32;
    fn DispatchMessageW(message: *const Message) -> isize;
    fn PostQuitMessage(code: i32);
    fn PostMessageW(hwnd: Hwnd, message: u32, wparam: usize, lparam: isize) -> i32;
    fn SetTimer(hwnd: Hwnd, id: usize, period: u32, callback: *const c_void) -> usize;
    fn KillTimer(hwnd: Hwnd, id: usize) -> i32;
    fn LoadIconW(instance: Handle, name: *const u16) -> Handle;
    fn RegisterWindowMessageW(name: *const u16) -> u32;
    fn CreatePopupMenu() -> Handle;
    fn AppendMenuW(menu: Handle, flags: u32, id: usize, text: *const u16) -> i32;
    fn DestroyMenu(menu: Handle) -> i32;
    fn GetCursorPos(point: *mut Point) -> i32;
    fn SetForegroundWindow(hwnd: Hwnd) -> i32;
    fn TrackPopupMenu(
        menu: Handle,
        flags: u32,
        x: i32,
        y: i32,
        reserved: i32,
        hwnd: Hwnd,
        rect: *const c_void,
    ) -> i32;
    fn MessageBoxW(hwnd: Hwnd, text: *const u16, caption: *const u16, flags: u32) -> i32;
}

#[link(name = "shell32")]
extern "system" {
    fn Shell_NotifyIconW(message: u32, data: *mut NotifyIcon) -> i32;
    fn ShellExecuteW(
        hwnd: Hwnd,
        operation: *const u16,
        file: *const u16,
        parameters: *const u16,
        directory: *const u16,
        show: i32,
    ) -> Handle;
}

#[link(name = "wtsapi32")]
extern "system" {
    fn WTSRegisterSessionNotification(hwnd: Hwnd, flags: u32) -> i32;
    fn WTSUnRegisterSessionNotification(hwnd: Hwnd) -> i32;
}

#[link(name = "bcrypt")]
extern "system" {
    fn BCryptGenRandom(algorithm: Handle, buffer: *mut u8, size: u32, flags: u32) -> i32;
}

const TRAY_MESSAGE: u32 = 0x8001;
const WM_TIMER: u32 = 0x0113;
const WM_CLOSE: u32 = 0x0010;
const WM_DESTROY: u32 = 0x0002;
const WM_QUERYENDSESSION: u32 = 0x0011;
const WM_ENDSESSION: u32 = 0x0016;
const WM_POWERBROADCAST: u32 = 0x0218;
const WM_WTSSESSION_CHANGE: u32 = 0x02b1;
const NIM_ADD: u32 = 0;
const NIM_MODIFY: u32 = 1;
const NIM_DELETE: u32 = 2;
static CONSOLE_STOP: AtomicBool = AtomicBool::new(false);
static WORKER_DONE: AtomicBool = AtomicBool::new(false);

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn unavailable(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, message)
}

fn interactive_console() -> bool {
    let mut mode = 0;
    // STD_INPUT_HANDLE. Не запускаем сбор из службы, скрытого процесса или pipe.
    unsafe { GetConsoleMode(GetStdHandle((-10_i32) as u32), &mut mode) != 0 }
}

fn current_local_session() -> Option<u32> {
    let mut session = 0;
    unsafe {
        if ProcessIdToSessionId(GetCurrentProcessId(), &mut session) == 0
            || session == 0
            || WTSGetActiveConsoleSessionId() != session
        {
            return None;
        }
        // На secure desktop/экране блокировки доступ запрещён либо имя иное.
        // Не меняем desktop, привилегии или разрешения.
        let desktop = OpenInputDesktop(0, 0, 0x0001);
        if desktop.is_null() {
            return None;
        }
        let mut name = [0_u16; 64];
        let mut needed = 0;
        let ok = GetUserObjectInformationW(
            desktop,
            2,
            name.as_mut_ptr().cast(),
            size_of::<[u16; 64]>() as u32,
            &mut needed,
        );
        CloseDesktop(desktop);
        if ok == 0 || needed < 2 || needed as usize > size_of::<[u16; 64]>() {
            return None;
        }
        let end = name.iter().position(|&ch| ch == 0)?;
        let name = String::from_utf16(&name[..end]).ok()?;
        name.eq_ignore_ascii_case("Default").then_some(session)
    }
}

fn awake_clock_ms() -> io::Result<u64> {
    let mut time = 0;
    if unsafe { QueryUnbiasedInterruptTime(&mut time) } == 0 {
        return Err(unavailable("Windows awake clock unavailable"));
    }
    Ok(time / 10_000)
}

#[derive(Default)]
struct IdleClock {
    previous: Option<(u32, u64, Option<u64>)>,
}

impl IdleClock {
    fn observe(&mut self, input: u32, tick: u64) -> Option<u64> {
        let modulo_age = u64::from((tick as u32).wrapping_sub(input));
        let age = match self.previous {
            Some((old_input, old_tick, old_age)) if old_input == input => old_age.and_then(|age| {
                tick.checked_sub(old_tick)
                    .and_then(|delta| age.checked_add(delta))
            }),
            // После wrap первый timestamp неоднозначен до нового OS-сигнала.
            None if tick >= (1_u64 << 32) => None,
            // Изменившаяся метка, которая предшествует прошлой выборке,
            // не доказывает простой (например, после сбоя системного таймера).
            Some((_, old_tick, _))
                if tick
                    .checked_sub(old_tick)
                    .is_none_or(|delta| modulo_age > delta) =>
            {
                None
            }
            _ if modulo_age > tick => None,
            _ => Some(modulo_age),
        };
        self.previous = Some((input, tick, age));
        age
    }

    fn read(&mut self) -> io::Result<(u64, Option<u64>)> {
        let mut info = LastInputInfo {
            size: size_of::<LastInputInfo>() as u32,
            time: 0,
        };
        if unsafe { GetLastInputInfo(&mut info) } == 0 {
            return Err(unavailable("Windows aggregate idle API unavailable"));
        }
        let tick = unsafe { GetTickCount64() };
        Ok((tick, self.observe(info.time, tick)))
    }
}

fn foreground_label(
    policy: &Policy,
    session: u32,
    permitted: impl Fn() -> bool,
) -> Result<Option<(String, Option<&'static str>)>, ()> {
    unsafe {
        let window = GetForegroundWindow();
        if window.is_null() {
            return Ok(None);
        }
        let mut pid = 0;
        let mut owner_session = 0;
        if GetWindowThreadProcessId(window, &mut pid) == 0
            || pid == 0
            || ProcessIdToSessionId(pid, &mut owner_session) == 0
            || owner_session != session
        {
            return Err(());
        }
        // Только basename текущего приложения в своём сеансе. Никаких прав чтения памяти.
        let process = OpenProcess(0x1000, 0, pid);
        if process.is_null() {
            return Err(());
        }
        let mut name = [0_u16; 1024];
        let mut length = name.len() as u32;
        let ok = QueryFullProcessImageNameW(process, 0, name.as_mut_ptr(), &mut length);
        let mut current_pid = 0;
        let same_owner =
            GetWindowThreadProcessId(window, &mut current_pid) != 0 && current_pid == pid;
        CloseHandle(process);
        if ok == 0
            || length == 0
            || length as usize >= name.len()
            || !same_owner
            || GetForegroundWindow() != window
        {
            return Err(());
        }
        let path = String::from_utf16(&name[..length as usize]).map_err(|_| ())?;
        let basename = Path::new(&path)
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or(())?;
        let Some(app) = policy.allowed_app(basename) else {
            return Ok(None);
        };
        let classify = super::research_edition() && super::research::browser(&app);
        let filter = !policy.excluded_titles.is_empty();
        let category = if classify || filter {
            // Только после согласия, проверки сеанса и разрешённого приложения.
            // Сырой текст остаётся в этом блоке и не попадает в очередь и логи.
            if !permitted() || current_local_session() != Some(session) {
                return Err(());
            }
            let mut buffer = [0u16; 2048];
            let count = GetWindowTextW(window, buffer.as_mut_ptr(), buffer.len() as i32);
            if GetForegroundWindow() != window
                || GetWindowThreadProcessId(window, &mut current_pid) == 0
                || current_pid != pid
            {
                return Err(());
            }
            if count <= 0 || count as usize >= buffer.len() - 1 {
                if filter {
                    return Err(());
                }
                Some("excluded")
            } else {
                let title = String::from_utf16(&buffer[..count as usize]).map_err(|_| ())?;
                if policy.excludes_title(&title) {
                    return Ok(None);
                }
                if classify {
                    super::research::study_label(&app, &title)
                } else {
                    None
                }
            }
        } else {
            None
        };
        Ok(Some((app, category)))
    }
}

fn request_id() -> io::Result<String> {
    let mut random = [0_u8; 16];
    if unsafe { BCryptGenRandom(null_mut(), random.as_mut_ptr(), random.len() as u32, 2) } != 0 {
        return Err(io::Error::other("Request identity generation failed"));
    }
    Ok(random.iter().map(|byte| format!("{byte:02x}")).collect())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Status {
    Paused,
    PausedInFlight,
    Waiting,
    Running,
    Degraded,
    QueueBlocked,
    Unavailable,
    Stopped,
    ShutdownDelayed,
    EngineStopped,
    EngineChanging,
}

impl Status {
    fn text(self) -> &'static str {
        match self {
            Self::Paused => "ActivityWatch: paused",
            Self::PausedInFlight => "ActivityWatch: paused; finishing previously approved request",
            Self::Waiting => "ActivityWatch: verifying local engine",
            Self::Running => "ActivityWatch: local collection active",
            Self::Degraded => "ActivityWatch: degraded; pending data retained",
            Self::QueueBlocked => "ActivityWatch: queue full. Restart with the original collectors and approve pending delivery.",
            Self::Unavailable => "ActivityWatch: unavailable; paused",
            Self::Stopped => "ActivityWatch: stopping",
            Self::EngineStopped => "ActivityWatch: Engine stopped; collection paused",
            Self::EngineChanging => "ActivityWatch: changing Engine state; collection paused",
            Self::ShutdownDelayed => {
                "ActivityWatch: waiting for Engine shutdown; collection stopped"
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EngineAction {
    Start,
    Stop,
    Restart,
}

#[derive(Clone)]
struct State {
    generation: u64,
    active: bool,
    stopped: bool,
    finished: bool,
    engine_available: bool,
    engine_action: Option<EngineAction>,
    engine_stopped: bool,
    web_request: Option<&'static str>,
    web_error: bool,
    profile_id: Option<String>,
    pending_batches: Option<u64>,
    delivery_in_flight: bool,
    status: Status,
}

struct Control {
    state: Mutex<State>,
    changed: Condvar,
}

impl Control {
    fn new() -> Self {
        Self {
            state: Mutex::new(State {
                generation: 0,
                active: false,
                stopped: false,
                finished: false,
                engine_available: true,
                engine_action: None,
                engine_stopped: false,
                web_request: None,
                web_error: false,
                profile_id: None,
                pending_batches: None,
                delivery_in_flight: false,
                status: Status::Paused,
            }),
            changed: Condvar::new(),
        }
    }

    fn managed() -> Self {
        let control = Self::new();
        control.engine_available(false);
        control
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|poisoned| {
            let mut state = poisoned.into_inner();
            state.active = false;
            state.stopped = true;
            state.status = Status::Stopped;
            state
        })
    }

    fn snapshot(&self) -> State {
        self.lock().clone()
    }

    fn queue_ready(&self, profile_id: &str, pending_batches: u64) {
        let mut state = self.lock();
        state.profile_id = Some(profile_id.to_owned());
        state.pending_batches = Some(pending_batches);
        self.changed.notify_all();
    }

    fn pending(&self, pending_batches: Option<u64>) {
        let mut state = self.lock();
        state.pending_batches = pending_batches;
        self.changed.notify_all();
    }

    fn begin_delivery(&self, generation: u64) -> bool {
        let mut state = self.lock();
        if CONSOLE_STOP.load(Ordering::Acquire)
            || state.stopped
            || !state.engine_available
            || !state.active
            || state.generation != generation
            || state.pending_batches.is_none()
            || state.delivery_in_flight
        {
            return false;
        }
        // Линеаризация разрешения отправки относительно Pause/Stop. Запрос,
        // уже допущенный сюда, может завершиться после отзыва согласия.
        state.delivery_in_flight = true;
        true
    }

    fn finish_delivery(&self, pending_batches: Option<u64>) {
        let mut state = self.lock();
        state.pending_batches = pending_batches;
        state.delivery_in_flight = false;
        if state.status == Status::PausedInFlight {
            state.status = Status::Paused;
        }
        self.changed.notify_all();
    }

    fn is_current(&self, generation: u64) -> bool {
        let state = self.snapshot();
        !CONSOLE_STOP.load(Ordering::Acquire)
            && !state.stopped
            && state.active
            && state.generation == generation
    }

    fn resume(&self, generation: u64, approved_pending: Option<u64>) {
        let mut state = self.lock();
        if !CONSOLE_STOP.load(Ordering::Acquire)
            && !state.stopped
            && state.engine_available
            && !state.active
            && state.generation == generation
            && state.profile_id.is_some()
            && !state.delivery_in_flight
            && state.pending_batches.is_some()
            && state.pending_batches == approved_pending
        {
            state.active = true;
            state.generation = state.generation.wrapping_add(1);
            state.status = Status::Waiting;
            eprintln!("{}", state.status.text());
            self.changed.notify_all();
        }
    }

    fn request_engine(&self, generation: u64, action: EngineAction) {
        let mut state = self.lock();
        let allowed = match action {
            EngineAction::Start => state.engine_stopped,
            EngineAction::Stop | EngineAction::Restart => state.engine_available,
        };
        if state.stopped
            || state.generation != generation
            || state.engine_action.is_some()
            || state.profile_id.is_none()
            || !allowed
        {
            return;
        }
        state.engine_action = Some(action);
        state.web_request = None;
        state.engine_stopped = false;
        state.engine_available = false;
        state.active = false;
        state.generation = state.generation.wrapping_add(1);
        state.status = Status::EngineChanging;
        self.changed.notify_all();
    }

    fn request_web(&self, generation: u64, route: &'static str) {
        let mut state = self.lock();
        if !state.stopped && state.engine_available && state.generation == generation {
            state.web_request = Some(route);
            self.changed.notify_all();
        }
    }

    fn engine_stopped(&self) {
        let mut state = self.lock();
        if !state.stopped {
            state.engine_stopped = true;
            state.engine_action = None;
            state.engine_available = false;
            state.active = false;
            state.generation = state.generation.wrapping_add(1);
            state.status = Status::EngineStopped;
            self.changed.notify_all();
        }
    }

    /// Любая смена состояния Engine отзывает согласие текущего поколения.
    fn engine_available(&self, available: bool) {
        let mut state = self.lock();
        if !state.stopped && state.engine_available != available {
            state.engine_available = available;
            state.web_request = None;
            state.engine_stopped = false;
            state.engine_action = None;
            state.active = false;
            state.generation = state.generation.wrapping_add(1);
            state.status = if available {
                Status::Paused
            } else {
                Status::Unavailable
            };
            self.changed.notify_all();
        }
    }

    fn pause(&self, generation: Option<u64>, status: Status) {
        let mut state = self.lock();
        if !state.stopped && generation.is_none_or(|value| value == state.generation) {
            state.active = false;
            state.generation = state.generation.wrapping_add(1);
            state.web_request = None;
            let status = if state.engine_stopped {
                Status::EngineStopped
            } else if status == Status::Paused && state.delivery_in_flight {
                Status::PausedInFlight
            } else {
                status
            };
            if state.status != status {
                state.status = status;
                eprintln!("{}", status.text());
            }
            self.changed.notify_all();
        }
    }

    fn status(&self, generation: u64, status: Status) {
        let mut state = self.lock();
        if !state.stopped
            && state.active
            && state.generation == generation
            && state.status != status
        {
            state.status = status;
            eprintln!("{}", status.text());
        }
    }

    fn stop(&self) {
        let mut state = self.lock();
        if !state.stopped {
            state.active = false;
            state.stopped = true;
            state.generation = state.generation.wrapping_add(1);
            state.status = Status::Stopped;
            self.changed.notify_all();
        }
    }

    fn shutdown_delayed(&self) {
        let mut state = self.lock();
        state.active = false;
        // При перезапуске таймаут не равен запросу выхода из трея.
        // Запуск нового Engine допустим только после подтверждения выхода старого.
        if state.engine_action.is_none() {
            state.stopped = true;
        }
        state.status = Status::ShutdownDelayed;
        self.changed.notify_all();
    }

    fn finish(&self) {
        let mut state = self.lock();
        state.active = false;
        state.stopped = true;
        state.finished = true;
        state.status = Status::Stopped;
        WORKER_DONE.store(true, Ordering::Release);
        self.changed.notify_all();
    }

    fn wait(&self, generation: u64, duration: Duration) {
        let state = self.lock();
        if !state.stopped && state.generation == generation && state.web_request.is_none() {
            let _result = self.changed.wait_timeout(state, duration);
        }
    }
}

fn prepare_engine(
    client: &NativeClient,
    policy: &Policy,
    permitted: impl Fn() -> bool,
) -> Result<bool, NativeError> {
    if !permitted() {
        return Ok(false);
    }
    client.verify_durable()?;
    for (bucket, name, kind) in policy.buckets() {
        if !permitted() {
            return Ok(false);
        }
        client.create_bucket(bucket, name, kind, &serde_json::Map::new())?;
    }
    Ok(permitted())
}

fn retry(control: &Control, generation: u64, failures: &mut u32, retryable: bool) {
    *failures += 1;
    if !retryable || *failures >= 3 {
        eprintln!("Local delivery suspended; verify profile, queue and engine before resuming.");
        control.pause(Some(generation), Status::Unavailable);
    } else {
        control.status(generation, Status::Degraded);
        control.wait(generation, Duration::from_secs(1_u64 << (*failures - 1)));
    }
}

// Уведомляем tray также при неожиданном выходе worker.
struct WorkerStop(Arc<Control>);
impl Drop for WorkerStop {
    fn drop(&mut self) {
        self.0.stop();
    }
}

// Окончание worker означает также завершение владения Engine, если он managed.
struct WorkerFinished(Arc<Control>);
impl Drop for WorkerFinished {
    fn drop(&mut self) {
        self.0.finish();
    }
}

// shutdown возвращает ошибку и при уже подтверждённом ненулевом exit code.
// Только после освобождения child можно снова предложить Start в трее.
fn stop_owned_engine(engine: &mut ManagedEngine, control: &Control) -> io::Result<()> {
    if let Err(error) = engine.shutdown(|| control.shutdown_delayed()) {
        if engine.running() {
            return Err(error);
        }
        eprintln!("Engine exit: {error}");
    }
    Ok(())
}

fn worker(
    mut queue: AgentQueue,
    mut client: NativeClient,
    policy: Policy,
    control: Arc<Control>,
    mut managed: Option<&mut ManagedEngine>,
    port: u16,
) -> io::Result<()> {
    let _stop = WorkerStop(Arc::clone(&control));
    let mut generation = None;
    let mut ready = false;
    let mut failures = 0;
    let mut planner = Planner::default();
    let mut idle = IdleClock::default();
    loop {
        if control.snapshot().stopped || CONSOLE_STOP.load(Ordering::Acquire) {
            break;
        }
        if let Some(engine) = managed.as_mut() {
            let requested = control.snapshot();
            if let Some(action) = requested.engine_action {
                stop_owned_engine(engine, &control)?;
                let permitted = || {
                    let state = control.snapshot();
                    !state.stopped
                        && state.generation == requested.generation
                        && !CONSOLE_STOP.load(Ordering::Acquire)
                        && current_local_session().is_some()
                };
                if action == EngineAction::Stop || !permitted() {
                    control.engine_stopped();
                } else {
                    match engine.start(Some(queue.profile_id()), permitted) {
                        Ok((_, replacement)) => {
                            client = replacement;
                            control.engine_available(true);
                        }
                        Err(error) => {
                            eprintln!("Engine start failed: {error}");
                            stop_owned_engine(engine, &control)?;
                            control.engine_stopped();
                        }
                    }
                }
                continue;
            }
            if !engine.running() {
                control.wait(requested.generation, Duration::from_secs(1));
                continue;
            }
            if let Some(status) = engine.exit_status()? {
                control.engine_available(false);
                eprintln!("Managed Engine exited; collection paused.");
                let recovery = engine.restart(status, queue.profile_id(), || {
                    let state = control.snapshot();
                    !state.stopped
                        && state.engine_action.is_none()
                        && !CONSOLE_STOP.load(Ordering::Acquire)
                        && current_local_session().is_some()
                });
                match recovery {
                    Ok(replacement) => {
                        client = replacement;
                        control.engine_available(true);
                        eprintln!("Managed Engine recovered. New tray consent is required.");
                    }
                    Err(error) => {
                        eprintln!("Managed Engine recovery stopped: {error}");
                        stop_owned_engine(engine, &control)?;
                        control.engine_stopped();
                    }
                }
                continue;
            } else if !engine.endpoint_owned() {
                control.engine_available(false);
                // Между try_wait и снимком listener процесс мог завершиться.
                if engine.exit_status()?.is_none() {
                    eprintln!("Managed Engine listener ownership lost. Collection paused.");
                    stop_owned_engine(engine, &control)?;
                    control.engine_stopped();
                }
                continue;
            }
        }
        let state = control.snapshot();
        if let Some(route) = state.web_request {
            {
                let mut gate = control.lock();
                if gate.generation != state.generation || gate.web_request != Some(route) {
                    continue;
                }
                gate.web_request = None;
            }
            let session = current_local_session();
            if session.is_some() && client.verify_embedded_webui().is_ok() {
                let current = control.snapshot();
                if current.generation == state.generation
                    && current.engine_available
                    && !current.stopped
                    && !CONSOLE_STOP.load(Ordering::Acquire)
                    && current_local_session() == session
                    && open_target(&format!("http://127.0.0.1:{port}{route}"))
                {
                    continue;
                }
            }
            control.lock().web_error = true;
            continue;
        }
        if generation != Some(state.generation) {
            generation = Some(state.generation);
            planner.reset();
            idle = IdleClock::default();
            ready = false;
            failures = 0;
        }
        if !state.active {
            control.pending(queue.status().ok().map(|status| status.pending_batches));
            control.wait(state.generation, Duration::from_secs(1));
            continue;
        }
        let Some(session) = current_local_session() else {
            control.pause(Some(state.generation), Status::Unavailable);
            continue;
        };
        if !ready {
            match prepare_engine(&client, &policy, || {
                control.is_current(state.generation) && current_local_session() == Some(session)
            }) {
                Ok(true) => ready = true,
                Ok(false) => {
                    planner.reset();
                    if control.is_current(state.generation) {
                        control.pause(Some(state.generation), Status::Unavailable);
                    }
                    continue;
                }
                Err(error) => {
                    if control.is_current(state.generation) {
                        retry(&control, state.generation, &mut failures, error.retryable());
                    }
                    continue;
                }
            }
        }
        if !control.is_current(state.generation) || current_local_session() != Some(session) {
            planner.reset();
            continue;
        }
        let (tick_ms, idle_ms) = if policy.needs_idle() {
            match idle.read() {
                Ok(value) => value,
                Err(_) => {
                    control.pause(Some(state.generation), Status::Unavailable);
                    continue;
                }
            }
        } else {
            (unsafe { GetTickCount64() }, None)
        };
        let awake_ms = match awake_clock_ms() {
            Ok(value) => value,
            Err(_) => {
                control.pause(Some(state.generation), Status::Unavailable);
                continue;
            }
        };
        let app_result = if policy.window {
            foreground_label(&policy, session, || control.is_current(state.generation))
        } else {
            Ok(None)
        };
        let window_unavailable = app_result.is_err();
        let (app, study_category) = match app_result {
            Ok(Some((app, label))) => (Some(app), label),
            _ => (None, None),
        };
        let sample = Sample {
            wall: Utc::now(),
            tick_ms,
            awake_ms,
            idle_ms,
            app,
            study_category,
        };
        let mut batches = BTreeMap::<_, Vec<_>>::new();
        for (bucket, event) in planner.observe(&policy, sample) {
            batches.entry(bucket).or_default().push(event);
        }
        // При заполненной очереди после сбоя освобождаем место до новой
        // записи. Сразу после записи доставляем текущий интервал без задержки.
        let prepared = (|| -> Result<_, QueueError> {
            let mut writes = Vec::new();
            for (bucket, events) in batches {
                if !events
                    .iter()
                    .all(|event| policy.permits_event(bucket, event))
                {
                    return Err(QueueError::PolicyBlocked);
                }
                writes.push(PreparedWrite::events(bucket, &request_id()?, &events)?);
            }
            let drain = !writes.is_empty() && !queue.status()?.has_room_for(&writes);
            Ok((writes, drain))
        })();
        let (writes, drain) = match prepared {
            Ok(value) => value,
            Err(error) => {
                eprintln!("Collection paused: {error}");
                control.pause(Some(state.generation), Status::Unavailable);
                continue;
            }
        };
        for before_enqueue in [true, false] {
            if before_enqueue {
                if !drain {
                    continue;
                }
            } else {
                let enqueue_result = (|| -> Result<(), QueueError> {
                    // Повторно проверяем согласие после возможной доставки.
                    for batch in &writes {
                        let mut gate = control.lock();
                        if !gate.active
                            || gate.stopped
                            || gate.generation != state.generation
                            || CONSOLE_STOP.load(Ordering::Acquire)
                            || current_local_session() != Some(session)
                        {
                            return Ok(());
                        }
                        // До успешной сверки SQLite никакое новое согласие не может
                        // предположить, что очередь пуста.
                        gate.pending_batches = None;
                        queue.enqueue(batch)?;
                        gate.pending_batches = Some(queue.status()?.pending_batches);
                    }
                    Ok(())
                })();
                if let Err(error) = enqueue_result {
                    eprintln!("Collection paused: {error}");
                    control.pause(Some(state.generation), Status::Unavailable);
                    break;
                }
                if !control.is_current(state.generation) {
                    break;
                }
                if current_local_session() != Some(session) {
                    control.pause(Some(state.generation), Status::Unavailable);
                    break;
                }
            }
            // Только ограниченное число FIFO batches за итерацию; неизвестные или
            // исключённые предыдущей/новой политикой события остаются на диске.
            let enabled: Vec<_> = policy.buckets().map(|(bucket, _, _)| bucket).collect();
            // До enqueue достаточно освободить место для одного интервала.
            // Без новых записей число итераций ограничено размером очереди.
            let limit = if before_enqueue {
                state.pending_batches.unwrap_or(0)
            } else {
                8
            };
            for _ in 0..limit {
                if !control.is_current(state.generation) || current_local_session() != Some(session)
                {
                    break;
                }
                let result = queue.flush_selected(&client, Some(&enabled), |bucket, body| {
                    current_local_session() == Some(session)
                        && policy.permits_pending(bucket, body)
                        && control.begin_delivery(state.generation)
                });
                let pending = queue.status();
                control.finish_delivery(pending.as_ref().ok().map(|value| value.pending_batches));
                let capacity = pending
                    .as_ref()
                    .is_ok_and(|value| value.has_room_for(&writes));
                if let Err(error) = pending {
                    eprintln!("Queue status unavailable after delivery: {error}");
                    control.pause(Some(state.generation), Status::Unavailable);
                    break;
                }
                match result {
                    Ok(receipt) => {
                        failures = 0;
                        let status =
                            if (policy.needs_idle() && idle_ms.is_none()) || window_unavailable {
                                Status::Degraded
                            } else {
                                Status::Running
                            };
                        control.status(state.generation, status);
                        if receipt.is_none() || (before_enqueue && capacity) {
                            break;
                        }
                    }
                    Err(error) => {
                        ready = false;
                        planner.reset();
                        if control.is_current(state.generation) {
                            if current_local_session() != Some(session) {
                                control.pause(Some(state.generation), Status::Unavailable);
                            } else {
                                eprintln!("Local delivery: {error}");
                                let transient = matches!(&error, QueueError::Native(error) if error.retryable());
                                retry(&control, state.generation, &mut failures, transient);
                            }
                        }
                        break;
                    }
                }
            }
            if !control.is_current(state.generation) || !ready {
                break;
            }
            if before_enqueue
                && !queue
                    .status()
                    .is_ok_and(|value| value.has_room_for(&writes))
            {
                // Нельзя удалять или отправлять старые записи выключенных модулей.
                planner.reset();
                control.pause(Some(state.generation), Status::QueueBlocked);
                break;
            }
        }
        if let Some(engine) = managed.as_mut() {
            let deadline = Instant::now() + policy.period;
            loop {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero()
                    || control.snapshot().generation != state.generation
                    || control.snapshot().web_request.is_some()
                    || control.snapshot().stopped
                    || engine.exit_status()?.is_some()
                    || !engine.endpoint_owned()
                {
                    break;
                }
                control.wait(state.generation, remaining.min(Duration::from_secs(1)));
            }
        } else {
            control.wait(state.generation, policy.period);
        }
    }
    if let Ok(status) = queue.status() {
        eprintln!(
            "Agent stopped; retained batches={}, bytes={}",
            status.pending_batches, status.pending_bytes
        );
    }
    Ok(())
}

#[derive(Clone)]
struct Ui {
    control: Arc<Control>,
    profile_name: Option<String>,
    directories: Option<[PathBuf; 2]>,
    port: u16,
    policy_summary: String,
    title_filter: bool,
    filter_pages: Vec<String>,
    taskbar_created: u32,
}

thread_local! {
    static UI: RefCell<Option<Ui>> = const { RefCell::new(None) };
    static CONSENT_OPEN: Cell<bool> = const { Cell::new(false) };
    static MISSING_ICON: Cell<u8> = const { Cell::new(0) };
}

fn policy_filter_pages(policy: &Policy) -> Vec<String> {
    if !policy.window {
        return Vec::new();
    }
    let mut pages = Vec::new();
    let mut groups = vec![
        (
            "Effective application allowlist",
            policy
                .allowed_apps
                .difference(&policy.excluded_apps)
                .collect::<Vec<_>>(),
        ),
        (
            "Explicit application exclusions",
            policy.excluded_apps.iter().collect::<Vec<_>>(),
        ),
    ];
    if !policy.excluded_titles.is_empty() {
        groups.push((
            "Local title exclusions (case-insensitive substring)",
            policy.excluded_titles.iter().collect::<Vec<_>>(),
        ));
    }
    for (heading, labels) in groups {
        let mut page = format!("{heading}:\n");
        let mut count = 0;
        for label in labels {
            // Экранируем управляющие и невидимые символы, не обрезаем значения.
            let line = format!("\n{label:?}");
            if count > 0
                && (count >= 8 || page.encode_utf16().count() + line.encode_utf16().count() > 900)
            {
                pages.push(page);
                page = format!("{heading} (continued):\n");
                count = 0;
            }
            page.push_str(&line);
            count += 1;
        }
        if count == 0 {
            page.push_str("\n(none)");
        }
        pages.push(page);
    }
    pages
}

fn confirm(hwnd: Hwnd, caption: &str, message: &str) -> bool {
    unsafe {
        MessageBoxW(
            hwnd,
            wide(message).as_ptr(),
            wide(caption).as_ptr(),
            0x0004 | 0x0040 | 0x0100,
        ) == 6
    }
}

fn notice(hwnd: Hwnd, message: &str) {
    unsafe {
        MessageBoxW(
            hwnd,
            wide(message).as_ptr(),
            wide("ActivityWatch").as_ptr(),
            0x40,
        );
    }
}

fn open_target(target: &str) -> bool {
    let Ok(_apartment) = startup::Apartment::enter() else {
        return false;
    };
    unsafe {
        ShellExecuteW(
            null_mut(),
            wide("open").as_ptr(),
            wide(target).as_ptr(),
            null(),
            null(),
            1,
        ) as isize
            > 32
    }
}

fn open_directory(hwnd: Hwnd, directory: &Path) {
    let Some(path) = directory.to_str() else {
        return;
    };
    if !managed::existing_directory(directory) || !open_target(path) {
        notice(
            hwnd,
            &format!("This profile folder is unavailable or has not been created yet.\n\n{path}"),
        );
    }
}

fn consent_current(ui: &Ui, reviewed: &State, session: u32) -> bool {
    let state = ui.control.snapshot();
    !CONSOLE_STOP.load(Ordering::Acquire)
        && current_local_session() == Some(session)
        && !state.stopped
        && !state.active
        && state.engine_available
        && !state.delivery_in_flight
        && state.generation == reviewed.generation
        && state.profile_id == reviewed.profile_id
        && state.pending_batches.is_some()
        && state.pending_batches == reviewed.pending_batches
}

fn request_consent(hwnd: Hwnd, ui: &Ui, reviewed: &State) {
    if CONSENT_OPEN.with(|open| open.replace(true)) {
        return;
    }
    struct ReviewGuard;
    impl Drop for ReviewGuard {
        fn drop(&mut self) {
            CONSENT_OPEN.with(|open| open.set(false));
        }
    }
    let _guard = ReviewGuard;
    let (Some(session), Some(id), Some(pending)) = (
        current_local_session(),
        reviewed.profile_id.as_deref(),
        reviewed.pending_batches,
    ) else {
        return;
    };
    let profile = match &ui.profile_name {
        Some(name) => format!("Profile: {name}\nDurable profile ID: {id}"),
        None => format!("External Engine durable profile ID: {id}"),
    };
    for (index, page) in ui.filter_pages.iter().enumerate() {
        let message = format!("{profile}\n\n{page}\n\nAll applications outside the effective allowlist are excluded. Review page {}/{}. Continue?", index + 1, ui.filter_pages.len());
        if !consent_current(ui, reviewed, session)
            || !confirm(hwnd, "ActivityWatch — application policy", &message)
        {
            return;
        }
    }
    let privacy = if ui.title_filter && super::research_edition() {
        "Titles of allowlisted apps are read locally for exclusions and, for approved browsers, to derive a study category. Raw titles, URLs and clipboard data are never stored."
    } else if ui.title_filter {
        "Titles of allowlisted apps are read locally only to exclude matching windows. Unreadable or truncated titles are skipped. No titles, URLs or clipboard data are stored."
    } else if super::research_edition() {
        "Research Edition: if foreground collection is selected, approved browser window titles are read locally to derive a study category. Only the app name and category are retained. No raw titles, URLs or clipboard data are stored."
    } else {
        "Window titles, URLs, text and clipboard are not read."
    };
    let message = format!("{profile}\n\n{}\n\nEnable the selected local collection on this device?\n{privacy} No remote delivery. Pause or exit at any time. Already-authorized local writes or requests may finish after pause; new collection and delivery stop. Lock, session changes, sleep and Engine restart pause collection. Retained batches require separate approval.", ui.policy_summary);
    if !consent_current(ui, reviewed, session)
        || !confirm(hwnd, "ActivityWatch — collection consent", &message)
    {
        return;
    }
    if pending > 0 {
        let warning = if ui.title_filter {
            "\n\nTitle exclusions apply to new observations only. Earlier titles were not stored, so retained window events cannot be checked against these exclusions."
        } else {
            ""
        };
        let message = format!("{profile}\n\n{pending} retained local batch(es) are awaiting delivery. Separately allow replay to this local Engine after checking enabled modules and application filters?{warning}\n\nNo leaves collection paused and keeps the FIFO queue intact. No data will be deleted.");
        if !consent_current(ui, reviewed, session)
            || !confirm(hwnd, "ActivityWatch — retained data consent", &message)
        {
            return;
        }
    }
    if consent_current(ui, reviewed, session) {
        ui.control.resume(reviewed.generation, Some(pending));
    }
}

fn icon(hwnd: Hwnd, operation: u32, status: Status) -> bool {
    unsafe {
        let mut data: NotifyIcon = zeroed();
        data.size = size_of::<NotifyIcon>() as u32;
        data.hwnd = hwnd;
        data.id = 1;
        data.flags = 0x0001 | 0x0002 | 0x0004;
        data.callback = TRAY_MESSAGE;
        data.icon = LoadIconW(null_mut(), 32512_usize as *const u16);
        for (target, value) in data.tip.iter_mut().zip(status.text().encode_utf16()) {
            *target = value;
        }
        if operation != NIM_DELETE && data.icon.is_null() {
            return false;
        }
        Shell_NotifyIconW(operation, &mut data) != 0
    }
}

fn menu(hwnd: Hwnd, ui: &Ui) {
    let state = ui.control.snapshot();
    if state.stopped || CONSENT_OPEN.with(Cell::get) {
        return;
    }
    unsafe {
        let menu = CreatePopupMenu();
        if menu.is_null() {
            ui.control.pause(None, Status::Unavailable);
            return;
        }
        let action = if state.active {
            "Pause collection"
        } else if state.pending_batches.is_some_and(|count| count > 0) {
            "Review retained data and enable collection..."
        } else {
            "Enable selected local collection..."
        };
        let action_flags = if state.active
            || (state.engine_available
                && state.profile_id.is_some()
                && state.pending_batches.is_some()
                && !state.delivery_in_flight)
        {
            0
        } else {
            1
        };
        let add = |id, enabled, text: &str| {
            AppendMenuW(menu, if enabled { 0 } else { 1 }, id, wide(text).as_ptr()) != 0
        };
        let online = state.engine_available && state.profile_id.is_some();
        let mut ok = add(0, false, state.status.text())
            && add(3, online, "Open WebUI")
            && add(4, online, "Privacy settings...")
            && add(5, true, "Modules and queue status...")
            && add(1, action_flags == 0, action);
        if ui.profile_name.is_some() {
            ok = ok
                && add(6, state.engine_stopped, "Start Engine")
                && add(7, online, "Stop Engine and pause")
                && add(8, online, "Restart Engine and pause")
                && add(9, true, "Open agent configuration folder")
                && add(10, true, "Open agent logs folder")
                && add(11, true, "Start paused at Windows sign-in...");
        }
        ok = ok && add(2, true, "Exit ActivityWatch agent");
        if !ok {
            ui.control.pause(None, Status::Unavailable);
        }
        let mut point = Point { x: 0, y: 0 };
        let choice = if ok && GetCursorPos(&mut point) != 0 {
            SetForegroundWindow(hwnd);
            TrackPopupMenu(menu, 0x0100 | 0x0002, point.x, point.y, 0, hwnd, null())
        } else {
            0
        };
        DestroyMenu(menu);
        PostMessageW(hwnd, 0, 0, 0);
        if choice > 2 && (ui.control.snapshot().stopped || current_local_session().is_none()) {
            return;
        }
        match choice {
            1 if state.active => ui.control.pause(None, Status::Paused),
            1 if state.engine_available && current_local_session().is_some() => {
                request_consent(hwnd, ui, &state);
            }
            1 => ui.control.pause(None, Status::Unavailable),
            2 => {
                ui.control.stop();
            }
            3 => ui.control.request_web(state.generation, "/"),
            4 => ui
                .control
                .request_web(state.generation, "/settings/privacy"),
            5 => {
                let pending = state
                    .pending_batches
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "unknown".into());
                notice(hwnd, &format!("{}\nProfile: {}\nEngine: {} (127.0.0.1:{})\nPending batches: {pending}\n\n{}",
                    state.status.text(), ui.profile_name.as_deref().or(state.profile_id.as_deref()).unwrap_or("loading"),
                    if ui.profile_name.is_some() { "managed" } else { "external" }, ui.port, ui.policy_summary));
            }
            6..=8 if ui.profile_name.is_some() => {
                let action = match choice {
                    6 => EngineAction::Start,
                    7 => EngineAction::Stop,
                    _ => EngineAction::Restart,
                };
                ui.control.request_engine(state.generation, action);
            }
            9 | 10 => {
                if let Some(paths) = &ui.directories {
                    open_directory(hwnd, &paths[(choice - 9) as usize]);
                }
            }
            11 => startup::configure(hwnd, ui),
            _ => {}
        }
    }
}

fn refresh_icon(hwnd: Hwnd, ui: &Ui) {
    // Explorer может исчезнуть до TaskbarCreated. Ни одной новой выборки
    // после потери управления, даже если удаётся немедленно вернуть значок.
    if icon(hwnd, NIM_MODIFY, ui.control.snapshot().status) {
        MISSING_ICON.with(|count| count.set(0));
        return;
    }
    ui.control.pause(None, Status::Unavailable);
    if icon(hwnd, NIM_ADD, ui.control.snapshot().status) {
        MISSING_ICON.with(|count| count.set(0));
    } else {
        MISSING_ICON.with(|count| {
            count.set(count.get().saturating_add(1));
            if count.get() >= 10 {
                ui.control.stop();
            }
        });
    }
}

unsafe extern "system" fn window_proc(
    hwnd: Hwnd,
    message: u32,
    wparam: usize,
    lparam: isize,
) -> isize {
    let ui = UI.with(|value| value.borrow().clone());
    if let Some(ui) = ui {
        if message == ui.taskbar_created {
            ui.control.pause(None, Status::Paused);
            refresh_icon(hwnd, &ui);
            return 0;
        }
        match message {
            TRAY_MESSAGE if matches!(lparam as u32, 0x0202 | 0x0205) => {
                menu(hwnd, &ui);
                return 0;
            }
            WM_TIMER => {
                if CONSOLE_STOP.load(Ordering::Acquire) {
                    ui.control.stop();
                }
                let state = ui.control.snapshot();
                if state.finished {
                    DestroyWindow(hwnd);
                    return 0;
                }
                refresh_icon(hwnd, &ui);
                if state.web_error && !state.stopped && !CONSENT_OPEN.with(Cell::get) {
                    ui.control.lock().web_error = false;
                    notice(hwnd, "Cannot open the local WebUI. Check the Engine profile, embedded assets and default browser.");
                }
                return 0;
            }
            WM_WTSSESSION_CHANGE => {
                ui.control.pause(None, Status::Paused);
                return 0;
            }
            WM_POWERBROADCAST if matches!(wparam, 4 | 7 | 18) => {
                ui.control.pause(None, Status::Paused);
                return 1;
            }
            WM_QUERYENDSESSION => {
                // Завершение сеанса может быть отменено другим приложением.
                ui.control.pause(None, Status::Paused);
                return 1;
            }
            WM_ENDSESSION if wparam != 0 => {
                ui.control.stop();
                wait_for_worker();
                return 0;
            }
            WM_CLOSE => {
                ui.control.stop();
                return 0;
            }
            _ => {}
        }
    }
    if message == WM_DESTROY {
        icon(hwnd, NIM_DELETE, Status::Stopped);
        PostQuitMessage(0);
        return 0;
    }
    DefWindowProcW(hwnd, message, wparam, lparam)
}

unsafe extern "system" fn console_handler(kind: u32) -> i32 {
    if matches!(kind, 0 | 1 | 2 | 5 | 6) {
        CONSOLE_STOP.store(true, Ordering::Release);
        if matches!(kind, 2 | 5 | 6) {
            // После возврата системного обработчика закрытия консоли ОС
            // может немедленно завершить процесс.
            wait_for_worker();
        }
        1
    } else {
        0
    }
}

fn wait_for_worker() {
    let deadline = Instant::now() + Duration::from_secs(4);
    while !WORKER_DONE.load(Ordering::Acquire) && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(25));
    }
}

struct Tray {
    hwnd: Hwnd,
    subscribed: bool,
    added: bool,
    timer: bool,
    console_handler: bool,
}

impl Tray {
    fn new(
        control: Arc<Control>,
        policy: &Policy,
        port: u16,
        managed: Option<(&str, [PathBuf; 2])>,
    ) -> io::Result<Self> {
        let class_name = wide("ActivityWatchNativeAgent");
        unsafe {
            let instance = GetModuleHandleW(null());
            let class = WindowClass {
                style: 0,
                proc: Some(window_proc),
                class_extra: 0,
                window_extra: 0,
                instance,
                icon: null_mut(),
                cursor: null_mut(),
                background: null_mut(),
                menu_name: null(),
                class_name: class_name.as_ptr(),
            };
            if instance.is_null() || RegisterClassW(&class) == 0 {
                return Err(io::Error::last_os_error());
            }
            let hwnd = CreateWindowExW(
                0,
                class_name.as_ptr(),
                class_name.as_ptr(),
                0,
                0,
                0,
                0,
                0,
                null_mut(),
                null_mut(),
                instance,
                null_mut(),
            );
            if hwnd.is_null() {
                return Err(io::Error::last_os_error());
            }
            let mut tray = Self {
                hwnd,
                subscribed: false,
                added: false,
                timer: false,
                console_handler: false,
            };
            let taskbar_created = RegisterWindowMessageW(wide("TaskbarCreated").as_ptr());
            if taskbar_created == 0 {
                return Err(io::Error::last_os_error());
            }
            let policy_summary = format!("AFK status: {}\nForeground application (allowlisted basename only): {}\nAny input during each polling interval (yes/no): {}\nIdle threshold: {} seconds\nPolling period: {} seconds", policy.afk, policy.window, policy.activity, policy.threshold_ms / 1000, policy.period.as_secs());
            let filter_pages = policy_filter_pages(policy);
            UI.with(|value| {
                *value.borrow_mut() = Some(Ui {
                    control,
                    profile_name: managed.as_ref().map(|(name, _)| name.to_string()),
                    directories: managed.map(|(_, paths)| paths),
                    port,
                    policy_summary,
                    title_filter: !policy.excluded_titles.is_empty(),
                    filter_pages,
                    taskbar_created,
                })
            });
            if WTSRegisterSessionNotification(hwnd, 0) == 0 {
                return Err(unavailable("Session notifications unavailable"));
            }
            tray.subscribed = true;
            let status = UI
                .with(|value| {
                    value
                        .borrow()
                        .as_ref()
                        .map(|ui| ui.control.snapshot().status)
                })
                .unwrap_or(Status::Unavailable);
            if !icon(hwnd, NIM_ADD, status) {
                return Err(unavailable("Visible notification-area icon unavailable"));
            }
            tray.added = true;
            if SetTimer(hwnd, 1, 1000, null()) == 0 {
                return Err(io::Error::last_os_error());
            }
            tray.timer = true;
            CONSOLE_STOP.store(false, Ordering::Release);
            WORKER_DONE.store(false, Ordering::Release);
            if SetConsoleCtrlHandler(Some(console_handler), 1) == 0 {
                return Err(io::Error::last_os_error());
            }
            tray.console_handler = true;
            Ok(tray)
        }
    }

    fn run(&self) -> io::Result<()> {
        unsafe {
            let mut message: Message = zeroed();
            loop {
                match GetMessageW(&mut message, null_mut(), 0, 0) {
                    -1 => return Err(io::Error::last_os_error()),
                    0 => return Ok(()),
                    _ => {
                        TranslateMessage(&message);
                        DispatchMessageW(&message);
                    }
                }
            }
        }
    }
}

impl Drop for Tray {
    fn drop(&mut self) {
        unsafe {
            if self.console_handler {
                SetConsoleCtrlHandler(Some(console_handler), 0);
            }
            if self.timer {
                KillTimer(self.hwnd, 1);
            }
            if self.added {
                icon(self.hwnd, NIM_DELETE, Status::Stopped);
            }
            if self.subscribed {
                WTSUnRegisterSessionNotification(self.hwnd);
            }
            if IsWindow(self.hwnd) != 0 {
                DestroyWindow(self.hwnd);
            }
        }
        UI.with(|value| *value.borrow_mut() = None);
    }
}

pub(super) fn run(
    queue_dir: &Path,
    port: u16,
    initialize_for_profile: Option<&str>,
    policy: Policy,
    resume_pending: bool,
    api_key: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    if !interactive_console() || current_local_session().is_none() {
        return Err(
            unavailable("An interactive, unlocked local Windows console is required").into(),
        );
    }
    // Режим run подключается только к уже запущенному внешнему Engine.
    managed::validate_queue_directory(queue_dir)?;
    let profile_id = match initialize_for_profile {
        Some(expected) => expected.to_owned(),
        None => NativeClient::new(port)?.profile_identity()?,
    };
    let _instance = SingleInstance::for_agent_profile(&profile_id)?;
    let client = NativeClient::for_profile_with_api_key(port, &profile_id, api_key)?;
    client.verify_durable()?;
    managed::validate_queue_directory(queue_dir)?;
    let queue = if initialize_for_profile.is_some() {
        match AgentQueue::initialize(queue_dir, &profile_id) {
            Ok(queue) => queue,
            Err(QueueError::ExistingDirectory) => AgentQueue::open(queue_dir)?,
            Err(error) => return Err(error.into()),
        }
    } else {
        AgentQueue::open(queue_dir)?
    };
    managed::validate_queue_directory(queue_dir)?;
    if queue.profile_id() != profile_id {
        return Err(QueueError::ProfileMismatch.into());
    }
    let status = queue.status()?;
    if resume_pending {
        eprintln!("--resume-pending does not authorize replay; separate tray consent is required.");
    }
    let control = Arc::new(Control::new());
    control.queue_ready(queue.profile_id(), status.pending_batches);
    let tray = Tray::new(Arc::clone(&control), &policy, port, None)?;
    eprintln!("Agent is paused. Use the ActivityWatch notification-area icon to review and enable local collection. Ctrl+C or Exit stops the agent.");
    let worker_control = Arc::clone(&control);
    let handle = thread::Builder::new()
        .name("aw-agent-local-worker".into())
        .spawn(move || {
            let _finished = WorkerFinished(Arc::clone(&worker_control));
            worker(queue, client, policy, worker_control, None, port)
        })?;
    let result = tray.run();
    control.stop();
    let joined = handle.join();
    result?;
    joined.map_err(|_| io::Error::other("Local agent worker stopped unexpectedly"))??;
    Ok(())
}

pub(super) fn launch(
    profile: &str,
    port: u16,
    policy: Policy,
    resume_pending: bool,
    api_key: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    if !interactive_console() || current_local_session().is_none() {
        return Err(
            unavailable("An interactive, unlocked local Windows console is required").into(),
        );
    }
    let _launch_lock = SingleInstance::for_managed_profile_name(profile)?;
    let engine = ManagedEngine::prepare(profile, port, api_key)?;
    let control = Arc::new(Control::managed());
    let tray = Tray::new(
        Arc::clone(&control),
        &policy,
        port,
        Some((profile, engine.profile_directories())),
    )?;
    if resume_pending {
        eprintln!("--resume-pending does not authorize replay; separate tray consent is required.");
    }
    eprintln!("Managed ActivityWatch is paused. Use the notification-area icon to review and enable local collection. Exit stops the owned Engine.");
    let worker_control = Arc::clone(&control);
    let handle = thread::Builder::new()
        .name("aw-agent-managed-worker".into())
        .spawn(move || -> io::Result<()> {
            let _finished = WorkerFinished(Arc::clone(&worker_control));
            // Обратный порядок Drop: сначала Engine, затем профильный lock,
            // затем завершение UI. Это сохраняется и при unwinding.
            let mut instance = None;
            let mut engine = engine;
            let result = (|| {
                let (profile_id, client) = engine.start(None, || {
                    !worker_control.snapshot().stopped
                        && !CONSOLE_STOP.load(Ordering::Acquire)
                        && current_local_session().is_some()
                })?;
                instance =
                    Some(SingleInstance::for_agent_profile(&profile_id).map_err(io::Error::other)?);
                let queue = engine.open_queue(&profile_id)?;
                let pending = queue.status().map_err(io::Error::other)?.pending_batches;
                worker_control.queue_ready(&profile_id, pending);
                worker_control.engine_available(true);
                worker(
                    queue,
                    client,
                    policy,
                    Arc::clone(&worker_control),
                    Some(&mut engine),
                    port,
                )
            })();
            let cancelled_by_user =
                CONSOLE_STOP.load(Ordering::Acquire) || worker_control.snapshot().stopped;
            worker_control.stop();
            let shutdown = engine.shutdown(|| worker_control.shutdown_delayed());
            // Держим профильную блокировку до завершения cooperative shutdown.
            drop(instance);
            match (result, shutdown) {
                (Err(error), Ok(()))
                    if error.kind() == io::ErrorKind::Interrupted && cancelled_by_user =>
                {
                    Ok(())
                }
                (Err(error), Err(cleanup)) => {
                    eprintln!("Managed Engine graceful shutdown unconfirmed: {cleanup}");
                    Err(error)
                }
                (Err(error), Ok(())) | (Ok(()), Err(error)) => Err(error),
                (Ok(()), Ok(())) => Ok(()),
            }
        })?;
    let result = tray.run();
    control.stop();
    let joined = handle.join();
    result?;
    joined.map_err(|_| io::Error::other("Managed agent worker stopped unexpectedly"))??;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{policy_filter_pages, Control, EngineAction, IdleClock, Policy, Status};

    const PROFILE: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn manual_engine_changes_invalidate_consent_and_pending_web_requests() {
        let control = Control::managed();
        control.queue_ready(PROFILE, 1);
        control.engine_available(true);
        control.resume(control.snapshot().generation, Some(1));
        let running = control.snapshot();
        control.request_web(running.generation, "/");
        control.request_engine(running.generation, EngineAction::Restart);
        let changing = control.snapshot();
        assert!(!changing.active && !changing.engine_available);
        assert!(changing.web_request.is_none());
        assert!(!control.begin_delivery(running.generation));
        control.engine_available(true);
        control.request_engine(running.generation, EngineAction::Stop);
        assert!(control.snapshot().engine_action.is_none());
        control.request_engine(control.snapshot().generation, EngineAction::Stop);
        control.engine_stopped();
        let stopped = control.snapshot();
        assert!(stopped.engine_stopped && !stopped.stopped);
        control.resume(stopped.generation, Some(1));
        assert!(!control.snapshot().active);
        control.request_engine(stopped.generation, EngineAction::Start);
        control.engine_available(true);
        assert!(control.snapshot().status == Status::Paused);
        assert_eq!(control.snapshot().pending_batches, Some(1));
    }

    #[test]
    fn engine_readiness_never_grants_or_restores_consent() {
        let control = Control::managed();
        let before = control.snapshot();
        control.resume(before.generation, Some(0));
        assert!(!control.snapshot().active);
        control.queue_ready(PROFILE, 0);
        control.engine_available(true);
        let ready = control.snapshot();
        assert!(!ready.active && ready.status == Status::Paused);
        control.resume(ready.generation, Some(0));
        assert!(control.snapshot().active);
        control.engine_available(false);
        assert!(!control.snapshot().active);
        control.engine_available(true);
        control.resume(ready.generation, Some(0));
        assert!(!control.snapshot().active);
    }

    #[test]
    fn retained_batches_require_current_separate_approval() {
        let control = Control::managed();
        control.queue_ready(PROFILE, 2);
        control.engine_available(true);
        let paused = control.snapshot();
        assert!(paused.status == Status::Paused && !paused.active);
        control.resume(paused.generation, None);
        control.resume(paused.generation, Some(0));
        control.resume(paused.generation, Some(3));
        assert!(!control.snapshot().active);
        control.resume(paused.generation, Some(2));
        let active = control.snapshot();
        assert!(active.active);
        control.pause(None, Status::Paused);
        let paused_again = control.snapshot();
        control.resume(paused_again.generation, Some(0));
        control.resume(active.generation, Some(2));
        assert!(!control.snapshot().active);
        control.resume(paused_again.generation, Some(2));
        assert!(control.snapshot().active);
    }

    #[test]
    fn pause_revokes_new_delivery_and_waits_for_prior_request() {
        let control = Control::new();
        control.queue_ready(PROFILE, 1);
        control.resume(control.snapshot().generation, Some(1));
        let generation = control.snapshot().generation;
        assert!(control.begin_delivery(generation));
        control.pause(None, Status::Paused);
        let paused = control.snapshot();
        assert!(paused.status == Status::PausedInFlight && !paused.active);
        assert!(!control.begin_delivery(generation));
        control.resume(paused.generation, Some(1));
        assert!(!control.snapshot().active);
        control.finish_delivery(Some(1));
        assert!(control.snapshot().status == Status::Paused);
        control.resume(paused.generation, Some(0));
        assert!(!control.snapshot().active);
        control.resume(paused.generation, Some(1));
        assert!(control.snapshot().active);
    }

    #[test]
    fn policy_review_shows_effective_filters_and_exclusions() {
        let policy = Policy::new(
            false,
            true,
            false,
            vec!["editor.exe".into(), "private.exe".into()],
            vec!["private.exe".into()],
            15,
            5,
        )
        .unwrap();
        let pages = policy_filter_pages(&policy);
        assert!(pages[0].contains("editor.exe"));
        assert!(!pages[0].contains("private.exe"));
        assert!(pages[1].contains("private.exe"));
    }

    #[test]
    fn shutdown_delay_is_not_worker_completion() {
        let control = Control::managed();
        control.stop();
        control.shutdown_delayed();
        control.stop();
        let waiting = control.snapshot();
        assert!(waiting.stopped && !waiting.finished && !waiting.active);
        assert!(waiting.status == Status::ShutdownDelayed);
        control.finish();
        assert!(control.snapshot().finished);
    }

    #[test]
    fn idle_clock_handles_wrap_without_inventing_activity() {
        let mut clock = IdleClock::default();
        assert_eq!(
            clock.observe(u32::MAX - 100, u64::from(u32::MAX)),
            Some(100)
        );
        assert_eq!(clock.observe(u32::MAX - 100, (1_u64 << 32) + 99), Some(200));
        assert_eq!(clock.observe(120, (1_u64 << 32) + 150), Some(30));
        let mut restarted = IdleClock::default();
        assert_eq!(restarted.observe(120, (1_u64 << 32) + 150), None);
        assert_eq!(restarted.observe(160, (1_u64 << 32) + 180), Some(20));
        assert_eq!(restarted.observe(90, (1_u64 << 32) + 200), None);
        assert_eq!(restarted.observe(90, (1_u64 << 32) + 300), None);
        assert_eq!(restarted.observe(305, (1_u64 << 32) + 310), Some(5));
    }
}
