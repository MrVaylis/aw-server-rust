//! Ярлык в папке автозагрузки текущего пользователя. Совместим с native-windows.iss.
//! Создаётся только из видимого трея, без параметров сбора, секретов и скриптов.

use super::{confirm, current_local_session, managed, notice, request_id, wide, Hwnd, Ui};
use std::ffi::c_void;
use std::fs;
use std::io;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::ptr::null_mut;

#[repr(C)]
struct Guid(u32, u16, u16, [u8; 8]);

const SHELL_LINK: Guid = Guid(0x00021401, 0, 0, [0xc0, 0, 0, 0, 0, 0, 0, 0x46]);
const LINK_W: Guid = Guid(0x000214f9, 0, 0, [0xc0, 0, 0, 0, 0, 0, 0, 0x46]);
const PERSIST_FILE: Guid = Guid(0x0000010b, 0, 0, [0xc0, 0, 0, 0, 0, 0, 0, 0x46]);

type Object = *mut c_void;

#[link(name = "ole32")]
extern "system" {
    fn CoInitializeEx(reserved: Object, flags: u32) -> i32;
    fn CoUninitialize();
    fn CoCreateInstance(
        class: *const Guid,
        outer: Object,
        context: u32,
        iid: *const Guid,
        out: *mut Object,
    ) -> i32;
}

#[link(name = "shell32")]
extern "system" {
    fn SHGetFolderPathW(hwnd: Hwnd, folder: i32, token: Object, flags: u32, path: *mut u16) -> i32;
}

#[link(name = "kernel32")]
extern "system" {
    fn MoveFileW(from: *const u16, to: *const u16) -> i32;
}

// Порядок методов соответствует IUnknown, IShellLinkW и IPersistFile в Windows SDK.
#[repr(C)]
struct Unknown {
    query: unsafe extern "system" fn(Object, *const Guid, *mut Object) -> i32,
    add_ref: usize,
    release: unsafe extern "system" fn(Object) -> u32,
}

#[repr(C)]
struct Link {
    base: Unknown,
    get_path: unsafe extern "system" fn(Object, *mut u16, i32, Object, u32) -> i32,
    id_list_description_get_working_directory: [usize; 5],
    set_working_directory: unsafe extern "system" fn(Object, *const u16) -> i32,
    get_arguments: unsafe extern "system" fn(Object, *mut u16, i32) -> i32,
    set_arguments: unsafe extern "system" fn(Object, *const u16) -> i32,
    hotkey_show_icon_relative_resolve: [usize; 8],
    set_path: unsafe extern "system" fn(Object, *const u16) -> i32,
}

#[repr(C)]
struct Persist {
    base: Unknown,
    class_id_and_dirty: [usize; 2],
    load: unsafe extern "system" fn(Object, *const u16, u32) -> i32,
    save: unsafe extern "system" fn(Object, *const u16, i32) -> i32,
}

pub(super) struct Apartment;
impl Apartment {
    pub(super) fn enter() -> io::Result<Self> {
        if unsafe { CoInitializeEx(null_mut(), 2) } < 0 {
            return Err(unavailable());
        }
        Ok(Self)
    }
}
impl Drop for Apartment {
    fn drop(&mut self) {
        unsafe { CoUninitialize() }
    }
}

struct Interface(Object);
impl Drop for Interface {
    fn drop(&mut self) {
        unsafe {
            ((**self.0.cast::<*const Unknown>()).release)(self.0);
        }
    }
}

fn unavailable() -> io::Error {
    io::Error::other("Windows startup shortcut unavailable or belongs to another configuration")
}

fn check(result: i32) -> io::Result<()> {
    if result == 0 {
        Ok(())
    } else {
        Err(unavailable())
    }
}

fn path_wide(path: &Path) -> io::Result<Vec<u16>> {
    let value = wide(path.to_str().ok_or_else(unavailable)?);
    if value.len() > 260 {
        return Err(unavailable());
    }
    Ok(value)
}

fn read_wide(buffer: &[u16]) -> io::Result<String> {
    let end = buffer
        .iter()
        .position(|&c| c == 0)
        .ok_or_else(unavailable)?;
    String::from_utf16(&buffer[..end]).map_err(|_| unavailable())
}

fn launch_arguments(profile: &str, port: u16) -> io::Result<String> {
    if !super::super::valid_managed_profile_name(profile) || port == 0 {
        return Err(unavailable());
    }
    let mut args = format!("launch --profile {profile}");
    if port != 5600 || super::super::research_edition() {
        args.push_str(&format!(" --port {port}"));
    }
    Ok(args)
}

struct Shortcut {
    path: PathBuf,
    executable: PathBuf,
    arguments: String,
}

impl Shortcut {
    fn new(profile: &str, port: u16) -> io::Result<Self> {
        let arguments = launch_arguments(profile, port)?;
        let mut folder = [0u16; 260];
        // CSIDL_STARTUP, без создания и без общесистемной папки.
        check(unsafe { SHGetFolderPathW(null_mut(), 7, null_mut(), 0, folder.as_mut_ptr()) })?;
        let folder = PathBuf::from(read_wide(&folder)?);
        let executable = std::env::current_exe()?;
        let parent = executable.parent().ok_or_else(unavailable)?;
        if !managed::existing_directory(&folder)
            || !managed::existing_directory(parent)
            || executable.file_name().and_then(|v| v.to_str()) != Some("aw-agent.exe")
            || fs::symlink_metadata(&executable)?.file_attributes() & 0x400 != 0
        {
            return Err(unavailable());
        }
        let name = if super::super::research_edition() {
            "ActivityWatch Native Research.lnk".to_owned()
        } else if profile == "default" {
            "ActivityWatch Native.lnk".to_owned()
        } else {
            format!("ActivityWatch Native ({profile}).lnk")
        };
        Ok(Self {
            path: folder.join(name),
            executable,
            arguments,
        })
    }

    fn registered(&self) -> io::Result<bool> {
        match fs::symlink_metadata(&self.path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error),
            Ok(meta) if meta.is_file() && meta.file_attributes() & 0x400 == 0 => {
                self.link(&self.path, false)?;
                Ok(true)
            }
            _ => Err(unavailable()),
        }
    }

    fn link(&self, file: &Path, create: bool) -> io::Result<()> {
        let file = path_wide(file)?;
        unsafe {
            let mut raw = null_mut();
            check(CoCreateInstance(
                &SHELL_LINK,
                null_mut(),
                1,
                &LINK_W,
                &mut raw,
            ))?;
            if raw.is_null() {
                return Err(unavailable());
            }
            let link = Interface(raw);
            let methods = &**link.0.cast::<*const Link>();
            let mut raw = null_mut();
            check((methods.base.query)(link.0, &PERSIST_FILE, &mut raw))?;
            if raw.is_null() {
                return Err(unavailable());
            }
            let persist = Interface(raw);
            let storage = &**persist.0.cast::<*const Persist>();
            if create {
                let directory = self.executable.parent().ok_or_else(unavailable)?;
                check((methods.set_path)(
                    link.0,
                    path_wide(&self.executable)?.as_ptr(),
                ))?;
                check((methods.set_working_directory)(
                    link.0,
                    path_wide(directory)?.as_ptr(),
                ))?;
                check((methods.set_arguments)(
                    link.0,
                    wide(&self.arguments).as_ptr(),
                ))?;
                return check((storage.save)(persist.0, file.as_ptr(), 0));
            }
            // Только чтение без Resolve, запуска или поиска перемещённого файла.
            check((storage.load)(persist.0, file.as_ptr(), 0))?;
            let mut target = [0u16; 260];
            let mut args = [0u16; 1024];
            check((methods.get_path)(
                link.0,
                target.as_mut_ptr(),
                260,
                null_mut(),
                4,
            ))?;
            check((methods.get_arguments)(link.0, args.as_mut_ptr(), 1024))?;
            if !read_wide(&target)?
                .eq_ignore_ascii_case(self.executable.to_str().ok_or_else(unavailable)?)
                || read_wide(&args)? != self.arguments
            {
                return Err(unavailable());
            }
        }
        Ok(())
    }

    fn enable(&self) -> io::Result<()> {
        let directory = dirs::data_local_dir().ok_or_else(unavailable)?;
        if !managed::existing_directory(&directory) {
            return Err(unavailable());
        }
        let temporary = directory.join(format!("aw-{}.lnk", request_id()?));
        let from = path_wide(&temporary)?;
        let to = path_wide(&self.path)?;
        if temporary.try_exists()? {
            return Err(unavailable());
        }
        self.link(&temporary, true)?;
        let result = self.link(&temporary, false).and_then(|_| {
            // MoveFileW не заменяет внезапно появившийся пользовательский ярлык.
            if unsafe { MoveFileW(from.as_ptr(), to.as_ptr()) } == 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(())
            }
        });
        if result.is_err() {
            let _ = fs::remove_file(temporary);
        }
        result
    }
}

fn change(hwnd: Hwnd, ui: &Ui) -> io::Result<()> {
    let session = current_local_session().ok_or_else(unavailable)?;
    let generation = ui.control.snapshot().generation;
    let profile = ui.profile_name.as_deref().ok_or_else(unavailable)?;
    let _apartment = Apartment::enter()?;
    let shortcut = Shortcut::new(profile, ui.port)?;
    let registered = shortcut.registered()?;
    let prompt = if registered {
        format!("Remove the Windows startup shortcut for profile {profile} (port {})? The running session will not change.", ui.port)
    } else {
        if [
            "AW_ENGINE_API_KEY",
            "AW_PATHS_FILE",
            "AW_HOME",
            "AW_DATA_DIR",
            "AW_CONFIG_DIR",
            "AW_LOG_DIR",
            "AW_CACHE_DIR",
            "AW_PROFILE",
            "AW_ALLOW_EMPTY_DATA",
        ]
        .iter()
        .any(|key| std::env::var_os(key).is_some())
        {
            notice(hwnd, "Custom paths or credentials are in use. They cannot be saved in a startup shortcut.");
            return Ok(());
        }
        format!("Add a Windows startup shortcut for profile {profile} (port {})? At sign-in, Engine and the visible tray will start paused, offering AFK only. Custom modules and filters will not be saved. Collection and replay still require your approval.", ui.port)
    };
    if !confirm(hwnd, "ActivityWatch — Windows startup", &prompt) {
        return Ok(());
    }
    let state = ui.control.snapshot();
    if state.stopped
        || state.generation != generation
        || current_local_session() != Some(session)
        || shortcut.registered()? != registered
    {
        return Err(unavailable());
    }
    if registered {
        fs::remove_file(&shortcut.path)?;
    } else {
        shortcut.enable()?;
    }
    if shortcut.registered()? == registered {
        return Err(unavailable());
    }
    notice(
        hwnd,
        if registered {
            "Startup shortcut removed."
        } else {
            "Startup shortcut added. Windows Startup Apps settings also apply."
        },
    );
    Ok(())
}

pub(super) fn configure(hwnd: Hwnd, ui: &Ui) {
    if change(hwnd, ui).is_err() {
        notice(hwnd, "Cannot change this startup shortcut. Check the installation, profile, port, and Windows Startup folder.");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installer_and_named_shortcuts_only_launch_paused() {
        assert_eq!(
            launch_arguments("research", 5667).unwrap(),
            "launch --profile research --port 5667"
        );
        if !super::super::super::research_edition() {
            assert_eq!(
                launch_arguments("default", 5600).unwrap(),
                "launch --profile default"
            );
        }
        assert_eq!(
            launch_arguments("work-2", 5601).unwrap(),
            "launch --profile work-2 --port 5601"
        );
        assert!(launch_arguments("work --collect-window", 5600).is_err());
        assert!(launch_arguments("default", 0).is_err());
    }
}
