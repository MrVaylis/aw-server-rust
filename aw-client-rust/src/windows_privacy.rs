//! Проверка прав открытого объекта без изменения ACL пользователя.

use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::{ffi::OsStrExt, fs::OpenOptionsExt, io::AsRawHandle};
use std::path::Path;
use std::ptr::null_mut;

const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
const SHARE_READ_WRITE: u32 = 1 | 2;
const READ_CONTROL: u32 = 0x0002_0000;
const FILE_READ_ATTRIBUTES: u32 = 0x80;
const ERROR_ALREADY_EXISTS: i32 = 183;

#[repr(C)]
struct SecurityAttributes {
    length: u32,
    descriptor: *mut c_void,
    inherit_handle: i32,
}

#[repr(C)]
struct FileInfo {
    attributes: u32,
    _times: [u32; 6],
    _volume: u32,
    _size: [u32; 2],
    links: u32,
    _index: [u32; 2],
}

#[repr(C)]
struct Acl {
    _revision: u8,
    _reserved: u8,
    _size: u16,
    count: u16,
    _reserved2: u16,
}

#[link(name = "kernel32")]
extern "system" {
    fn GetFileInformationByHandle(file: *mut c_void, info: *mut FileInfo) -> i32;
    fn LocalFree(pointer: *mut c_void) -> *mut c_void;
    fn CreateDirectoryW(path: *const u16, attributes: *const SecurityAttributes) -> i32;
    fn lstrlenW(value: *const u16) -> i32;
}

#[link(name = "advapi32")]
extern "system" {
    fn GetSecurityInfo(
        file: *mut c_void,
        kind: i32,
        fields: u32,
        owner: *mut *mut c_void,
        group: *mut *mut c_void,
        dacl: *mut *mut Acl,
        sacl: *mut *mut Acl,
        descriptor: *mut *mut c_void,
    ) -> u32;
    fn GetTokenInformation(
        token: *mut c_void,
        class: i32,
        buffer: *mut c_void,
        size: u32,
        used: *mut u32,
    ) -> i32;
    fn EqualSid(left: *mut c_void, right: *mut c_void) -> i32;
    fn IsWellKnownSid(sid: *mut c_void, kind: i32) -> i32;
    fn IsValidSid(sid: *mut c_void) -> i32;
    fn IsValidAcl(acl: *const Acl) -> i32;
    fn GetAce(acl: *const Acl, index: u32, ace: *mut *mut c_void) -> i32;
    fn ConvertSidToStringSidW(sid: *mut c_void, value: *mut *mut u16) -> i32;
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        value: *const u16,
        revision: u32,
        descriptor: *mut *mut c_void,
        size: *mut u32,
    ) -> i32;
}

struct Descriptor(*mut c_void);

impl Drop for Descriptor {
    fn drop(&mut self) {
        // GetSecurityInfo выделяет один буфер для владельца и ACL.
        unsafe { LocalFree(self.0) };
    }
}

fn denied() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "Private Windows storage required",
    )
}

// Наследование от AppData нормально. Проверяем также права будущих файлов
// (журнал SQLite), даже если они не действуют на сам каталог.
fn permitted_grant(
    flags: u8,
    mask: u32,
    directory: bool,
    trusted: bool,
    creator: bool,
    owner_rights: bool,
) -> bool {
    const OBJECT_INHERIT: u8 = 1;
    const CONTAINER_INHERIT: u8 = 2;
    const INHERIT_ONLY: u8 = 8;
    let only_children = flags & INHERIT_ONLY != 0;
    let inherited_by_children = directory && flags & (OBJECT_INHERIT | CONTAINER_INHERIT) != 0;
    // SYNCHRONIZE, чтение атрибутов и проход по каталогу не дают доступа
    // к содержимому. На файле право прохода означает FILE_EXECUTE.
    let metadata = 0x0010_0000 | FILE_READ_ATTRIBUTES;
    let harmless = if directory && flags & OBJECT_INHERIT == 0 {
        metadata | 0x20
    } else {
        metadata
    };
    trusted
        || owner_rights
        || mask & !harmless == 0
        || (only_children && (!inherited_by_children || creator))
}

fn current_user_sid(token: &mut [usize; 32]) -> io::Result<*mut c_void> {
    // TOKEN_USER начинается с указателя на SID. Выровненный буфер вмещает
    // SID_AND_ATTRIBUTES и SECURITY_MAX_SID_SIZE (68 байт) на обеих архитектурах.
    let mut used = 0;
    // GetCurrentProcessToken() — псевдодескриптор -4, TokenUser = 1.
    if unsafe {
        GetTokenInformation(
            -4isize as *mut c_void,
            1,
            token.as_mut_ptr().cast(),
            std::mem::size_of_val(token) as u32,
            &mut used,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let user = token[0] as *mut c_void;
    if user.is_null() || unsafe { IsValidSid(user) } == 0 {
        return Err(denied());
    }
    Ok(user)
}

fn verify_acl(file: &File, directory: bool) -> io::Result<()> {
    let mut token = [0usize; 32];
    let user = current_user_sid(&mut token)?;
    let mut owner = null_mut();
    let mut acl = null_mut();
    let mut raw = null_mut();
    // SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION.
    let status = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            1,
            1 | 4,
            &mut owner,
            null_mut(),
            &mut acl,
            null_mut(),
            &mut raw,
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let _descriptor = Descriptor(raw);
    // SID владельца и ACE действительны до освобождения descriptor, SID
    // пользователя — пока жив token. NULL DACL разрешает доступ всем.
    if raw.is_null()
        || user.is_null()
        || owner.is_null()
        || acl.is_null()
        || unsafe { IsValidAcl(acl) == 0 || IsValidSid(owner) == 0 }
    {
        return Err(denied());
    }
    let trusted = |sid| unsafe {
        EqualSid(user, sid) != 0
            || IsWellKnownSid(sid, 22) != 0 // LocalSystem
            || IsWellKnownSid(sid, 26) != 0 // BUILTIN\Administrators
    };
    if !trusted(owner) {
        return Err(denied());
    }
    for index in 0..u32::from(unsafe { (*acl).count }) {
        let mut ace = null_mut();
        if unsafe { GetAce(acl, index, &mut ace) } == 0 || ace.is_null() {
            return Err(denied());
        }
        // GetAce для валидного ACL возвращает как минимум ACE_HEADER.
        let bytes = ace.cast::<u8>();
        let [kind, flags, lo, hi] = unsafe { bytes.cast::<[u8; 4]>().read() };
        if kind == 1 {
            // ACCESS_DENIED_ACE не предоставляет прав.
            continue;
        }
        // Только ACCESS_ALLOWED_ACE: заголовок, маска и переменный SID.
        let size = usize::from(u16::from_le_bytes([lo, hi]));
        if kind != 0 || size < 16 || size < 16 + 4 * usize::from(unsafe { *bytes.add(9) }) {
            return Err(denied());
        }
        let sid = unsafe { bytes.add(8).cast() };
        let mask = unsafe { bytes.add(4).cast::<u32>().read_unaligned() };
        if unsafe { IsValidSid(sid) } == 0
            || !permitted_grant(
                flags,
                mask,
                directory,
                trusted(sid),
                unsafe { IsWellKnownSid(sid, 3) != 0 }, // CREATOR OWNER
                unsafe { IsWellKnownSid(sid, 71) != 0 }, // OWNER RIGHTS
            )
        {
            return Err(denied());
        }
    }
    Ok(())
}

fn verify(file: &File, directory: bool) -> io::Result<()> {
    let mut info = std::mem::MaybeUninit::uninit();
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), info.as_mut_ptr()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // Успешный вызов заполняет BY_HANDLE_FILE_INFORMATION целиком.
    let info = unsafe { info.assume_init() };
    if info.attributes & 0x400 != 0
        || (info.attributes & 0x10 != 0) != directory
        || (!directory && info.links != 1)
    {
        return Err(denied());
    }
    verify_acl(file, directory)
}

pub(crate) fn directory(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES | 1) // FILE_LIST_DIRECTORY
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .share_mode(SHARE_READ_WRITE)
        .open(path)?;
    verify(&file, true)?;
    Ok(file)
}

fn private_sddl() -> io::Result<String> {
    let mut token = [0usize; 32];
    let user = current_user_sid(&mut token)?;
    let mut text = null_mut();
    if unsafe { ConvertSidToStringSidW(user, &mut text) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let _text = Descriptor(text.cast());
    if text.is_null() {
        return Err(denied());
    }
    // Указатель возвращён WinAPI и остаётся действительным до LocalFree.
    let sid = String::from_utf16_lossy(unsafe {
        std::slice::from_raw_parts(text, lstrlenW(text) as usize)
    });
    // Защищённый DACL не наследует дополнительные разрешения родителя.
    // Права распространяются на SQLite и её будущие служебные файлы.
    Ok(format!(
        "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{sid})"
    ))
}

fn create_directory_with_sddl(path: &Path, sddl: &str) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Missing directory parent"))?;
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Missing directory name"))?;
    // canonicalize возвращает абсолютный путь с поддержкой длинных имён Windows.
    let mut wide: Vec<u16> = std::fs::canonicalize(parent)?
        .join(name)
        .as_os_str()
        .encode_wide()
        .collect();
    if wide.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid directory path",
        ));
    }
    wide.push(0);
    let sddl: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
    let mut raw = null_mut();
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), 1, &mut raw, null_mut())
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let _descriptor = Descriptor(raw);
    if raw.is_null() {
        return Err(denied());
    }
    let attributes = SecurityAttributes {
        length: std::mem::size_of::<SecurityAttributes>() as u32,
        descriptor: raw,
        inherit_handle: 0,
    };
    if unsafe { CreateDirectoryW(wide.as_ptr(), &attributes) } == 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(ERROR_ALREADY_EXISTS) {
            return Err(error);
        }
    }
    Ok(())
}

/// Создаёт отдельный каталог атомарно с защищённым ACL. Существующий каталог
/// не перенастраивается и обязан пройти исходную строгую проверку.
pub(crate) fn create_directory(path: &Path) -> io::Result<File> {
    create_directory_with_sddl(path, &private_sddl()?)?;
    directory(path)
}

pub(crate) fn open_file(path: &Path, options: &mut OpenOptions) -> io::Result<File> {
    let file = options
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .share_mode(SHARE_READ_WRITE)
        .open(path)?;
    verify(&file, false)?;
    Ok(file)
}

#[cfg(feature = "agent")]
pub(crate) fn check_sidecar(path: &Path) -> io::Result<()> {
    // SQLite должен иметь возможность удалять журнал при завершении транзакции.
    let file = OpenOptions::new()
        .read(true)
        .access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    verify(&file, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inherited_permissions_must_also_protect_future_files() {
        let inherited = 0x10;
        let children_only = 0x0b;
        let full = 0x001f_01ff;
        assert!(permitted_grant(
            inherited | 3,
            full,
            true,
            true,
            false,
            false
        ));
        assert!(permitted_grant(
            children_only,
            full,
            true,
            false,
            true,
            false
        ));
        assert!(permitted_grant(inherited, full, false, false, false, true));
        assert!(permitted_grant(
            inherited,
            0x0010_00a0,
            true,
            false,
            false,
            false
        ));
        assert!(!permitted_grant(inherited, 1, false, false, false, false));
        assert!(!permitted_grant(
            children_only,
            full,
            true,
            false,
            false,
            false
        ));
        assert!(!permitted_grant(
            inherited, 0x40000, true, false, false, false
        ));
    }

    #[test]
    fn new_private_directory_does_not_inherit_extra_read_grants() {
        let root = tempfile::tempdir().unwrap();
        let parent = root.path().join("broad-parent");
        let broad_sddl = format!("{}(A;OICI;GR;;;WD)", private_sddl().unwrap());
        create_directory_with_sddl(&parent, &broad_sddl).unwrap();
        assert_eq!(
            directory(&parent).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );

        let path = parent.join("private");
        let guard = create_directory(&path).unwrap();
        let mut options = OpenOptions::new();
        options.read(true).write(true).create_new(true);
        let file = open_file(&path.join("fixture"), &mut options).unwrap();
        drop(file);
        drop(guard);
        assert!(create_directory(&path).is_ok());
        // Существующий небезопасный каталог не исправляется скрытно.
        assert_eq!(
            create_directory(&parent).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            directory(&parent).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[cfg(feature = "agent")]
    #[test]
    fn agent_queue_is_private_under_a_broad_parent() {
        use crate::agent_queue::AgentQueue;
        use crate::native::PreparedWrite;

        let root = tempfile::tempdir().unwrap();
        let parent = root.path().join("broad-parent");
        let broad_sddl = format!("{}(A;OICI;GR;;;WD)", private_sddl().unwrap());
        create_directory_with_sddl(&parent, &broad_sddl).unwrap();
        let path = parent.join("queue");
        let profile_id = "0123456789abcdef0123456789abcdef";
        let mut queue = AgentQueue::initialize(&path, profile_id).unwrap();
        let write =
            PreparedWrite::events("fixture", "request", &[aw_models::Event::default()]).unwrap();
        assert!(queue.enqueue(&write).unwrap());
        drop(queue);
        let queue = AgentQueue::open(&path).unwrap();
        assert_eq!(queue.profile_id(), profile_id);
        assert_eq!(queue.status().unwrap().pending_batches, 1);
    }

    #[cfg(feature = "agent")]
    #[test]
    fn agent_lock_is_private_under_a_broad_parent() {
        use crate::single_instance::{SingleInstance, SingleInstanceError};

        let root = tempfile::tempdir().unwrap();
        let parent = root.path().join("broad-parent");
        let broad_sddl = format!("{}(A;OICI;GR;;;WD)", private_sddl().unwrap());
        create_directory_with_sddl(&parent, &broad_sddl).unwrap();
        let path = parent.join("native-agent-locks");
        let profile_id = "0123456789abcdef0123456789abcdef";
        let lock = SingleInstance::acquire_agent_lock(&path, profile_id).unwrap();
        assert!(matches!(
            SingleInstance::acquire_agent_lock(&path, profile_id),
            Err(SingleInstanceError::AlreadyRunning)
        ));
        drop(lock);
        let _next = SingleInstance::acquire_agent_lock(&path, profile_id).unwrap();
        assert!(directory(&path).is_ok());
        assert_eq!(
            directory(&parent).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }
}
