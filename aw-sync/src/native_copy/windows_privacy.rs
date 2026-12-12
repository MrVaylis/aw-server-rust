//! Проверка фактических Windows ACL без изменения прав существующих объектов.

use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::io;
use std::mem::{size_of, MaybeUninit};
use std::os::windows::{
    ffi::OsStrExt,
    fs::OpenOptionsExt,
    io::{AsRawHandle, FromRawHandle},
};
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use windows_sys::Win32::Foundation::{
    CloseHandle, LocalFree, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::{
    Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertSidToStringSidW,
        ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SE_FILE_OBJECT,
    },
    EqualSid, GetTokenInformation, TokenUser, DACL_SECURITY_INFORMATION,
    OWNER_SECURITY_INFORMATION, PSID, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, CreateFileW, GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
    CREATE_NEW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_LIST_DIRECTORY,
    FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE, READ_CONTROL,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

struct LocalAllocation(*mut c_void);
impl Drop for LocalAllocation {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: буфер выделен Win32 и освобождается единственным владельцем.
            unsafe { LocalFree(self.0) };
        }
    }
}

struct Token(HANDLE);
impl Drop for Token {
    fn drop(&mut self) {
        // SAFETY: handle принадлежит этому объекту.
        unsafe { CloseHandle(self.0) };
    }
}

fn with_current_user<T>(action: impl FnOnce(PSID) -> io::Result<T>) -> io::Result<T> {
    let mut handle = null_mut();
    // SAFETY: Win32 записывает handle в действительный выходной указатель.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut handle) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let token = Token(handle);
    let mut needed = 0;
    // SAFETY: нулевой буфер используется только для запроса длины.
    unsafe { GetTokenInformation(token.0, TokenUser, null_mut(), 0, &mut needed) };
    if needed < size_of::<TOKEN_USER>() as u32 || needed > 64 * 1024 {
        return Err(invalid("Cannot determine current Windows user"));
    }
    // Буфер выровнен для TOKEN_USER и остаётся жив на время использования SID.
    let mut buffer = vec![0usize; (needed as usize).div_ceil(size_of::<usize>())];
    let capacity = (buffer.len() * size_of::<usize>()) as u32;
    if unsafe {
        GetTokenInformation(
            token.0,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            capacity,
            &mut needed,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let sid = unsafe { (*(buffer.as_ptr().cast::<TOKEN_USER>())).User.Sid };
    if sid.is_null() {
        return Err(invalid("Current Windows user SID is unavailable"));
    }
    action(sid)
}

fn sid_string(sid: PSID) -> io::Result<String> {
    let mut encoded = null_mut::<u16>();
    // SAFETY: SID получен из действительного токена; результат выделяет Win32.
    if unsafe { ConvertSidToStringSidW(sid, &mut encoded) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let _owner = LocalAllocation(encoded.cast());
    if encoded.is_null() {
        return Err(invalid("Cannot encode Windows owner SID"));
    }
    let mut length = 0;
    // Win32 возвращает NUL-terminated SID; верхний предел исключает некорректный результат.
    while length < 256 && unsafe { *encoded.add(length) } != 0 {
        length += 1;
    }
    if length == 256 {
        return Err(invalid("Invalid Windows owner SID"));
    }
    let sid = String::from_utf16(unsafe { std::slice::from_raw_parts(encoded, length) })
        .map_err(|_| invalid("Invalid Windows owner SID"))?;
    if !sid.starts_with("S-1-") || !sid.bytes().skip(2).all(|b| b.is_ascii_digit() || b == b'-') {
        return Err(invalid("Invalid Windows owner SID"));
    }
    Ok(sid)
}

fn wide_path(path: &Path) -> io::Result<Vec<u16>> {
    let mut units: Vec<u16> = path.as_os_str().encode_wide().collect();
    if units.contains(&0) {
        return Err(invalid("Invalid local Sync path"));
    }
    units.push(0);
    Ok(units)
}

fn with_private_attributes<T>(
    directory: bool,
    action: impl FnOnce(&SECURITY_ATTRIBUTES) -> io::Result<T>,
) -> io::Result<T> {
    with_current_user(|sid| {
        let owner = sid_string(sid)?;
        // Явный TokenUser, а не TokenOwner. Protected DACL задаётся при создании.
        let flags = if directory { "OICI" } else { "" };
        let sddl: Vec<u16> = format!("O:{owner}D:P(A;{flags};FA;;;OW)(A;{flags};FA;;;SY)")
            .encode_utf16()
            .chain(Some(0))
            .collect();
        let mut descriptor = LocalAllocation(null_mut());
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                1,
                &mut descriptor.0,
                null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor.0,
            bInheritHandle: 0,
        };
        action(&attributes)
    })
}

pub(super) fn create_directory(path: &Path) -> io::Result<()> {
    let path = wide_path(path)?;
    with_private_attributes(true, |attributes| {
        if unsafe { CreateDirectoryW(path.as_ptr(), attributes) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    })
}

pub(super) fn create_file(path: &Path) -> io::Result<File> {
    let path = wide_path(path)?;
    with_private_attributes(false, |attributes| {
        // CREATE_NEW никогда не открывает и не меняет существующий объект.
        let handle = unsafe {
            CreateFileW(
                path.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                attributes,
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: успешный CreateFileW возвращает новый owned handle.
        Ok(unsafe { File::from_raw_handle(handle) })
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Identity(u32, u64);

fn file_information(file: &File) -> io::Result<BY_HANDLE_FILE_INFORMATION> {
    let mut info = MaybeUninit::<BY_HANDLE_FILE_INFORMATION>::uninit();
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), info.as_mut_ptr()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: при успехе Win32 полностью инициализирует выходную структуру.
    Ok(unsafe { info.assume_init() })
}

pub(super) fn verify_file(file: &File) -> io::Result<()> {
    let info = file_information(file)?;
    if info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) != 0
        || info.nNumberOfLinks != 1
    {
        return Err(invalid("Local Sync requires an ordinary single-link file"));
    }
    verify_private(file, false)
}

fn directory_identity(file: &File) -> io::Result<Identity> {
    let info = file_information(file)?;
    if info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)
        != FILE_ATTRIBUTE_DIRECTORY
    {
        return Err(invalid(
            "Local Sync directory is redirected or not a directory",
        ));
    }
    let index = (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
    if index == 0 {
        return Err(invalid(
            "Local Sync filesystem has no stable directory identity",
        ));
    }
    Ok(Identity(info.dwVolumeSerialNumber, index))
}

fn open_directory(path: &Path, private: bool) -> io::Result<(File, Identity)> {
    let file = OpenOptions::new()
        // FILE_LIST_DIRECTORY — доступ к данным, а не metadata-only handle.
        // Не делимся DELETE; leaf также не делится WRITE.
        .read(true)
        .access_mode(
            FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | if private { READ_CONTROL } else { 0 },
        )
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .share_mode(FILE_SHARE_READ | if private { 0 } else { FILE_SHARE_WRITE })
        .open(path)?;
    let identity = directory_identity(&file)?;
    if private {
        verify_private(&file, true)?;
    }
    Ok((file, identity))
}

/// Закрепляем цепочку от корня тома до leaf. Дескрипторы не отпускаются
/// между проверкой и операцией; перед публикацией повторно сверяется namespace.
pub(super) struct DirectoryGuard {
    chain: Vec<(PathBuf, File, Identity)>,
    private_leaf: bool,
}

impl DirectoryGuard {
    pub(super) fn open(path: &Path, private_leaf: bool) -> io::Result<Self> {
        if !path.is_absolute()
            || path
                .components()
                .any(|part| matches!(part, std::path::Component::ParentDir))
        {
            return Err(invalid("Local Sync requires an absolute directory chain"));
        }
        let mut ancestors: Vec<_> = path.ancestors().filter(|part| part.has_root()).collect();
        ancestors.reverse();
        let mut chain = Vec::new();
        for ancestor in ancestors {
            let (file, identity) = open_directory(ancestor, private_leaf && ancestor == path)?;
            chain.push((ancestor.to_owned(), file, identity));
        }
        if chain.is_empty() {
            return Err(invalid("Missing local Sync directory chain"));
        }
        let guard = Self {
            chain,
            private_leaf,
        };
        guard.verify()?;
        Ok(guard)
    }

    fn verify(&self) -> io::Result<()> {
        let last = self.chain.len() - 1;
        for (index, (path, file, expected)) in self.chain.iter().enumerate() {
            let private = self.private_leaf && index == last;
            let (_named, identity) = open_directory(path, private)?;
            if directory_identity(file)? != *expected || identity != *expected {
                return Err(invalid("Local Sync directory identity changed"));
            }
            if private {
                verify_private(file, true)?;
            }
        }
        Ok(())
    }

    pub(super) fn verify_same_leaf(&self, other: &Self) -> io::Result<()> {
        self.verify()?;
        other.verify()?;
        if self.chain.last().map(|entry| entry.2) != other.chain.last().map(|entry| entry.2) {
            return Err(invalid("Local Sync canonical directory identity changed"));
        }
        Ok(())
    }
}

fn verify_private(file: &File, directory: bool) -> io::Result<()> {
    let mut owner = null_mut();
    let mut descriptor = LocalAllocation(null_mut());
    // SAFETY: выходные указатели принадлежат вызывающему; owner жив вместе с descriptor.
    let status = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut descriptor.0,
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    if owner.is_null() || descriptor.0.is_null() {
        return Err(invalid("Local Sync owner or DACL unavailable"));
    }
    with_current_user(|sid| {
        if unsafe { EqualSid(owner, sid) } == 0 {
            return Err(invalid(
                "Local Sync storage must be owned by the current user",
            ));
        }
        Ok(())
    })?;
    let mut encoded = null_mut::<u16>();
    let mut length = 0;
    if unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor.0,
            1,
            DACL_SECURITY_INFORMATION,
            &mut encoded,
            &mut length,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let _owner = LocalAllocation(encoded.cast());
    if encoded.is_null() || length == 0 || length > 64 * 1024 {
        return Err(invalid("Invalid local Sync DACL"));
    }
    let sddl = String::from_utf16(unsafe { std::slice::from_raw_parts(encoded, length as usize) })
        .map_err(|_| invalid("Invalid local Sync DACL"))?;
    if !private_dacl(sddl.trim_end_matches('\0'), directory) {
        return Err(invalid(
            "Local Sync storage requires private owner/system permissions",
        ));
    }
    Ok(())
}

fn private_dacl(sddl: &str, directory: bool) -> bool {
    let Some((flags, aces)) = sddl
        .strip_prefix("D:")
        .and_then(|value| value.split_once('('))
    else {
        return false;
    };
    if (directory && !flags.contains('P'))
        || !matches!(
            flags,
            "" | "P" | "AI" | "PAI" | "PAR" | "PARAI" | "AR" | "ARAI"
        )
    {
        return false;
    }
    let Some(aces) = aces.strip_suffix(')') else {
        return false;
    };
    let mut owner = false;
    let mut system = false;
    for ace in aces.split(")(") {
        let fields: Vec<_> = ace.split(';').collect();
        if fields.len() != 6
            || fields[0] != "A"
            || !matches!(fields[2], "FA" | "0x1f01ff")
            || !fields[3].is_empty()
            || !fields[4].is_empty()
        {
            return false;
        }
        if !(if directory {
            matches!(fields[1], "OICI" | "CIOI")
        } else {
            matches!(fields[1], "" | "ID")
        }) {
            return false;
        }
        match fields[5] {
            "OW" | "S-1-3-4" if !owner => owner = true,
            "SY" | "S-1-5-18" if !system => system = true,
            _ => return false,
        }
    }
    owner && system
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_protected_owner_and_system_directory_is_accepted() {
        assert!(private_dacl("D:P(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)", true));
        assert!(private_dacl("D:P(A;;FA;;;OW)(A;;FA;;;SY)", false));
        assert!(private_dacl("D:AI(A;ID;FA;;;OW)(A;ID;FA;;;SY)", false));
        assert!(!private_dacl("D:P(A;;FA;;;OW)(A;;FA;;;WD)", false));
        assert!(!private_dacl("D:P(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)", false));
        for value in [
            "D:NO_ACCESS_CONTROL",
            "D:(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)",
            "D:P(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)(A;OICI;FA;;;WD)",
            "D:P(A;OICI;FA;;;OW)(A;OICI;FA;;;BA)",
        ] {
            assert!(!private_dacl(value, true));
        }
    }
}
