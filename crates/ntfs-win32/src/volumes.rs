//! Windows 卷枚举。
//!
//! 这一层只负责拿到“有哪些卷、挂载在哪里、是什么类型”，
//! 不做文件系统解析，也不判断卷里的数据结构。
//!
//! 枚举同时使用两个来源：
//! - `FindFirstVolumeW`：本地卷，包括没有盘符的恢复分区；
//! - `GetLogicalDriveStringsW`：盘符列表，补充网络映射盘。
//!
//! `FindFirstVolumeW` 不会返回网络盘，所以不能只用它。

use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::ptr;

use windows_sys::Win32::Foundation::{
    ERROR_INVALID_PARAMETER, ERROR_MORE_DATA, ERROR_NO_MORE_FILES, ERROR_NOT_SUPPORTED,
    HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    FindFirstVolumeW, FindNextVolumeW, FindVolumeClose, GetDiskFreeSpaceExW,
    GetDriveTypeW, GetLogicalDriveStringsW, GetVolumeInformationW,
    GetVolumeNameForVolumeMountPointW, GetVolumePathNamesForVolumeNameW,
};

use crate::error::{Error, Result};
use crate::raw::RawVolume;

/// 卷 GUID 路径的最大长度足够覆盖 `\\?\Volume{GUID}\`。
const VOLUME_PATH_CAPACITY: usize = 260;

/// `GetDriveTypeW` 的返回值映射。
///
/// Windows 当前定义了 0 到 6，额外值保留在 `Other` 里，避免以后
/// 系统新增类型时直接丢掉信息。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DriveType {
    Unknown,
    NoRootDir,
    Removable,
    Fixed,
    Remote,
    CdRom,
    RamDisk,
    Other(u32),
}

/// 一个逻辑卷的基础信息。
///
/// `volume_name` 只在本地卷上存在，形如 `\\?\Volume{GUID}\`；
/// 网络映射盘通常只有 `mount_points` 里的盘符。
#[derive(Clone, Debug)]
pub struct Volume {
    pub volume_name: Option<PathBuf>,
    pub mount_points: Vec<PathBuf>,
    pub drive_type: DriveType,
}

/// 调用 `Volume::probe` 后得到的文件系统信息。
///
/// 容量单独放在 `Option` 里，因为空光驱、离线卷可能在文件系统信息
/// 查询成功的情况下仍然拿不到容量。
#[derive(Clone, Debug)]
pub struct VolumeDetails {
    pub file_system: String,
    pub label: String,
    pub serial_number: u32,
    pub file_system_flags: u32,
    pub capacity: Option<Capacity>,
}

impl VolumeDetails {
    /// 是否为 NTFS。
    ///
    /// Windows 返回的文件系统名大小写不固定，因此使用忽略大小写比较。
    pub fn is_ntfs(&self) -> bool {
        self.file_system.eq_ignore_ascii_case("NTFS")
    }
}

/// 卷容量信息。
#[derive(Clone, Copy, Debug)]
pub struct Capacity {
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub available_bytes: u64,
}

/// 枚举本机所有卷。
///
/// 这个函数只保证“卷的身份、挂载点、驱动器类型”可靠；
/// 文件系统名、卷标、容量需要通过 `Volume::probe()` 单独查询。
/// 这样空光驱或暂时不可访问的网络盘不会导致整个列表失败。
pub fn volumes() -> Result<Vec<Volume>> {
    // 第一步：拿本地卷。FindFirstVolumeW 会包含没有盘符的卷。
    let mut result = enumerate_local_volumes()?;

    // 已经通过本地卷拿到的盘符，后面不要再重复添加。
    let local_letters: HashSet<char> =
        result.iter().filter_map(Volume::drive_letter).collect();

    // 第二步：补充盘符列表中的网络盘或其他未匹配卷。
    for root in logical_drive_roots()? {
        let Some(letter) = drive_letter_of(&root) else {
            continue;
        };

        if local_letters.contains(&letter) {
            continue;
        }

        // 本地卷可能已经在 result 中，只是挂载点查询失败没有拿到盘符。
        // 这里用盘符反查卷 GUID，能匹配上就合并到已有条目。
        let volume_name = volume_name_for_mount_point(&root).ok();

        if let Some(name) = &volume_name
            && let Some(existing) = result
                .iter_mut()
                .find(|volume| volume.volume_name.as_ref() == Some(name))
        {
            existing.mount_points.push(root);
            continue;
        }

        let drive_type = drive_type_of(&root);
        result.push(Volume {
            volume_name,
            mount_points: vec![root],
            drive_type,
        });
    }

    // 输出顺序保持稳定，方便测试和调用方展示。
    result.sort_by(|a, b| a.primary_path().cmp(&b.primary_path()));

    Ok(result)
}

impl Volume {
    /// 从挂载点中提取盘符，例如 `C:\` -> `'C'`。
    ///
    /// 一个卷可能挂载到多个目录，但没有盘符的挂载点会被忽略。
    pub fn drive_letter(&self) -> Option<char> {
        self.mount_points.iter().find_map(|path| drive_letter_of(path))
    }

    /// 首选探测路径。
    ///
    /// 优先使用第一个挂载点；没有挂载点时退回卷 GUID 路径。
    /// 两者都可以传给 `GetVolumeInformationW` 等 API。
    pub fn primary_path(&self) -> Option<&Path> {
        self.mount_points
            .first()
            .map(PathBuf::as_path)
            .or(self.volume_name.as_deref())
    }

    /// 查询文件系统、卷标、序列号和容量。
    ///
    /// 空光驱会返回 `NotReady`；网络盘可能因为断开而返回普通 Win32 错误。
    /// 容量查询失败不会影响文件系统信息，此时 `capacity` 为 `None`。
    pub fn probe(&self) -> Result<VolumeDetails> {
        let root = self.primary_path().ok_or(Error::Api {
            operation: "Volume::probe",
            code: ERROR_INVALID_PARAMETER,
        })?;

        let root = to_wide(root.as_os_str());

        // 卷标最长 32 个字符，文件系统名最长 32 个字符；
        // 这里统一给 261 个 u16，避免边界计算错误。
        let mut file_system = [0u16; 261];
        let mut label = [0u16; 261];
        let mut serial_number = 0u32;
        let mut max_component_length = 0u32;
        let mut file_system_flags = 0u32;

        // SAFETY: 所有输出缓冲区都有效，长度以 u16 元素个数给出。
        let ok = unsafe {
            GetVolumeInformationW(
                root.as_ptr(),
                label.as_mut_ptr(),
                label.len() as u32,
                &mut serial_number,
                &mut max_component_length,
                &mut file_system_flags,
                file_system.as_mut_ptr(),
                file_system.len() as u32,
            )
        };

        if ok == 0 {
            return Err(Error::last("GetVolumeInformationW"));
        }

        let mut available = 0u64;
        let mut total = 0u64;
        let mut free = 0u64;

        // SAFETY: 三个输出指针都指向有效的 u64。
        // 容量查询失败是允许的，例如空光驱或部分网络盘。
        let capacity_ok = unsafe {
            GetDiskFreeSpaceExW(
                root.as_ptr(),
                &mut available,
                &mut total,
                &mut free,
            )
        };

        let capacity = (capacity_ok != 0).then_some(Capacity {
            total_bytes: total,
            free_bytes: free,
            available_bytes: available,
        });

        Ok(VolumeDetails {
            file_system: String::from_utf16_lossy(trim_nul(&file_system)),
            label: String::from_utf16_lossy(trim_nul(&label)),
            serial_number,
            file_system_flags,
            capacity,
        })
    }

    /// 打开这个卷的原始句柄。
    ///
    /// 只有本地卷能这样做；网络盘返回 `Unsupported`。
    /// 原始卷读取通常需要管理员权限。
    pub fn open_raw(&self) -> Result<RawVolume> {
        let path = self.raw_device_path()?;
        RawVolume::open(path.as_os_str())
    }

    /// 生成 `CreateFileW` 使用的设备路径。
    fn raw_device_path(&self) -> Result<OsString> {
        // 有盘符时使用 \\.\C: 形式。
        if let Some(letter) = self.drive_letter() {
            return Ok(OsString::from(format!(r"\\.\{}:", letter)));
        }

        // 网络盘不能通过原始卷句柄访问。
        if self.drive_type == DriveType::Remote {
            return Err(Error::Unsupported {
                operation: "Volume::open_raw",
                code: ERROR_NOT_SUPPORTED,
            });
        }

        let name = self.volume_name.as_ref().ok_or(Error::Api {
            operation: "Volume::open_raw",
            code: ERROR_INVALID_PARAMETER,
        })?;

        // FindFirstVolumeW 返回的 GUID 路径带尾部反斜杠；
        // CreateFileW 打开卷设备时通常不带尾部反斜杠。
        // 如果某些系统要求带尾部反斜杠，可以在这里按错误码重试。
        let mut wide: Vec<u16> = name.as_os_str().encode_wide().collect();
        while wide.last() == Some(&(b'\\' as u16)) {
            wide.pop();
        }

        Ok(OsString::from_wide(&wide))
    }
}

/// 用 FindFirstVolumeW 枚举本地卷。
fn enumerate_local_volumes() -> Result<Vec<Volume>> {
    let mut buffer = [0u16; VOLUME_PATH_CAPACITY];

    // SAFETY: buffer 有效，长度正确。
    let handle = unsafe {
        FindFirstVolumeW(buffer.as_mut_ptr(), buffer.len() as u32)
    };

    if handle == INVALID_HANDLE_VALUE {
        let code = std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(0) as u32;

        // 没有任何卷时，FindFirstVolumeW 也可能以 NO_MORE_FILES 失败。
        if code == ERROR_NO_MORE_FILES {
            return Ok(Vec::new());
        }

        return Err(Error::last("FindFirstVolumeW"));
    }

    // guard 负责在提前返回或 panic 时关闭查找句柄。
    let find = FindVolumeHandle(handle);
    let mut result = Vec::new();

    loop {
        let volume_name =
            PathBuf::from(OsString::from_wide(trim_nul(&buffer)));

        // 单个卷查挂载点失败时不终止整个枚举。
        // volume_name 仍然可以用于后续探测或打开原始卷。
        let mount_points =
            volume_mount_points(&volume_name).unwrap_or_default();

        let probe_path = mount_points
            .first()
            .map(PathBuf::as_path)
            .unwrap_or(volume_name.as_path());

        // 先算类型，再移动 volume_name/mount_points，避免借用冲突。
        let drive_type = drive_type_of(probe_path);

        result.push(Volume {
            volume_name: Some(volume_name),
            mount_points,
            drive_type,
        });

        // SAFETY: find 拥有有效的查找句柄，buffer 有效。
        let ok = unsafe {
            FindNextVolumeW(
                find.0,
                buffer.as_mut_ptr(),
                buffer.len() as u32,
            )
        };

        if ok == 0 {
            let code = std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(0) as u32;

            // ERROR_NO_MORE_FILES 是正常结束，不是失败。
            if code == ERROR_NO_MORE_FILES {
                break;
            }

            return Err(Error::last("FindNextVolumeW"));
        }
    }

    Ok(result)
}

/// 枚举所有盘符根路径。
fn logical_drive_roots() -> Result<Vec<PathBuf>> {
    // 先查询需要多少 u16；返回长度包含结尾的 NUL。
    // SAFETY: 传空缓冲区是标准的两段式查询。
    let needed = unsafe {
        GetLogicalDriveStringsW(0, ptr::null_mut())
    };

    if needed == 0 {
        let code = std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(0);

        // 某些环境下没有盘符时错误码为 0，按空列表处理。
        if code == 0 {
            return Ok(Vec::new());
        }

        return Err(Error::last("GetLogicalDriveStringsW"));
    }

    // 多留一个元素，兼容不同 Windows 版本对返回长度的细微差异。
    let mut buffer = vec![0u16; needed as usize + 1];

    // SAFETY: buffer 足够大，长度正确。
    let written = unsafe {
        GetLogicalDriveStringsW(
            buffer.len() as u32,
            buffer.as_mut_ptr(),
        )
    };

    if written == 0 {
        return Err(Error::last("GetLogicalDriveStringsW"));
    }

    if written as usize > buffer.len() {
        return Err(Error::BufferTooSmall { needed: written });
    }

    Ok(parse_multi_sz(&buffer[..written as usize]))
}

/// 查询一个卷的所有挂载点。
fn volume_mount_points(volume_name: &Path) -> Result<Vec<PathBuf>> {
    let name = to_wide(volume_name.as_os_str());
    let mut needed = 0u32;

    // 第一次调用只查询所需长度。
    // 缓冲区不足时函数返回 0，并设置 ERROR_MORE_DATA，这是正常流程。
    // SAFETY: 第一次调用只查询长度。
    let ok = unsafe {
        GetVolumePathNamesForVolumeNameW(
            name.as_ptr(),
            ptr::null_mut(),
            0,
            &mut needed,
        )
    };

    if ok == 0 {
        let code = std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(0) as u32;

        if code != ERROR_MORE_DATA {
            return Err(Error::last("GetVolumePathNamesForVolumeNameW"));
        }
    }

    // 没有挂载点是合法情况，例如只有卷 GUID 的隐藏分区。
    if needed == 0 {
        return Ok(Vec::new());
    }

    let mut buffer = vec![0u16; needed as usize];

    // SAFETY: buffer 长度由上一次调用给出。
    let ok = unsafe {
        GetVolumePathNamesForVolumeNameW(
            name.as_ptr(),
            buffer.as_mut_ptr(),
            needed,
            &mut needed,
        )
    };

    if ok == 0 {
        return Err(Error::last("GetVolumePathNamesForVolumeNameW"));
    }

    if needed as usize > buffer.len() {
        return Err(Error::BufferTooSmall { needed });
    }

    Ok(parse_multi_sz(&buffer[..needed as usize]))
}

/// 根据盘符根路径反查卷 GUID。
fn volume_name_for_mount_point(root: &Path) -> Result<PathBuf> {
    let root = to_wide(root.as_os_str());
    let mut buffer = [0u16; VOLUME_PATH_CAPACITY];

    // SAFETY: root 以 NUL 结尾，buffer 有效。
    let ok = unsafe {
        GetVolumeNameForVolumeMountPointW(
            root.as_ptr(),
            buffer.as_mut_ptr(),
            buffer.len() as u32,
        )
    };

    if ok == 0 {
        return Err(Error::last("GetVolumeNameForVolumeMountPointW"));
    }

    Ok(PathBuf::from(OsString::from_wide(trim_nul(&buffer))))
}

/// 查询路径对应的驱动器类型。
fn drive_type_of(path: &Path) -> DriveType {
    let path = to_wide(path.as_os_str());

    // SAFETY: path 以 NUL 结尾。
    let value = unsafe { GetDriveTypeW(path.as_ptr()) };
    drive_type_from_raw(value)
}

/// 把 GetDriveTypeW 的数值映射成枚举。
fn drive_type_from_raw(value: u32) -> DriveType {
    match value {
        0 => DriveType::Unknown,
        1 => DriveType::NoRootDir,
        2 => DriveType::Removable,
        3 => DriveType::Fixed,
        4 => DriveType::Remote,
        5 => DriveType::CdRom,
        6 => DriveType::RamDisk,
        other => DriveType::Other(other),
    }
}

/// 从 `C:\` 这样的挂载点中提取盘符。
fn drive_letter_of(path: &Path) -> Option<char> {
    // 这里只用于识别 ASCII 盘符，不用于路径回传，所以 lossy 可以接受。
    let text = path.to_string_lossy();
    let bytes = text.as_bytes();

    if bytes.len() == 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && bytes[2] == b'\\'
    {
        Some(bytes[0] as char)
    } else {
        None
    }
}

/// 解析 Windows 的 MULTI_SZ 字符串列表。
///
/// 格式为 `字符串\0字符串\0\0`，遇到连续两个 NUL 结束。
/// `GetLogicalDriveStringsW` 和 `GetVolumePathNamesForVolumeNameW`
/// 都使用这种格式。
fn parse_multi_sz(buffer: &[u16]) -> Vec<PathBuf> {
    let mut result = Vec::new();
    let mut start = 0;

    for (index, &ch) in buffer.iter().enumerate() {
        if ch != 0 {
            continue;
        }

        // 连续两个 NUL：列表结束。
        if index == start {
            break;
        }

        result.push(PathBuf::from(OsString::from_wide(
            &buffer[start..index],
        )));
        start = index + 1;
    }

    result
}

/// 转成 Win32 需要的、以 NUL 结尾的 UTF-16 缓冲区。
fn to_wide(value: &OsStr) -> Vec<u16> {
    value.encode_wide().chain(std::iter::once(0)).collect()
}

/// 截断到第一个 NUL，得到 Win32 返回的字符串内容。
fn trim_nul(buffer: &[u16]) -> &[u16] {
    let len = buffer
        .iter()
        .position(|&ch| ch == 0)
        .unwrap_or(buffer.len());

    &buffer[..len]
}

/// FindFirstVolumeW / FindNextVolumeW 的查找句柄 guard。
///
/// 提前返回时也要调用 FindVolumeClose，避免泄漏句柄。
struct FindVolumeHandle(HANDLE);

impl Drop for FindVolumeHandle {
    fn drop(&mut self) {
        // SAFETY: 句柄由 FindFirstVolumeW 返回，且只在本 guard 内拥有。
        unsafe {
            FindVolumeClose(self.0);
        }
    }
}
