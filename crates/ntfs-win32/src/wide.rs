use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;

/// 把 Rust 字符串转换成 Win32 需要的、以 NUL 结尾的 UTF-16 缓冲区。
///
/// `C:\path` -> `['C', ':', '\\', 'p', 'a', 't', 'h', '\0']`
pub(crate) fn to_wide(value: &OsStr) -> Vec<u16> {
    value.encode_wide().chain(std::iter::once(0)).collect()
}
