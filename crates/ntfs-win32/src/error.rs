use std::fmt;

use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_JOURNAL_NOT_ACTIVE, ERROR_NOT_READY, ERROR_NOT_SUPPORTED,
};

/// `ntfs-win32` 的统一错误类型。
///
/// 这里保留 Win32 错误码，而不是直接转成 `std::io::Error`，
/// 因为上层需要区分“权限不足”“空光驱”“USN 日志未启用”等可恢复情况。
#[derive(Debug)]
pub enum Error {
    /// 普通 Win32 API 调用失败。
    Api { operation: &'static str, code: u32 },
    /// 打开原始卷时没有管理员权限。
    AccessDenied { operation: &'static str },
    /// 设备存在但没有介质，例如空光驱。
    NotReady { operation: &'static str },
    /// 当前操作不被支持，例如对网络盘打开原始卷。
    Unsupported { operation: &'static str, code: u32 },
    /// 卷上没有启用的 USN 日志。
    JournalNotActive,
    /// 调用方提供的缓冲区不够大。
    BufferTooSmall { needed: u32 },
    /// 读取过程中提前到达卷末尾。
    UnexpectedEof { offset: u64 },
    /// Win32 API 成功返回，但数据不满足 NTFS 的基本约束。
    InvalidData { operation: &'static str },
}

impl Error {
    /// 根据已经拿到的 Win32 错误码构造错误。
    ///
    /// 注意：调用方必须在 API 失败后**立刻**取得错误码，
    /// 中间不能插入其他 Win32 调用，否则错误码可能被覆盖。
    pub(crate) fn from_code(operation: &'static str, code: u32) -> Self {
        match code {
            ERROR_ACCESS_DENIED => Self::AccessDenied { operation },
            ERROR_NOT_READY => Self::NotReady { operation },
            ERROR_JOURNAL_NOT_ACTIVE => Self::JournalNotActive,
            ERROR_NOT_SUPPORTED => Self::Unsupported { operation, code },
            _ => Self::Api { operation, code },
        }
    }

    /// 读取当前线程最后一次 Win32 错误并转换。
    pub(crate) fn last(operation: &'static str) -> Self {
        let code = std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(0) as u32;

        Self::from_code(operation, code)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Api { operation, code } => {
                write!(f, "{operation} 失败，Win32 错误码 {code}")
            }
            Self::AccessDenied { operation } => {
                write!(f, "{operation} 被拒绝，请尝试以管理员身份运行")
            }
            Self::NotReady { operation } => {
                write!(f, "{operation} 失败，设备未就绪")
            }
            Self::Unsupported { operation, code } => {
                write!(f, "{operation} 不受支持，Win32 错误码 {code}")
            }
            Self::JournalNotActive => {
                write!(f, "卷上没有启用的 USN 日志")
            }
            Self::BufferTooSmall { needed } => {
                write!(f, "缓冲区不足，至少需要 {needed} 字节")
            }
            Self::UnexpectedEof { offset } => {
                write!(f, "读取偏移 {offset} 处意外到达卷末尾")
            }
            Self::InvalidData { operation } => {
                write!(f, "{operation} 返回的数据不合法")
            }
        }
    }
}

impl std::error::Error for Error {}

/// 这个 crate 内部使用的简写。
///
/// 错误类型保留为带默认值的泛型参数，需要时可以显式指定其他错误类型。
pub type Result<T, E = Error> = std::result::Result<T, E>;
