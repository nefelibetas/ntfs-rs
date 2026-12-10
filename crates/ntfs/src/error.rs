use std::fmt;

/// `ntfs` 组合层的错误。
#[derive(Debug)]
pub enum Error {
    Win32(ntfs_win32::Error),
    Core(ntfs_core::Error),
    /// 引导扇区与 `FSCTL_GET_NTFS_VOLUME_DATA` 返回的几何信息不一致。
    InconsistentGeometry { field: &'static str },
    /// 需要的属性不存在。
    AttributeNotFound { name: &'static str },
    /// 路径为空或不合法。
    InvalidPath { path: String },
    /// 路径中的某一级不存在。
    PathNotFound { path: String },
    /// 路径中间项不是目录。
    NotDirectory { path: String },
    /// 索引里的记录序列号与当前 MFT 记录不一致。
    StaleReference { record_number: u64 },
    /// 数据运行列表没有覆盖目标 VCN。
    MissingRun { vcn: u64 },
    /// 偏移或长度计算溢出。
    Overflow { context: &'static str },
    /// 当前实现暂不支持的特性。
    Unsupported { feature: &'static str },
}

impl From<ntfs_win32::Error> for Error {
    fn from(error: ntfs_win32::Error) -> Self {
        Self::Win32(error)
    }
}

impl From<ntfs_core::Error> for Error {
    fn from(error: ntfs_core::Error) -> Self {
        Self::Core(error)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Win32(error) => write!(f, "Win32 层错误: {error}"),
            Self::Core(error) => write!(f, "NTFS 解析错误: {error}"),
            Self::InconsistentGeometry { field } => {
                write!(f, "卷几何信息不一致: {field}")
            }
            Self::AttributeNotFound { name } => write!(f, "找不到属性 {name}"),
            Self::InvalidPath { path } => write!(f, "路径不合法: {path}"),
            Self::PathNotFound { path } => write!(f, "找不到路径: {path}"),
            Self::NotDirectory { path } => write!(f, "路径中的中间项不是目录: {path}"),
            Self::StaleReference { record_number } => {
                write!(f, "MFT 记录 {record_number} 的序列号已变化")
            }
            Self::MissingRun { vcn } => write!(f, "数据运行列表没有覆盖 VCN {vcn}"),
            Self::Overflow { context } => write!(f, "{context} 计算溢出"),
            Self::Unsupported { feature } => write!(f, "暂不支持 {feature}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Win32(error) => Some(error),
            Self::Core(error) => Some(error),
            _ => None,
        }
    }
}

pub type Result<T, E = Error> = std::result::Result<T, E>;
