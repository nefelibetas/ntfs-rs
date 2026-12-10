use std::fmt;

/// `ntfs-core` 的解析错误。
///
/// 解析层只返回结构化的错误，不包含 I/O 上下文；调用方可以在此基础上
/// 追加“哪个卷、哪条 MFT 记录”等信息。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// 数据长度不足以读取目标字段。
    Truncated {
        context: &'static str,
        offset: usize,
        needed: usize,
    },
    /// 固定签名不匹配。
    InvalidSignature {
        context: &'static str,
        expected: &'static [u8],
    },
    /// 字段值不在允许范围内。
    InvalidField {
        context: &'static str,
        offset: usize,
    },
    /// 数据运行列表本身不合法。
    InvalidRunlist { offset: usize },
    /// 当前解析器暂不支持的 NTFS 特性。
    Unsupported { feature: &'static str },
    /// 偏移或长度计算溢出。
    Overflow { context: &'static str },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated {
                context,
                offset,
                needed,
            } => write!(f, "{context} 在偏移 {offset} 处截断，至少需要 {needed} 字节"),
            Self::InvalidSignature { context, expected } => {
                write!(f, "{context} 签名不匹配，期望 {expected:?}")
            }
            Self::InvalidField { context, offset } => {
                write!(f, "{context} 在偏移 {offset} 处的字段不合法")
            }
            Self::InvalidRunlist { offset } => {
                write!(f, "数据运行列表在偏移 {offset} 处不合法")
            }
            Self::Unsupported { feature } => write!(f, "暂不支持 {feature}"),
            Self::Overflow { context } => write!(f, "{context} 计算溢出"),
        }
    }
}

impl std::error::Error for Error {}

/// 解析层使用的简写。
pub type Result<T, E = Error> = std::result::Result<T, E>;
