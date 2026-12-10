//! Windows 底层封装。
//!
//! 这个 crate 是唯一允许直接使用 `windows-sys` 和 `unsafe` 的地方。
//! 对外只暴露普通 Rust 类型：卷信息、原始卷读取、NTFS 几何信息和 USN 日志读取。
//!
//! 上层 `ntfs` 负责把这里的 I/O 和 `ntfs-core` 的纯解析组合起来。

mod error;
mod ntfs;
mod raw;
mod usn;
mod volumes;
mod wide;

pub use error::{Error, Result};
pub use ntfs::NtfsVolumeData;
pub use raw::RawVolume;
pub use usn::{UsnCursor, UsnJournalData, UsnRead, UsnReadOptions};
pub use volumes::{volumes, Capacity, DriveType, Volume, VolumeDetails};
