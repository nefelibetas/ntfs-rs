//! NTFS 卷访问层。
//!
//! `ntfs-win32` 负责 Win32 I/O，`ntfs-core` 负责纯字节解析；这个 crate 把两者
//! 组合起来：读取引导扇区、定位 MFT、按记录号读取 MFT 记录。

mod error;
mod file;
mod usn;
mod volume;

pub use error::{Error, Result};
pub use file::{DataStreamInfo, FileInfo, FileNameInfo, ReparsePointInfo, VolumeInfo};
pub use ntfs_core::{Bitmap, FileReference, ReparseTarget};
pub use usn::{UsnBatch, UsnEvent};
pub use volume::{
    CarvedMftRecord, DataStream, DirEntry, LogPageKind, MftIter, MftRecordBuffer, NtfsVolume,
    ReadAt, RecoveryCandidate, RecoveryEntry, RecoveryStatus, LOG_PAGE_SIZE,
};
