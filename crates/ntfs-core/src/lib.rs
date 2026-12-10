//! NTFS 纯字节解析层。
//!
//! 这个 crate 不读盘、不依赖 Windows，只接收 `ntfs-win32` 读出的缓冲区：
//! 引导扇区、MFT 记录、属性值和 USN 记录字节。所有解析都返回借用切片或
//! 普通 Rust 值，方便上层 `ntfs` 组合 I/O。
//!
//! 解析顺序：
//! 1. `BootSector::parse` 得到卷几何；
//! 2. `apply_fixup` 还原 FILE/INDX 记录的扇区尾；
//! 3. `MftRecord::parse` + `attributes` 得到属性；
//! 4. `Attribute::runlist` 得到非驻留数据布局。

#![forbid(unsafe_code)]

mod attribute;
mod attribute_list;
mod bitmap;
mod boot;
mod error;
mod filename;
mod fixup;
mod index;
mod logfile;
mod lznt1;
mod record;
mod reparse;
mod runlist;
mod usn;
mod util;
mod volume;

pub use attribute::{
    Attribute, AttributeData, AttributeHeader, AttributeIter, ATTRIBUTE_ATTRIBUTE_LIST,
    ATTRIBUTE_BITMAP, ATTRIBUTE_DATA, ATTRIBUTE_END, ATTRIBUTE_FILE_NAME,
    ATTRIBUTE_INDEX_ALLOCATION, ATTRIBUTE_INDEX_ROOT, ATTRIBUTE_REPARSE_POINT,
    ATTRIBUTE_STANDARD_INFORMATION, ATTRIBUTE_VOLUME_INFORMATION, ATTRIBUTE_VOLUME_NAME,
};
pub use attribute_list::{
    AttributeList, AttributeListEntry, AttributeListIter, ATTRIBUTE_LIST_HEADER_SIZE,
};
pub use bitmap::Bitmap;
pub use boot::{BootSector, BOOT_SECTOR_SIZE};
pub use error::{Error, Result};
pub use filename::{FileReference, FileName, Namespace, StandardInformation};
pub use fixup::apply_fixup;
pub use index::{
    IndexEntry, IndexEntryIter, IndexRoot, IndxBlock, INDEX_ENTRY_END, INDEX_ENTRY_NODE,
};
pub use lznt1::lznt1_decompress;
pub use logfile::{
    parse_page_records, LogRecord, RecordPage, RestartArea, RestartPage,
};
pub use record::{MftRecord, RecordHeader, FILE_RECORD_HEADER_SIZE};
pub use reparse::{
    ReparsePoint, ReparseTarget, IO_REPARSE_TAG_MOUNT_POINT, IO_REPARSE_TAG_SYMLINK,
};
pub use runlist::{DataRun, Runlist};
pub use usn::{reason as usn_reason, FileId, UsnRecord, UsnRecordIter};
pub use volume::{
    VolumeInformation, VOLUME_IS_DIRTY, VOLUME_MOUNTED_ON_NT4, VOLUME_RESIZE_LOG_FILE,
    VOLUME_UPGRADE_ON_MOUNT,
};
