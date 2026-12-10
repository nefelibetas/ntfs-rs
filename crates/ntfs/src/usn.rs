use ntfs_core::{FileId, FileReference};

/// 一条 USN 变更事件。
#[derive(Clone, Debug)]
pub struct UsnEvent {
    pub usn: i64,
    /// FILETIME（100ns，自 1601-01-01）。
    pub timestamp: u64,
    pub reason: u32,
    pub file_id: FileId,
    pub parent_file_id: FileId,
    pub name: String,
    pub file_attributes: u32,
}

impl UsnEvent {
    pub fn is_directory(&self) -> bool {
        self.file_attributes & 0x10 != 0
    }

    /// NTFS 的 64 位文件引用；V3 的高 64 位非零时返回 `None`。
    pub fn file_reference(&self) -> Option<FileReference> {
        self.file_id.to_file_reference()
    }

    pub fn parent_file_reference(&self) -> Option<FileReference> {
        self.parent_file_id.to_file_reference()
    }
}

/// 一次 USN 批量读取的结果。
#[derive(Clone, Debug)]
pub struct UsnBatch {
    pub journal_id: u64,
    pub first_usn: i64,
    pub next_usn: i64,
    /// 请求的起点早于当前日志起点，日志已经发生回绕/截断。
    pub wrapped: bool,
    pub events: Vec<UsnEvent>,
}
