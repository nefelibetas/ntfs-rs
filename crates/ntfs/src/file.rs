use ntfs_core::{FileReference, Namespace, ReparseTarget, StandardInformation};

/// 文件的重解析点信息。
#[derive(Clone, Debug)]
pub struct ReparsePointInfo {
    pub tag: u32,
    pub data: Vec<u8>,
    pub target: Option<ReparseTarget>,
}

/// 文件的元数据视图。
#[derive(Clone, Debug)]
pub struct FileInfo {
    pub file_reference: FileReference,
    pub is_directory: bool,
    pub standard: Option<StandardInformation>,
    pub names: Vec<FileNameInfo>,
    pub reparse: Option<ReparsePointInfo>,
    /// 无名 `$DATA` 流的大小；没有无名数据流时为 0。
    pub data_size: u64,
    pub allocated_size: u64,
}

/// 一个 `$FILE_NAME` 属性。
#[derive(Clone, Debug)]
pub struct FileNameInfo {
    pub name: String,
    pub parent: FileReference,
    pub namespace: Namespace,
    pub real_size: u64,
    pub allocated_size: u64,
    pub flags: u32,
}

/// 一个 `$DATA` 流。
#[derive(Clone, Debug)]
pub struct DataStreamInfo {
    /// 流名称；无名流为空字符串。
    pub name: String,
    pub size: u64,
    pub allocated_size: u64,
}
