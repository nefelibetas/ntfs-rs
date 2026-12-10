#[derive(Clone, Copy, Debug)]
pub struct UsnJournalData {
    pub journal_id: u64,
    pub first_usn: i64,
    pub next_usn: i64,
    pub lowest_valid_usn: i64,
    pub max_usn: i64,
    pub maximum_size: u64,
    pub allocation_delta: u64,
    pub min_major_version: u16,
    pub max_major_version: u16,
}

#[derive(Clone, Copy, Debug)]
pub struct UsnCursor {
    pub journal_id: u64,
    pub next_usn: i64,
}

#[derive(Clone, Copy, Debug)]
pub struct UsnReadOptions {
    /// 只返回匹配这些 `USN_REASON_*` 位的记录。
    pub reason_mask: u32,
    /// 为 `true` 时只在句柄关闭时返回记录。
    pub return_only_on_close: bool,
}

impl Default for UsnReadOptions {
    /// 返回所有变更原因，并且不只返回句柄关闭时的记录。
    fn default() -> Self {
        Self {
            reason_mask: u32::MAX,
            return_only_on_close: false,
        }
    }
}

#[derive(Debug)]
pub struct UsnRead<'a> {
    pub next_usn: i64,
    pub records: &'a [u8], // 已去掉前 8 字节
}
