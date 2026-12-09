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
    pub reason_mask: u32,
    pub return_only_on_close: bool,
}

#[derive(Debug)]
pub struct UsnRead<'a> {
    pub next_usn: i64,
    pub records: &'a [u8], // 已去掉前 8 字节
}
