use ntfs_core::UsnRecordIter;
use ntfs_win32::{RawVolume, UsnCursor, UsnReadOptions};

use crate::error::Result;
use crate::usn::{UsnBatch, UsnEvent};

use super::NtfsVolume;

impl NtfsVolume<RawVolume> {
    /// 查询当前卷的 USN 日志元数据。
    pub fn usn_journal(&mut self) -> Result<ntfs_win32::UsnJournalData> {
        Ok(self.reader.usn_query()?)
    }

    /// 从指定 USN 开始读取一批变更记录。
    ///
    /// `since` 为 `None` 时从日志当前末尾开始，只返回之后的新事件；
    /// 起点早于 `first_usn` 时从 `first_usn` 开始并把 `wrapped` 置为 `true`。
    /// 缓冲区不足时返回的事件可能为空，`next_usn` 可用于扩大缓冲后重试。
    pub fn scan_usn(
        &mut self,
        since: Option<i64>,
        options: UsnReadOptions,
        buffer: &mut [u8],
    ) -> Result<UsnBatch> {
        let journal = self.reader.usn_query()?;
        let requested = since.unwrap_or(journal.next_usn);
        let start = requested
            .max(journal.first_usn)
            .min(journal.next_usn);
        let wrapped = requested < journal.first_usn;
        let cursor = UsnCursor {
            journal_id: journal.journal_id,
            next_usn: start,
        };

        let read = self.reader.usn_read(&cursor, options, buffer)?;
        let mut events = Vec::new();

        for record in UsnRecordIter::new(read.records) {
            let record = record?;

            events.push(UsnEvent {
                usn: record.usn,
                timestamp: record.timestamp,
                reason: record.reason,
                file_id: record.file_reference,
                parent_file_id: record.parent_file_reference,
                name: record.name_lossy(),
                file_attributes: record.file_attributes,
            });
        }

        Ok(UsnBatch {
            journal_id: journal.journal_id,
            first_usn: journal.first_usn,
            next_usn: read.next_usn,
            wrapped,
            events,
        })
    }
}
