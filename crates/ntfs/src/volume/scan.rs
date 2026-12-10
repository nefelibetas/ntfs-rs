use ntfs_core::UsnRecordIter;
use ntfs_win32::{RawVolume, UsnCursor, UsnReadOptions};

use crate::error::{Error, Result};
use crate::file::FileInfo;
use crate::usn::{UsnBatch, UsnEvent};

use super::{NtfsVolume, ReadAt, RecoveryStatus};

/// `$LogFile` 页面大小。
pub const LOG_PAGE_SIZE: usize = 4096;

/// `$LogFile` 页面类型。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogPageKind {
    Restart,
    Record,
}

impl<R: ReadAt> NtfsVolume<R> {
    /// 扫描 `$LogFile` 的 4 KiB 页面。
    ///
    /// 回调收到页面偏移、类型和原始页面字节；只识别 `RSTR` 和 `RCRD`。
    pub fn scan_log_pages<F>(&mut self, mut visit: F) -> Result<()>
    where
        F: FnMut(&mut NtfsVolume<R>, u64, LogPageKind, &[u8]) -> Result<()>,
    {
        let stream = self.open_log_file()?;
        let size = stream.size();
        let mut offset = 0u64;
        let mut page = vec![0u8; LOG_PAGE_SIZE];

        while offset.saturating_add(LOG_PAGE_SIZE as u64) <= size {
            let read = stream.read(self, offset, &mut page)?;

            if read < LOG_PAGE_SIZE {
                break;
            }

            let kind = match &page[..4] {
                b"RSTR" => Some(LogPageKind::Restart),
                b"RCRD" => Some(LogPageKind::Record),
                _ => None,
            };

            if let Some(kind) = kind {
                visit(self, offset, kind, &page)?;
            }

            offset += LOG_PAGE_SIZE as u64;
        }

        Ok(())
    }

    /// 按 USN 事件的文件引用读取当前文件信息。
    ///
    /// 事件可能指向已删除或已复用的记录；序列号不匹配时返回
    /// `StaleReference`。
    pub fn usn_event_info(&mut self, event: &UsnEvent) -> Result<FileInfo> {
        let reference = event.file_reference().ok_or(Error::Unsupported {
            feature: "128 位 USN 文件 ID",
        })?;

        self.file_info_at(reference)
    }

    /// 按 USN 事件的文件引用计算恢复簇占用状态。
    pub fn usn_event_recovery_status(
        &mut self,
        event: &UsnEvent,
    ) -> Result<RecoveryStatus> {
        let reference = event.file_reference().ok_or(Error::Unsupported {
            feature: "128 位 USN 文件 ID",
        })?;

        self.recovery_status(reference)
    }
}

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

    /// 自动扩大缓冲区并收集当前可用的 USN 记录。
    ///
    /// 从 `since` 开始连续读取多批，直到没有新记录或 `next_usn` 不再前进。
    /// 这可能返回大量事件，调用方应自行限制用途。
    pub fn scan_usn_collect(
        &mut self,
        since: Option<i64>,
        options: UsnReadOptions,
    ) -> Result<UsnBatch> {
        const INITIAL_BUFFER: usize = 64 * 1024;
        const MAX_BUFFER: usize = 1024 * 1024;

        let mut buffer_size = INITIAL_BUFFER;
        let mut cursor = since;
        let mut events = Vec::new();
        let mut journal_id = 0;
        let mut first_usn = 0;
        let mut wrapped = false;
        let mut next_usn;
        let mut first_batch = true;
        let mut grew = false;

        loop {
            let mut buffer = vec![0u8; buffer_size];
            let requested = cursor;
            let batch = self.scan_usn(cursor, options, &mut buffer)?;

            if first_batch {
                journal_id = batch.journal_id;
                first_usn = batch.first_usn;
                first_batch = false;
            }

            wrapped |= batch.wrapped;
            next_usn = batch.next_usn;

            if batch.events.is_empty() {
                if let Some(requested) = requested
                    && batch.next_usn == requested
                    && !grew
                    && buffer_size < MAX_BUFFER
                {
                    buffer_size *= 2;
                    grew = true;
                    continue;
                }

                break;
            }

            let no_progress = requested.is_some_and(|value| batch.next_usn <= value);
            events.extend(batch.events);

            if no_progress {
                break;
            }

            cursor = Some(batch.next_usn);
            grew = false;
        }

        Ok(UsnBatch {
            journal_id,
            first_usn,
            next_usn,
            wrapped,
            events,
        })
    }
}
