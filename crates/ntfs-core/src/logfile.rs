//! NTFS `$LogFile` 页面与记录头解析。
//!
//! 这里只解析页面头、重启区和日志记录头，不做 redo/undo 重放。
//! 调用方需要先对页面应用 USA fixup。

use crate::error::{Error, Result};
use crate::util::{slice, u16_at, u32_at, u64_at};

const RESTART_HEADER_SIZE: usize = 0x1E;
const RESTART_AREA_SIZE: usize = 0x30;
const RECORD_PAGE_HEADER_SIZE: usize = 0x40;
const LOG_RECORD_HEADER_SIZE: usize = 0x30;

/// `$LogFile` 重启页头。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RestartPage {
    pub chkdsk_lsn: u64,
    pub system_page_size: u32,
    pub log_page_size: u32,
    pub restart_area_offset: u16,
    pub minor_version: i16,
    pub major_version: i16,
    pub area: RestartArea,
}

impl RestartPage {
    /// 解析已经应用 fixup 的 `RSTR` 页面。
    pub fn parse(page: &[u8]) -> Result<Self> {
        if slice(page, 0, 4, "restart page magic")? != b"RSTR" {
            return Err(Error::InvalidSignature {
                context: "restart page",
                expected: b"RSTR",
            });
        }

        if page.len() < RESTART_HEADER_SIZE {
            return Err(Error::Truncated {
                context: "restart page header",
                offset: 0,
                needed: RESTART_HEADER_SIZE,
            });
        }

        let chkdsk_lsn = u64_at(page, 0x08, "restart page")?;
        let system_page_size = u32_at(page, 0x10, "restart page")?;
        let log_page_size = u32_at(page, 0x14, "restart page")?;
        let restart_area_offset = u16_at(page, 0x18, "restart page")?;
        let minor_version = u16_at(page, 0x1A, "restart page")? as i16;
        let major_version = u16_at(page, 0x1C, "restart page")? as i16;

        let offset = restart_area_offset as usize;
        let area = RestartArea::parse(slice(page, offset, RESTART_AREA_SIZE, "restart area")?)?;

        Ok(Self {
            chkdsk_lsn,
            system_page_size,
            log_page_size,
            restart_area_offset,
            minor_version,
            major_version,
            area,
        })
    }
}

/// `$LogFile` 重启区。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RestartArea {
    pub current_lsn: u64,
    pub log_clients: u16,
    pub client_free_list: u16,
    pub client_in_use_list: u16,
    pub flags: u16,
    pub seq_number_bits: u32,
    pub restart_area_length: u16,
    pub client_array_offset: u16,
    pub file_size: u64,
    pub last_lsn_data_length: u32,
    pub log_record_header_length: u16,
    pub log_page_data_offset: u16,
    pub restart_log_open_count: u32,
}

impl RestartArea {
    fn parse(value: &[u8]) -> Result<Self> {
        Ok(Self {
            current_lsn: u64_at(value, 0x00, "restart area")?,
            log_clients: u16_at(value, 0x08, "restart area")?,
            client_free_list: u16_at(value, 0x0A, "restart area")?,
            client_in_use_list: u16_at(value, 0x0C, "restart area")?,
            flags: u16_at(value, 0x0E, "restart area")?,
            seq_number_bits: u32_at(value, 0x10, "restart area")?,
            restart_area_length: u16_at(value, 0x14, "restart area")?,
            client_array_offset: u16_at(value, 0x16, "restart area")?,
            file_size: u64_at(value, 0x18, "restart area")?,
            last_lsn_data_length: u32_at(value, 0x20, "restart area")?,
            log_record_header_length: u16_at(value, 0x24, "restart area")?,
            log_page_data_offset: u16_at(value, 0x26, "restart area")?,
            restart_log_open_count: u32_at(value, 0x28, "restart area")?,
        })
    }
}

/// `$LogFile` 记录页头。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecordPage {
    pub flags: u32,
    pub page_count: u16,
    pub page_position: u16,
    pub next_record_offset: u16,
    pub last_end_lsn: u64,
    pub file_offset: u32,
}

impl RecordPage {
    /// 解析已经应用 fixup 的 `RCRD` 页面。
    pub fn parse(page: &[u8]) -> Result<Self> {
        if page.len() < RECORD_PAGE_HEADER_SIZE {
            return Err(Error::Truncated {
                context: "record page header",
                offset: 0,
                needed: RECORD_PAGE_HEADER_SIZE,
            });
        }

        if slice(page, 0, 4, "record page magic")? != b"RCRD" {
            return Err(Error::InvalidSignature {
                context: "record page",
                expected: b"RCRD",
            });
        }

        Ok(Self {
            flags: u32_at(page, 0x10, "record page")?,
            page_count: u16_at(page, 0x14, "record page")?,
            page_position: u16_at(page, 0x16, "record page")?,
            next_record_offset: u16_at(page, 0x18, "record page")?,
            last_end_lsn: u64_at(page, 0x20, "record page")?,
            file_offset: u32_at(page, 0x3C, "record page")?,
        })
    }
}

/// 一条日志记录头。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LogRecord<'a> {
    pub this_lsn: u64,
    pub client_previous_lsn: u64,
    pub client_undo_next_lsn: u64,
    pub client_data_length: u32,
    pub client_sequence: u16,
    pub client_index: u16,
    pub record_type: u32,
    pub transaction_id: u32,
    pub flags: u16,
    pub client_data: &'a [u8],
}

impl<'a> LogRecord<'a> {
    /// 解析从记录页数据区开始的日志记录。
    pub fn parse(bytes: &'a [u8]) -> Result<Self> {
        Self::parse_with_header_length(bytes, LOG_RECORD_HEADER_SIZE)
    }

    /// 使用重启区声明的日志记录头长度解析。
    pub fn parse_with_header_length(
        bytes: &'a [u8],
        header_length: usize,
    ) -> Result<Self> {
        if header_length < LOG_RECORD_HEADER_SIZE {
            return Err(Error::InvalidField {
                context: "log record header length",
                offset: 0x24,
            });
        }

        if bytes.len() < header_length {
            return Err(Error::Truncated {
                context: "log record header",
                offset: 0,
                needed: header_length,
            });
        }

        let client_data_length = u32_at(bytes, 0x18, "log record")?;
        let data_length = client_data_length as usize;
        let data_start = header_length;
        let client_data = slice(bytes, data_start, data_length, "log record data")?;

        Ok(Self {
            this_lsn: u64_at(bytes, 0x00, "log record")?,
            client_previous_lsn: u64_at(bytes, 0x08, "log record")?,
            client_undo_next_lsn: u64_at(bytes, 0x10, "log record")?,
            client_data_length,
            client_sequence: u16_at(bytes, 0x1C, "log record")?,
            client_index: u16_at(bytes, 0x1E, "log record")?,
            record_type: u32_at(bytes, 0x20, "log record")?,
            transaction_id: u32_at(bytes, 0x24, "log record")?,
            flags: u16_at(bytes, 0x28, "log record")?,
            client_data,
        })
    }
}

/// 解析一个记录页中的连续日志记录。
///
/// `page` 必须已经应用 fixup；`page_header.next_record_offset` 为 0 时
/// 视为空页。日志记录按 8 字节对齐向后推进。
pub fn parse_page_records<'a>(
    page: &'a [u8],
    page_header: &RecordPage,
    area: &RestartArea,
) -> Result<Vec<LogRecord<'a>>> {
    let header_length = area.log_record_header_length as usize;

    if header_length < LOG_RECORD_HEADER_SIZE {
        return Err(Error::InvalidField {
            context: "log record header length",
            offset: 0x24,
        });
    }

    let end = page_header.next_record_offset as usize;
    if end == 0 || end > page.len() {
        return Ok(Vec::new());
    }

    let mut offset = area.log_page_data_offset as usize;
    if offset < header_length || offset >= end {
        return Ok(Vec::new());
    }

    let mut records = Vec::new();

    while offset + header_length <= end {
        let record = LogRecord::parse_with_header_length(&page[offset..end], header_length)?;
        let record_length = header_length
            .checked_add(record.client_data_length as usize)
            .ok_or(Error::Overflow {
                context: "log record length",
            })?
            .next_multiple_of(8);
        let next = offset.checked_add(record_length).ok_or(Error::Overflow {
            context: "log record offset",
        })?;

        if next > end || next <= offset {
            break;
        }

        records.push(record);
        offset = next;
    }

    Ok(records)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put_u16(bytes: &mut [u8], offset: usize, value: u16) {
        bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u64(bytes: &mut [u8], offset: usize, value: u64) {
        bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }

    #[test]
    fn parses_restart_page() {
        let mut page = vec![0u8; 4096];
        page[..4].copy_from_slice(b"RSTR");
        put_u64(&mut page, 0x08, 11);
        put_u32(&mut page, 0x10, 4096);
        put_u32(&mut page, 0x14, 4096);
        put_u16(&mut page, 0x18, 0x28);
        put_u16(&mut page, 0x1A, 1);
        put_u16(&mut page, 0x1C, 1);

        let area = 0x28;
        put_u64(&mut page, area, 22);
        put_u16(&mut page, area + 0x08, 1);
        put_u64(&mut page, area + 0x18, 0x1000_0000);
        put_u32(&mut page, area + 0x28, 7);

        let parsed = RestartPage::parse(&page).expect("重启页应能解析");
        assert_eq!(parsed.chkdsk_lsn, 11);
        assert_eq!(parsed.area.current_lsn, 22);
        assert_eq!(parsed.area.file_size, 0x1000_0000);
        assert_eq!(parsed.area.restart_log_open_count, 7);
    }

    #[test]
    fn parses_record_page_and_log_record() {
        let mut page = vec![0u8; 4096];
        page[..4].copy_from_slice(b"RCRD");
        put_u32(&mut page, 0x10, 1);
        put_u16(&mut page, 0x14, 2);
        put_u16(&mut page, 0x16, 1);
        put_u16(&mut page, 0x18, 0x40);
        put_u64(&mut page, 0x20, 33);
        put_u32(&mut page, 0x3C, 0x1000);

        let parsed = RecordPage::parse(&page).expect("记录页应能解析");
        assert_eq!(parsed.page_count, 2);
        assert_eq!(parsed.page_position, 1);
        assert_eq!(parsed.next_record_offset, 0x40);
        assert_eq!(parsed.last_end_lsn, 33);

        let mut record = vec![0u8; 0x34];
        put_u64(&mut record, 0x00, 44);
        put_u64(&mut record, 0x08, 43);
        put_u64(&mut record, 0x10, 45);
        put_u32(&mut record, 0x18, 4);
        put_u16(&mut record, 0x1C, 1);
        put_u16(&mut record, 0x1E, 0);
        put_u32(&mut record, 0x20, 1);
        put_u32(&mut record, 0x24, 9);
        put_u16(&mut record, 0x28, 1);
        record[0x30..].copy_from_slice(b"data");

        let parsed = LogRecord::parse(&record).expect("日志记录应能解析");
        assert_eq!(parsed.this_lsn, 44);
        assert_eq!(parsed.client_data_length, 4);
        assert_eq!(parsed.client_data, b"data");
    }

    #[test]
    fn iterates_page_log_records() {
        let mut page = vec![0u8; 4096];
        let mut record = vec![0u8; 0x34];
        put_u64(&mut record, 0x00, 44);
        put_u64(&mut record, 0x08, 43);
        put_u64(&mut record, 0x10, 45);
        put_u32(&mut record, 0x18, 4);
        put_u32(&mut record, 0x20, 1);
        record[0x30..].copy_from_slice(b"data");
        page[0x40..0x40 + record.len()].copy_from_slice(&record);

        let area = RestartArea {
            current_lsn: 44,
            log_clients: 1,
            client_free_list: 0xFFFF,
            client_in_use_list: 0,
            flags: 0,
            seq_number_bits: 0,
            restart_area_length: 0x30,
            client_array_offset: 0x30,
            file_size: 4096,
            last_lsn_data_length: 0,
            log_record_header_length: 0x30,
            log_page_data_offset: 0x40,
            restart_log_open_count: 1,
        };
        let header = RecordPage {
            flags: 0,
            page_count: 1,
            page_position: 0,
            next_record_offset: 0x78,
            last_end_lsn: 44,
            file_offset: 0,
        };

        let records =
            parse_page_records(&page, &header, &area).expect("页内日志记录应能解析");
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].this_lsn, 44);
        assert_eq!(records[0].client_data, b"data");
    }

    #[test]
    fn rejects_bad_signature() {
        let page = vec![0u8; 4096];
        assert!(matches!(
            RestartPage::parse(&page),
            Err(Error::InvalidSignature { .. })
        ));
        assert!(matches!(
            RecordPage::parse(&page),
            Err(Error::InvalidSignature { .. })
        ));
    }
}
