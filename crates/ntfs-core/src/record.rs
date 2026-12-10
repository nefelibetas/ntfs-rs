use crate::attribute::AttributeIter;
use crate::error::{Error, Result};
use crate::util::{slice, u16_at, u32_at, u64_at};

/// FILE 记录头固定部分长度。
pub const FILE_RECORD_HEADER_SIZE: usize = 0x30;

/// MFT 记录头。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecordHeader {
    pub lsn: u64,
    pub sequence_number: u16,
    pub hard_link_count: u16,
    pub first_attribute_offset: u16,
    pub flags: u16,
    pub bytes_in_use: u32,
    pub bytes_allocated: u32,
    pub base_record: u64,
    pub next_attribute_id: u16,
    pub record_number: u32,
}

impl RecordHeader {
    pub fn is_in_use(&self) -> bool {
        self.flags & 0x0001 != 0
    }

    pub fn is_directory(&self) -> bool {
        self.flags & 0x0002 != 0
    }
}

/// 一条已应用 fixup 的 MFT 记录。
///
/// `MftRecord::parse` 不会自动做 USA fixup；调用方需要先从 `ntfs-win32`
/// 读入缓冲区，调用 `apply_fixup`，再解析。
#[derive(Clone, Debug)]
pub struct MftRecord<'a> {
    bytes: &'a [u8],
    header: RecordHeader,
}

impl<'a> MftRecord<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Self> {
        let magic = slice(bytes, 0, 4, "FILE record")?;
        if magic != b"FILE" {
            return Err(Error::InvalidSignature {
                context: "FILE record",
                expected: b"FILE",
            });
        }

        if bytes.len() < FILE_RECORD_HEADER_SIZE {
            return Err(Error::Truncated {
                context: "FILE record header",
                offset: 0,
                needed: FILE_RECORD_HEADER_SIZE,
            });
        }

        let lsn = u64_at(bytes, 0x08, "FILE record")?;
        let sequence_number = u16_at(bytes, 0x10, "FILE record")?;
        let hard_link_count = u16_at(bytes, 0x12, "FILE record")?;
        let first_attribute_offset = u16_at(bytes, 0x14, "FILE record")? as usize;
        let flags = u16_at(bytes, 0x16, "FILE record")?;
        let bytes_in_use = u32_at(bytes, 0x18, "FILE record")? as usize;
        let bytes_allocated = u32_at(bytes, 0x1C, "FILE record")? as usize;
        let base_record = u64_at(bytes, 0x20, "FILE record")?;
        let next_attribute_id = u16_at(bytes, 0x28, "FILE record")?;
        let record_number = u32_at(bytes, 0x2C, "FILE record")?;

        if first_attribute_offset < FILE_RECORD_HEADER_SIZE
            || !first_attribute_offset.is_multiple_of(8)
            || first_attribute_offset > bytes_in_use
        {
            return Err(Error::InvalidField {
                context: "FILE record first attribute offset",
                offset: 0x14,
            });
        }

        if bytes_in_use < FILE_RECORD_HEADER_SIZE
            || bytes_in_use > bytes_allocated
            || bytes_allocated > bytes.len()
        {
            return Err(Error::InvalidField {
                context: "FILE record size",
                offset: 0x18,
            });
        }

        Ok(Self {
            bytes,
            header: RecordHeader {
                lsn,
                sequence_number,
                hard_link_count,
                first_attribute_offset: first_attribute_offset as u16,
                flags,
                bytes_in_use: bytes_in_use as u32,
                bytes_allocated: bytes_allocated as u32,
                base_record,
                next_attribute_id,
                record_number,
            },
        })
    }

    pub fn header(&self) -> &RecordHeader {
        &self.header
    }

    pub fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    pub fn attributes(&self) -> AttributeIter<'a> {
        AttributeIter::new(
            self.bytes,
            self.header.first_attribute_offset as usize,
            self.header.bytes_in_use as usize,
        )
    }
}
