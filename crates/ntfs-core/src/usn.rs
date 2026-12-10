use crate::error::{Error, Result};
use crate::filename::FileReference;
use crate::util::{i64_at, slice, u16_at, u32_at, u64_at, utf16_lossy};

/// `USN_RECORD_V3` 里的 128 位文件 ID。
///
/// NTFS 只使用低 64 位（48 位记录号 + 16 位序列号），高 64 位为 0；
/// 其他文件系统可能使用完整的 128 位。
#[derive(Clone, Copy, Debug, Default, Hash, PartialEq, Eq)]
pub struct FileId {
    pub low: u64,
    pub high: u64,
}

impl FileId {
    pub fn from_u64(low: u64) -> Self {
        Self { low, high: 0 }
    }

    pub fn record_number(&self) -> u64 {
        self.low & 0x0000_FFFF_FFFF_FFFF
    }

    pub fn sequence_number(&self) -> u16 {
        (self.low >> 48) as u16
    }

    /// 转换成 NTFS 的 64 位文件引用；高 64 位非零时无法表示。
    pub fn to_file_reference(&self) -> Option<FileReference> {
        if self.high == 0 {
            Some(FileReference::from_raw(self.low))
        } else {
            None
        }
    }
}

/// 一条 USN 变更记录。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UsnRecord<'a> {
    pub major_version: u16,
    pub minor_version: u16,
    pub file_reference: FileId,
    pub parent_file_reference: FileId,
    pub usn: i64,
    /// FILETIME（100ns，自 1601-01-01）。
    pub timestamp: u64,
    pub reason: u32,
    pub source_info: u32,
    pub security_id: u32,
    pub file_attributes: u32,
    /// UTF-16LE 文件名。
    pub name: &'a [u8],
}

impl UsnRecord<'_> {
    pub fn name_lossy(&self) -> String {
        utf16_lossy(self.name)
    }

    pub fn is_directory(&self) -> bool {
        self.file_attributes & 0x10 != 0
    }
}

/// 遍历一批连续的 USN 记录。
#[derive(Clone, Debug)]
pub struct UsnRecordIter<'a> {
    source: &'a [u8],
    offset: usize,
    done: bool,
}

impl<'a> UsnRecordIter<'a> {
    pub fn new(source: &'a [u8]) -> Self {
        Self {
            source,
            offset: 0,
            done: false,
        }
    }
}

impl<'a> Iterator for UsnRecordIter<'a> {
    type Item = Result<UsnRecord<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done || self.offset >= self.source.len() {
            return None;
        }

        let record_length = match u32_at(self.source, self.offset, "USN record") {
            Ok(value) => value as usize,
            Err(error) => {
                self.done = true;
                return Some(Err(error));
            }
        };

        if record_length == 0 {
            self.done = true;
            return Some(Err(Error::InvalidField {
                context: "USN record length",
                offset: self.offset,
            }));
        }

        if !record_length.is_multiple_of(8) {
            self.done = true;
            return Some(Err(Error::InvalidField {
                context: "USN record alignment",
                offset: self.offset,
            }));
        }

        let record_end = match self.offset.checked_add(record_length) {
            Some(value) if value <= self.source.len() => value,
            _ => {
                self.done = true;
                return Some(Err(Error::Truncated {
                    context: "USN record",
                    offset: self.offset,
                    needed: record_length,
                }));
            }
        };

        let record = match slice(self.source, self.offset, record_length, "USN record") {
            Ok(value) => value,
            Err(error) => {
                self.done = true;
                return Some(Err(error));
            }
        };

        let major_version = match u16_at(record, 0x04, "USN record") {
            Ok(value) => value,
            Err(error) => {
                self.done = true;
                return Some(Err(error));
            }
        };
        let minor_version = match u16_at(record, 0x06, "USN record") {
            Ok(value) => value,
            Err(error) => {
                self.done = true;
                return Some(Err(error));
            }
        };

        let parsed = match major_version {
            2 => parse_v2(record, major_version, minor_version),
            3 => parse_v3(record, major_version, minor_version),
            _ => {
                self.done = true;
                return Some(Err(Error::Unsupported {
                    feature: "USN 记录版本",
                }));
            }
        };

        match parsed {
            Ok(value) => {
                self.offset = record_end;
                Some(Ok(value))
            }
            Err(error) => {
                self.done = true;
                Some(Err(error))
            }
        }
    }
}

fn parse_v2<'a>(record: &'a [u8], major: u16, minor: u16) -> Result<UsnRecord<'a>> {
    const HEADER_SIZE: usize = 0x3C;

    let name = parse_name(record, HEADER_SIZE, 0x38, 0x3A)?;

    Ok(UsnRecord {
        major_version: major,
        minor_version: minor,
        file_reference: FileId::from_u64(u64_at(record, 0x08, "USN_RECORD_V2")?),
        parent_file_reference: FileId::from_u64(u64_at(record, 0x10, "USN_RECORD_V2")?),
        usn: i64_at(record, 0x18, "USN_RECORD_V2")?,
        timestamp: u64_at(record, 0x20, "USN_RECORD_V2")?,
        reason: u32_at(record, 0x28, "USN_RECORD_V2")?,
        source_info: u32_at(record, 0x2C, "USN_RECORD_V2")?,
        security_id: u32_at(record, 0x30, "USN_RECORD_V2")?,
        file_attributes: u32_at(record, 0x34, "USN_RECORD_V2")?,
        name,
    })
}

fn parse_v3<'a>(record: &'a [u8], major: u16, minor: u16) -> Result<UsnRecord<'a>> {
    const HEADER_SIZE: usize = 0x4C;

    let name = parse_name(record, HEADER_SIZE, 0x48, 0x4A)?;

    Ok(UsnRecord {
        major_version: major,
        minor_version: minor,
        file_reference: FileId {
            low: u64_at(record, 0x08, "USN_RECORD_V3")?,
            high: u64_at(record, 0x10, "USN_RECORD_V3")?,
        },
        parent_file_reference: FileId {
            low: u64_at(record, 0x18, "USN_RECORD_V3")?,
            high: u64_at(record, 0x20, "USN_RECORD_V3")?,
        },
        usn: i64_at(record, 0x28, "USN_RECORD_V3")?,
        timestamp: u64_at(record, 0x30, "USN_RECORD_V3")?,
        reason: u32_at(record, 0x38, "USN_RECORD_V3")?,
        source_info: u32_at(record, 0x3C, "USN_RECORD_V3")?,
        security_id: u32_at(record, 0x40, "USN_RECORD_V3")?,
        file_attributes: u32_at(record, 0x44, "USN_RECORD_V3")?,
        name,
    })
}

fn parse_name(
    record: &[u8],
    header_size: usize,
    name_length_offset: usize,
    name_offset_offset: usize,
) -> Result<&[u8]> {
    let name_length = u16_at(record, name_length_offset, "USN record")? as usize;
    let name_offset = u16_at(record, name_offset_offset, "USN record")? as usize;

    if name_length > 0 && name_offset < header_size {
        return Err(Error::InvalidField {
            context: "USN file name offset",
            offset: name_offset_offset,
        });
    }

    if !name_length.is_multiple_of(2) {
        return Err(Error::InvalidField {
            context: "USN file name length",
            offset: name_length_offset,
        });
    }

    slice(record, name_offset, name_length, "USN file name")
}

/// 常用的 `USN_REASON_*` 位。
pub mod reason {
    pub const DATA_OVERWRITE: u32 = 0x0000_0001;
    pub const DATA_EXTEND: u32 = 0x0000_0002;
    pub const DATA_TRUNCATION: u32 = 0x0000_0004;
    pub const NAMED_DATA_OVERWRITE: u32 = 0x0000_0010;
    pub const NAMED_DATA_EXTEND: u32 = 0x0000_0020;
    pub const NAMED_DATA_TRUNCATION: u32 = 0x0000_0040;
    pub const FILE_CREATE: u32 = 0x0000_0100;
    pub const FILE_DELETE: u32 = 0x0000_0200;
    pub const EA_CHANGE: u32 = 0x0000_0400;
    pub const SECURITY_CHANGE: u32 = 0x0000_0800;
    pub const RENAME_OLD_NAME: u32 = 0x0000_1000;
    pub const RENAME_NEW_NAME: u32 = 0x0000_2000;
    pub const INDEXABLE_CHANGE: u32 = 0x0000_4000;
    pub const BASIC_INFO_CHANGE: u32 = 0x0000_8000;
    pub const HARD_LINK_CHANGE: u32 = 0x0001_0000;
    pub const COMPRESSION_CHANGE: u32 = 0x0002_0000;
    pub const ENCRYPTION_CHANGE: u32 = 0x0004_0000;
    pub const OBJECT_ID_CHANGE: u32 = 0x0008_0000;
    pub const REPARSE_POINT_CHANGE: u32 = 0x0010_0000;
    pub const STREAM_CHANGE: u32 = 0x0020_0000;
    pub const TRANSACTED_CHANGE: u32 = 0x0040_0000;
    pub const INTEGRITY_CHANGE: u32 = 0x0080_0000;
    pub const CLOSE: u32 = 0x8000_0000;
    pub const ALL: u32 = 0xFFFF_FFFF;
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

    fn v2_record(name: &str, usn: i64) -> Vec<u8> {
        let name_units: Vec<u16> = name.encode_utf16().collect();
        let length = (0x3C + name_units.len() * 2).next_multiple_of(8);
        let mut record = vec![0u8; length];

        put_u32(&mut record, 0x00, length as u32);
        put_u16(&mut record, 0x04, 2);
        put_u64(&mut record, 0x08, 7 | (3 << 48));
        put_u64(&mut record, 0x10, 5 | (1 << 48));
        put_u64(&mut record, 0x18, usn as u64);
        put_u64(&mut record, 0x20, 1234);
        put_u32(&mut record, 0x28, reason::FILE_CREATE | reason::CLOSE);
        put_u32(&mut record, 0x2C, 0);
        put_u32(&mut record, 0x30, 0);
        put_u32(&mut record, 0x34, 0x20);
        put_u16(&mut record, 0x38, (name_units.len() * 2) as u16);
        put_u16(&mut record, 0x3A, 0x3C);

        for (index, unit) in name_units.iter().enumerate() {
            put_u16(&mut record, 0x3C + index * 2, *unit);
        }

        record
    }

    fn v3_record(name: &str) -> Vec<u8> {
        let name_units: Vec<u16> = name.encode_utf16().collect();
        let length = (0x4C + name_units.len() * 2).next_multiple_of(8);
        let mut record = vec![0u8; length];

        put_u32(&mut record, 0x00, length as u32);
        put_u16(&mut record, 0x04, 3);
        put_u64(&mut record, 0x08, 42 | (9 << 48));
        put_u64(&mut record, 0x10, 1);
        put_u64(&mut record, 0x18, 5 | (1 << 48));
        put_u64(&mut record, 0x20, 0);
        put_u64(&mut record, 0x28, 999);
        put_u64(&mut record, 0x30, 5678);
        put_u32(&mut record, 0x38, reason::FILE_DELETE);
        put_u32(&mut record, 0x44, 0x10);
        put_u16(&mut record, 0x48, (name_units.len() * 2) as u16);
        put_u16(&mut record, 0x4A, 0x4C);

        for (index, unit) in name_units.iter().enumerate() {
            put_u16(&mut record, 0x4C + index * 2, *unit);
        }

        record
    }

    #[test]
    fn parses_v2_record() {
        let bytes = v2_record("a.txt", 123);
        let record = UsnRecordIter::new(&bytes)
            .next()
            .expect("应有记录")
            .expect("V2 记录应能解析");

        assert_eq!(record.major_version, 2);
        assert_eq!(record.file_reference.record_number(), 7);
        assert_eq!(record.file_reference.sequence_number(), 3);
        assert_eq!(record.parent_file_reference.record_number(), 5);
        assert_eq!(record.usn, 123);
        assert_eq!(record.timestamp, 1234);
        assert_eq!(record.name_lossy(), "a.txt");
        assert!(!record.is_directory());
    }

    #[test]
    fn parses_v3_record() {
        let bytes = v3_record("dir");
        let record = UsnRecordIter::new(&bytes)
            .next()
            .expect("应有记录")
            .expect("V3 记录应能解析");

        assert_eq!(record.major_version, 3);
        assert_eq!(record.file_reference.record_number(), 42);
        assert_eq!(record.file_reference.high, 1);
        assert_eq!(record.file_reference.to_file_reference(), None);
        assert_eq!(record.usn, 999);
        assert_eq!(record.name_lossy(), "dir");
        assert!(record.is_directory());
    }

    #[test]
    fn iterates_multiple_records() {
        let mut bytes = v2_record("one", 1);
        bytes.extend(v2_record("two", 2));

        let records: Vec<_> = UsnRecordIter::new(&bytes)
            .map(|record| record.expect("记录应能解析"))
            .collect();

        assert_eq!(records.len(), 2);
        assert_eq!(records[0].name_lossy(), "one");
        assert_eq!(records[1].name_lossy(), "two");
    }

    #[test]
    fn rejects_truncated_record() {
        let mut bytes = v2_record("a.txt", 123);
        bytes.pop();

        let error = UsnRecordIter::new(&bytes)
            .next()
            .expect("应有记录")
            .expect_err("截断记录应报错");

        assert!(matches!(error, Error::Truncated { .. }));
    }

    #[test]
    fn rejects_unknown_version() {
        let mut bytes = v2_record("a.txt", 123);
        put_u16(&mut bytes, 0x04, 4);

        let error = UsnRecordIter::new(&bytes)
            .next()
            .expect("应有记录")
            .expect_err("未知版本应报错");

        assert!(matches!(error, Error::Unsupported { .. }));
    }

    #[test]
    fn v2_file_id_converts_to_reference() {
        let id = FileId::from_u64(7 | (3 << 48));
        let reference = id.to_file_reference().expect("V2 ID 应能转换");

        assert_eq!(reference.record_number, 7);
        assert_eq!(reference.sequence_number, 3);
    }
}
