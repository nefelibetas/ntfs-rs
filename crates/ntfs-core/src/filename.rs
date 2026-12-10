use crate::error::{Error, Result};
use crate::util::{slice, u32_at, u64_at, u8_at, utf16_lossy};

/// NTFS 文件引用：低 48 位是记录号，高 16 位是序列号。
#[derive(Clone, Copy, Debug, Default, Hash, PartialEq, Eq)]
pub struct FileReference {
    pub record_number: u64,
    pub sequence_number: u16,
}

impl FileReference {
    const RECORD_NUMBER_MASK: u64 = 0x0000_FFFF_FFFF_FFFF;

    pub fn from_raw(raw: u64) -> Self {
        Self {
            record_number: raw & Self::RECORD_NUMBER_MASK,
            sequence_number: (raw >> 48) as u16,
        }
    }

    pub fn to_raw(self) -> u64 {
        (self.record_number & Self::RECORD_NUMBER_MASK)
            | ((self.sequence_number as u64) << 48)
    }
}

/// `FILE_NAME` 属性里的命名空间。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Namespace {
    Posix,
    Win32,
    Dos,
    Win32Dos,
}

impl Namespace {
    pub fn is_win32(self) -> bool {
        matches!(self, Self::Win32 | Self::Win32Dos)
    }
}

impl TryFrom<u8> for Namespace {
    type Error = Error;

    fn try_from(value: u8) -> Result<Self> {
        match value {
            0 => Ok(Self::Posix),
            1 => Ok(Self::Win32),
            2 => Ok(Self::Dos),
            3 => Ok(Self::Win32Dos),
            _ => Err(Error::InvalidField {
                context: "FILE_NAME namespace",
                offset: 0x41,
            }),
        }
    }
}

/// `$FILE_NAME` 属性。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileName<'a> {
    pub parent: FileReference,
    pub create_time: u64,
    pub modify_time: u64,
    pub mft_modify_time: u64,
    pub access_time: u64,
    pub allocated_size: u64,
    pub real_size: u64,
    pub flags: u32,
    pub reparse: u32,
    pub namespace: Namespace,
    name: &'a [u8],
}

impl<'a> FileName<'a> {
    const HEADER_SIZE: usize = 0x42;

    /// 解析 `FILE_NAME` 属性的值。
    pub fn parse(value: &'a [u8]) -> Result<Self> {
        if value.len() < Self::HEADER_SIZE {
            return Err(Error::Truncated {
                context: "FILE_NAME",
                offset: 0,
                needed: Self::HEADER_SIZE,
            });
        }

        let parent = FileReference::from_raw(u64_at(value, 0x00, "FILE_NAME")?);
        let create_time = u64_at(value, 0x08, "FILE_NAME")?;
        let modify_time = u64_at(value, 0x10, "FILE_NAME")?;
        let mft_modify_time = u64_at(value, 0x18, "FILE_NAME")?;
        let access_time = u64_at(value, 0x20, "FILE_NAME")?;
        let allocated_size = u64_at(value, 0x28, "FILE_NAME")?;
        let real_size = u64_at(value, 0x30, "FILE_NAME")?;
        let flags = u32_at(value, 0x38, "FILE_NAME")?;
        let reparse = u32_at(value, 0x3C, "FILE_NAME")?;

        let name_length = u8_at(value, 0x40, "FILE_NAME")? as usize;
        let namespace = Namespace::try_from(u8_at(value, 0x41, "FILE_NAME")?)?;
        let name = slice(value, Self::HEADER_SIZE, name_length * 2, "FILE_NAME name")?;

        Ok(Self {
            parent,
            create_time,
            modify_time,
            mft_modify_time,
            access_time,
            allocated_size,
            real_size,
            flags,
            reparse,
            namespace,
            name,
        })
    }

    pub fn name_bytes(&self) -> &'a [u8] {
        self.name
    }

    pub fn name_lossy(&self) -> String {
        utf16_lossy(self.name)
    }
}

/// `$STANDARD_INFORMATION` 属性中当前解析层需要的字段。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StandardInformation {
    pub create_time: u64,
    pub modify_time: u64,
    pub mft_modify_time: u64,
    pub access_time: u64,
    pub file_attributes: u32,
}

impl StandardInformation {
    const HEADER_SIZE: usize = 0x24;

    pub fn parse(value: &[u8]) -> Result<Self> {
        if value.len() < Self::HEADER_SIZE {
            return Err(Error::Truncated {
                context: "STANDARD_INFORMATION",
                offset: 0,
                needed: Self::HEADER_SIZE,
            });
        }

        Ok(Self {
            create_time: u64_at(value, 0x00, "STANDARD_INFORMATION")?,
            modify_time: u64_at(value, 0x08, "STANDARD_INFORMATION")?,
            mft_modify_time: u64_at(value, 0x10, "STANDARD_INFORMATION")?,
            access_time: u64_at(value, 0x18, "STANDARD_INFORMATION")?,
            file_attributes: u32_at(value, 0x20, "STANDARD_INFORMATION")?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file_name_value(name: &str) -> Vec<u8> {
        let mut value = vec![0u8; FileName::HEADER_SIZE];
        value[0x00..0x08].copy_from_slice(&(7u64 | (3u64 << 48)).to_le_bytes());
        value[0x38..0x3C].copy_from_slice(&0x20u32.to_le_bytes());
        value[0x40] = name.encode_utf16().count() as u8;
        value[0x41] = 1;
        for unit in name.encode_utf16() {
            value.extend_from_slice(&unit.to_le_bytes());
        }
        value
    }

    #[test]
    fn parses_file_name() {
        let value = file_name_value("hello.txt");
        let name = FileName::parse(&value).expect("FILE_NAME 应能解析");

        assert_eq!(
            name.parent,
            FileReference {
                record_number: 7,
                sequence_number: 3
            }
        );
        assert_eq!(name.namespace, Namespace::Win32);
        assert_eq!(name.flags, 0x20);
        assert_eq!(name.name_lossy(), "hello.txt");
    }

    #[test]
    fn parses_standard_information() {
        let mut value = vec![0u8; StandardInformation::HEADER_SIZE];
        value[0x00..0x08].copy_from_slice(&1u64.to_le_bytes());
        value[0x08..0x10].copy_from_slice(&2u64.to_le_bytes());
        value[0x10..0x18].copy_from_slice(&3u64.to_le_bytes());
        value[0x18..0x20].copy_from_slice(&4u64.to_le_bytes());
        value[0x20..0x24].copy_from_slice(&0x10u32.to_le_bytes());

        let info = StandardInformation::parse(&value).expect("STANDARD_INFORMATION 应能解析");

        assert_eq!(info.create_time, 1);
        assert_eq!(info.modify_time, 2);
        assert_eq!(info.mft_modify_time, 3);
        assert_eq!(info.access_time, 4);
        assert_eq!(info.file_attributes, 0x10);
    }
}
