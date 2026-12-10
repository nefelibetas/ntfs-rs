use crate::error::{Error, Result};
use crate::filename::{FileName, StandardInformation};
use crate::runlist::Runlist;
use crate::util::{i64_at, slice, u16_at, u32_at, u64_at, u8_at, utf16_lossy};

pub const ATTRIBUTE_STANDARD_INFORMATION: u32 = 0x10;
pub const ATTRIBUTE_ATTRIBUTE_LIST: u32 = 0x20;
pub const ATTRIBUTE_FILE_NAME: u32 = 0x30;
pub const ATTRIBUTE_VOLUME_NAME: u32 = 0x60;
pub const ATTRIBUTE_VOLUME_INFORMATION: u32 = 0x70;
pub const ATTRIBUTE_DATA: u32 = 0x80;
pub const ATTRIBUTE_INDEX_ROOT: u32 = 0x90;
pub const ATTRIBUTE_INDEX_ALLOCATION: u32 = 0xA0;
pub const ATTRIBUTE_BITMAP: u32 = 0xB0;
pub const ATTRIBUTE_REPARSE_POINT: u32 = 0xC0;
pub const ATTRIBUTE_END: u32 = 0xFFFF_FFFF;

const COMMON_HEADER_SIZE: usize = 0x10;
const RESIDENT_HEADER_SIZE: usize = 0x18;
const NON_RESIDENT_HEADER_SIZE: usize = 0x40;

/// 属性的值布局。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttributeData {
    Resident {
        value_length: u32,
        value_offset: u16,
        indexed: bool,
    },
    NonResident {
        lowest_vcn: i64,
        highest_vcn: i64,
        runlist_offset: u16,
        compression_unit: u16,
        allocated_size: u64,
        data_size: u64,
        initialized_size: u64,
        compressed_size: Option<u64>,
    },
}

/// 属性头中与具体值布局无关的公共字段。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttributeHeader {
    pub type_code: u32,
    pub length: u32,
    pub flags: u16,
    pub attribute_id: u16,
    pub name_length: u8,
    pub name_offset: u16,
    pub data: AttributeData,
}

/// 一个已解析的属性，借用所属 MFT 记录的字节。
#[derive(Clone, Debug)]
pub struct Attribute<'a> {
    raw: &'a [u8],
    header: AttributeHeader,
    name: &'a [u8],
    value: Option<&'a [u8]>,
    runlist_bytes: Option<&'a [u8]>,
}

impl<'a> Attribute<'a> {
    pub(crate) fn parse(source: &'a [u8], offset: usize, end: usize) -> Result<Self> {
        if offset >= end {
            return Err(Error::Truncated {
                context: "attribute",
                offset,
                needed: COMMON_HEADER_SIZE,
            });
        }

        let type_code = u32_at(source, offset, "attribute")?;
        if type_code == ATTRIBUTE_END {
            return Err(Error::InvalidField {
                context: "attribute",
                offset,
            });
        }

        let length_offset = offset
            .checked_add(4)
            .ok_or(Error::Overflow { context: "attribute" })?;
        let length = u32_at(source, length_offset, "attribute")? as usize;

        if length < COMMON_HEADER_SIZE || !length.is_multiple_of(8) {
            return Err(Error::InvalidField {
                context: "attribute length",
                offset,
            });
        }

        let attribute_end = offset
            .checked_add(length)
            .ok_or(Error::Overflow { context: "attribute" })?;
        if attribute_end > end {
            return Err(Error::Truncated {
                context: "attribute",
                offset,
                needed: length,
            });
        }

        let raw = slice(source, offset, length, "attribute")?;

        let non_resident = u8_at(raw, 0x08, "attribute")?;
        let name_length = u8_at(raw, 0x09, "attribute")?;
        let name_offset = u16_at(raw, 0x0A, "attribute")?;
        let flags = u16_at(raw, 0x0C, "attribute")?;
        let attribute_id = u16_at(raw, 0x0E, "attribute")?;

        let header_size = match non_resident {
            0 => RESIDENT_HEADER_SIZE,
            1 => NON_RESIDENT_HEADER_SIZE,
            _ => {
                return Err(Error::InvalidField {
                    context: "attribute non-resident flag",
                    offset: 0x08,
                });
            }
        };

        if raw.len() < header_size {
            return Err(Error::Truncated {
                context: "attribute header",
                offset,
                needed: header_size,
            });
        }

        let name = if name_length == 0 {
            &raw[..0]
        } else {
            if (name_offset as usize) < header_size {
                return Err(Error::InvalidField {
                    context: "attribute name offset",
                    offset: 0x0A,
                });
            }

            slice(
                raw,
                name_offset as usize,
                name_length as usize * 2,
                "attribute name",
            )?
        };

        let (data, value, runlist_bytes) = if non_resident == 0 {
            let value_length = u32_at(raw, 0x10, "attribute")?;
            let value_offset = u16_at(raw, 0x14, "attribute")?;
            let indexed = u8_at(raw, 0x16, "attribute")? != 0;

            let value_end = (value_offset as usize)
                .checked_add(value_length as usize)
                .ok_or(Error::Overflow {
                    context: "attribute value",
                })?;
            if value_end > raw.len() {
                return Err(Error::Truncated {
                    context: "resident attribute value",
                    offset: value_offset as usize,
                    needed: value_length as usize,
                });
            }

            if value_length > 0 && (value_offset as usize) < header_size {
                return Err(Error::InvalidField {
                    context: "attribute value offset",
                    offset: 0x14,
                });
            }

            let value = slice(
                raw,
                value_offset as usize,
                value_length as usize,
                "resident attribute value",
            )?;

            (
                AttributeData::Resident {
                    value_length,
                    value_offset,
                    indexed,
                },
                Some(value),
                None,
            )
        } else {
            let lowest_vcn = i64_at(raw, 0x10, "attribute")?;
            let highest_vcn = i64_at(raw, 0x18, "attribute")?;
            let runlist_offset = u16_at(raw, 0x20, "attribute")?;
            let compression_unit = u16_at(raw, 0x22, "attribute")?;
            let allocated_size = u64_at(raw, 0x28, "attribute")?;
            let data_size = u64_at(raw, 0x30, "attribute")?;
            let initialized_size = u64_at(raw, 0x38, "attribute")?;
            let compressed_size = if raw.len() >= 0x48 {
                Some(u64_at(raw, 0x40, "attribute")?)
            } else {
                None
            };

            if lowest_vcn < 0 || highest_vcn < lowest_vcn {
                return Err(Error::InvalidField {
                    context: "attribute VCN range",
                    offset: 0x10,
                });
            }

            if initialized_size > data_size {
                return Err(Error::InvalidField {
                    context: "attribute initialized size",
                    offset: 0x38,
                });
            }

            let runlist_start = runlist_offset as usize;
            if runlist_start < header_size || runlist_start >= raw.len() {
                return Err(Error::InvalidField {
                    context: "attribute runlist offset",
                    offset: 0x20,
                });
            }

            let runlist_bytes = slice(
                raw,
                runlist_start,
                raw.len() - runlist_start,
                "attribute runlist",
            )?;

            (
                AttributeData::NonResident {
                    lowest_vcn,
                    highest_vcn,
                    runlist_offset,
                    compression_unit,
                    allocated_size,
                    data_size,
                    initialized_size,
                    compressed_size,
                },
                None,
                Some(runlist_bytes),
            )
        };

        Ok(Self {
            raw,
            header: AttributeHeader {
                type_code,
                length: length as u32,
                flags,
                attribute_id,
                name_length,
                name_offset,
                data,
            },
            name,
            value,
            runlist_bytes,
        })
    }

    pub fn raw(&self) -> &'a [u8] {
        self.raw
    }

    pub fn header(&self) -> &AttributeHeader {
        &self.header
    }

    /// 属性名的 UTF-16LE 字节；无名属性返回空切片。
    pub fn name_bytes(&self) -> &'a [u8] {
        self.name
    }

    pub fn name_lossy(&self) -> String {
        utf16_lossy(self.name)
    }

    pub fn is_unnamed(&self) -> bool {
        self.name.is_empty()
    }

    /// 驻留属性的值；非驻留属性返回 `None`。
    pub fn resident_value(&self) -> Option<&'a [u8]> {
        self.value
    }

    /// 解析非驻留属性的数据运行列表；驻留属性返回 `Ok(None)`。
    pub fn runlist(&self) -> Result<Option<Runlist>> {
        match self.header.data {
            AttributeData::Resident { .. } => Ok(None),
            AttributeData::NonResident { lowest_vcn, .. } => {
                let bytes = self.runlist_bytes.ok_or(Error::InvalidField {
                    context: "attribute runlist",
                    offset: 0,
                })?;

                Runlist::parse(bytes, lowest_vcn as u64).map(Some)
            }
        }
    }

    pub fn as_file_name(&self) -> Result<FileName<'a>> {
        if self.header.type_code != ATTRIBUTE_FILE_NAME {
            return Err(Error::InvalidField {
                context: "attribute type",
                offset: 0,
            });
        }

        let value = self.value.ok_or(Error::Unsupported {
            feature: "非驻留 FILE_NAME",
        })?;

        FileName::parse(value)
    }

    pub fn as_standard_information(&self) -> Result<StandardInformation> {
        if self.header.type_code != ATTRIBUTE_STANDARD_INFORMATION {
            return Err(Error::InvalidField {
                context: "attribute type",
                offset: 0,
            });
        }

        let value = self.value.ok_or(Error::Unsupported {
            feature: "非驻留 STANDARD_INFORMATION",
        })?;

        StandardInformation::parse(value)
    }
}

/// 逐条解析 MFT 记录中的属性，直到 0xFFFFFFFF 结束标记。
#[derive(Clone, Debug)]
pub struct AttributeIter<'a> {
    source: &'a [u8],
    offset: usize,
    end: usize,
    done: bool,
}

impl<'a> AttributeIter<'a> {
    pub(crate) fn new(source: &'a [u8], offset: usize, end: usize) -> Self {
        Self {
            source,
            offset,
            end,
            done: false,
        }
    }
}

impl<'a> Iterator for AttributeIter<'a> {
    type Item = Result<Attribute<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }

        let type_end = self.offset.checked_add(4);
        if type_end.is_none_or(|value| value > self.end) {
            self.done = true;
            return Some(Err(Error::Truncated {
                context: "attribute type",
                offset: self.offset,
                needed: 4,
            }));
        }

        let type_code = match u32_at(self.source, self.offset, "attribute type") {
            Ok(value) => value,
            Err(error) => {
                self.done = true;
                return Some(Err(error));
            }
        };

        if type_code == ATTRIBUTE_END {
            self.done = true;
            return None;
        }

        match Attribute::parse(self.source, self.offset, self.end) {
            Ok(attribute) => {
                let next = self.offset.checked_add(attribute.raw().len());

                match next {
                    Some(next) if next > self.offset => {
                        self.offset = next;
                        Some(Ok(attribute))
                    }
                    _ => {
                        self.done = true;
                        Some(Err(Error::Overflow { context: "attribute" }))
                    }
                }
            }
            Err(error) => {
                self.done = true;
                Some(Err(error))
            }
        }
    }
}
