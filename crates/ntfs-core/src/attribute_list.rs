use crate::error::{Error, Result};
use crate::filename::FileReference;
use crate::util::{slice, u16_at, u32_at, u64_at, u8_at, utf16_lossy};

/// `ATTRIBUTE_LIST_ENTRY` 固定头部长度。
pub const ATTRIBUTE_LIST_HEADER_SIZE: usize = 0x1A;

/// `$ATTRIBUTE_LIST` 中的一条记录，指向某个属性的一个分片。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttributeListEntry<'a> {
    pub type_code: u32,
    pub length: u16,
    pub name: &'a [u8],
    pub lowest_vcn: u64,
    pub file_reference: FileReference,
    pub attribute_id: u16,
}

impl AttributeListEntry<'_> {
    pub fn is_unnamed(&self) -> bool {
        self.name.is_empty()
    }

    pub fn name_lossy(&self) -> String {
        utf16_lossy(self.name)
    }
}

/// 已解析的 `$ATTRIBUTE_LIST` 值。
#[derive(Clone, Debug)]
pub struct AttributeList<'a> {
    value: &'a [u8],
}

impl<'a> AttributeList<'a> {
    pub fn parse(value: &'a [u8]) -> Result<Self> {
        Ok(Self { value })
    }

    pub fn entries(&self) -> AttributeListIter<'a> {
        AttributeListIter {
            source: self.value,
            offset: 0,
            done: false,
        }
    }
}

/// 遍历 `$ATTRIBUTE_LIST` 中的条目。
#[derive(Clone, Debug)]
pub struct AttributeListIter<'a> {
    source: &'a [u8],
    offset: usize,
    done: bool,
}

impl<'a> Iterator for AttributeListIter<'a> {
    type Item = Result<AttributeListEntry<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done || self.offset >= self.source.len() {
            return None;
        }

        if self
            .offset
            .checked_add(4)
            .is_none_or(|value| value > self.source.len())
        {
            self.done = true;
            return Some(Err(Error::Truncated {
                context: "ATTRIBUTE_LIST",
                offset: self.offset,
                needed: 4,
            }));
        }

        let type_code = match u32_at(self.source, self.offset, "ATTRIBUTE_LIST") {
            Ok(value) => value,
            Err(error) => {
                self.done = true;
                return Some(Err(error));
            }
        };

        // 值末尾可能有零填充。
        if type_code == 0 {
            self.done = true;
            return None;
        }

        let length = match u16_at(self.source, self.offset + 4, "ATTRIBUTE_LIST") {
            Ok(value) => value as usize,
            Err(error) => {
                self.done = true;
                return Some(Err(error));
            }
        };

        if length == 0 {
            self.done = true;
            return None;
        }

        if length < ATTRIBUTE_LIST_HEADER_SIZE || !length.is_multiple_of(8) {
            self.done = true;
            return Some(Err(Error::InvalidField {
                context: "ATTRIBUTE_LIST entry length",
                offset: self.offset + 4,
            }));
        }

        let entry_end = match self.offset.checked_add(length) {
            Some(value) if value <= self.source.len() => value,
            _ => {
                self.done = true;
                return Some(Err(Error::Truncated {
                    context: "ATTRIBUTE_LIST entry",
                    offset: self.offset,
                    needed: length,
                }));
            }
        };

        let entry = match slice(self.source, self.offset, length, "ATTRIBUTE_LIST entry") {
            Ok(value) => value,
            Err(error) => {
                self.done = true;
                return Some(Err(error));
            }
        };

        let name_length = match u8_at(entry, 0x06, "ATTRIBUTE_LIST") {
            Ok(value) => value as usize,
            Err(error) => {
                self.done = true;
                return Some(Err(error));
            }
        };
        let name_offset = match u8_at(entry, 0x07, "ATTRIBUTE_LIST") {
            Ok(value) => value as usize,
            Err(error) => {
                self.done = true;
                return Some(Err(error));
            }
        };

        let name = if name_length == 0 {
            &entry[..0]
        } else {
            if name_offset < ATTRIBUTE_LIST_HEADER_SIZE {
                self.done = true;
                return Some(Err(Error::InvalidField {
                    context: "ATTRIBUTE_LIST name offset",
                    offset: self.offset + 7,
                }));
            }

            match slice(entry, name_offset, name_length * 2, "ATTRIBUTE_LIST name") {
                Ok(value) => value,
                Err(error) => {
                    self.done = true;
                    return Some(Err(error));
                }
            }
        };

        let lowest_vcn = match u64_at(entry, 0x08, "ATTRIBUTE_LIST") {
            Ok(value) => value,
            Err(error) => {
                self.done = true;
                return Some(Err(error));
            }
        };
        let file_reference = match u64_at(entry, 0x10, "ATTRIBUTE_LIST") {
            Ok(value) => FileReference::from_raw(value),
            Err(error) => {
                self.done = true;
                return Some(Err(error));
            }
        };
        let attribute_id = match u16_at(entry, 0x18, "ATTRIBUTE_LIST") {
            Ok(value) => value,
            Err(error) => {
                self.done = true;
                return Some(Err(error));
            }
        };

        self.offset = entry_end;

        Some(Ok(AttributeListEntry {
            type_code,
            length: length as u16,
            name,
            lowest_vcn,
            file_reference,
            attribute_id,
        }))
    }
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

    fn entry(type_code: u32, name: &str, lowest_vcn: u64, reference: u64, id: u16) -> Vec<u8> {
        let name_units: Vec<u16> = name.encode_utf16().collect();
        let raw_length = ATTRIBUTE_LIST_HEADER_SIZE + name_units.len() * 2;
        let length = raw_length.next_multiple_of(8);
        let mut bytes = vec![0u8; length];

        put_u32(&mut bytes, 0x00, type_code);
        put_u16(&mut bytes, 0x04, length as u16);
        bytes[0x06] = name_units.len() as u8;
        bytes[0x07] = if name_units.is_empty() {
            0
        } else {
            ATTRIBUTE_LIST_HEADER_SIZE as u8
        };
        put_u64(&mut bytes, 0x08, lowest_vcn);
        put_u64(&mut bytes, 0x10, reference);
        put_u16(&mut bytes, 0x18, id);

        for (index, unit) in name_units.iter().enumerate() {
            let offset = ATTRIBUTE_LIST_HEADER_SIZE + index * 2;
            put_u16(&mut bytes, offset, *unit);
        }

        bytes
    }

    #[test]
    fn parses_entries() {
        let mut value = entry(0x80, "", 0, 20, 1);
        value.extend(entry(0x80, "", 5, 30u64 | (2u64 << 48), 2));
        value.extend(entry(0xA0, "$I30", 0, 20, 3));

        let list = AttributeList::parse(&value).expect("ATTRIBUTE_LIST 应能解析");
        let entries: Vec<_> = list
            .entries()
            .map(|entry| entry.expect("条目应能解析"))
            .collect();

        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].type_code, 0x80);
        assert!(entries[0].is_unnamed());
        assert_eq!(entries[0].lowest_vcn, 0);
        assert_eq!(entries[0].file_reference.record_number, 20);
        assert_eq!(entries[0].attribute_id, 1);

        assert_eq!(entries[1].lowest_vcn, 5);
        assert_eq!(entries[1].file_reference.record_number, 30);
        assert_eq!(entries[1].file_reference.sequence_number, 2);

        assert_eq!(entries[2].type_code, 0xA0);
        assert_eq!(entries[2].name_lossy(), "$I30");
        assert_eq!(entries[2].attribute_id, 3);
    }

    #[test]
    fn stops_at_zero_padding() {
        let mut value = entry(0x10, "", 0, 20, 1);
        value.extend([0u8; 8]);

        let list = AttributeList::parse(&value).expect("ATTRIBUTE_LIST 应能解析");
        assert_eq!(list.entries().count(), 1);
    }

    #[test]
    fn rejects_bad_entry_length() {
        let mut value = entry(0x80, "", 0, 20, 1);
        put_u16(&mut value, 0x04, 0x10);

        let list = AttributeList::parse(&value).expect("ATTRIBUTE_LIST 应能解析");
        let error = list
            .entries()
            .next()
            .expect("应有条目")
            .expect_err("非法长度应报错");

        assert!(matches!(error, Error::InvalidField { .. }));
    }
}
