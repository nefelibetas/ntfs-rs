use crate::error::{Error, Result};
use crate::filename::{FileReference, FileName};
use crate::util::{slice, u16_at, u32_at, u64_at};

pub const INDEX_ENTRY_NODE: u16 = 0x01;
pub const INDEX_ENTRY_END: u16 = 0x02;

const INDEX_HEADER_SIZE: usize = 0x10;
const INDEX_ENTRY_HEADER_SIZE: usize = 0x10;

/// 目录的 `$INDEX_ROOT` 属性值。
#[derive(Clone, Debug)]
pub struct IndexRoot<'a> {
    pub attribute_type: u32,
    pub collation_rule: u32,
    pub index_block_size: u32,
    pub clusters_per_index_block: u8,
    pub flags: u32,
    entries: &'a [u8],
}

impl<'a> IndexRoot<'a> {
    pub fn parse(value: &'a [u8]) -> Result<Self> {
        if value.len() < 0x10 + INDEX_HEADER_SIZE {
            return Err(Error::Truncated {
                context: "INDEX_ROOT",
                offset: 0,
                needed: 0x10 + INDEX_HEADER_SIZE,
            });
        }

        let attribute_type = u32_at(value, 0x00, "INDEX_ROOT")?;
        let collation_rule = u32_at(value, 0x04, "INDEX_ROOT")?;
        let index_block_size = u32_at(value, 0x08, "INDEX_ROOT")?;
        let clusters_per_index_block = crate::util::u8_at(value, 0x0C, "INDEX_ROOT")?;

        let header_start = 0x10;
        let entries_offset = u32_at(value, header_start, "INDEX_ROOT")? as usize;
        let index_length = u32_at(value, header_start + 4, "INDEX_ROOT")? as usize;
        let flags = u32_at(value, header_start + 0x0C, "INDEX_ROOT")?;

        if entries_offset < INDEX_HEADER_SIZE || index_length < entries_offset {
            return Err(Error::InvalidField {
                context: "INDEX_ROOT header",
                offset: header_start,
            });
        }

        let entries_start = header_start
            .checked_add(entries_offset)
            .ok_or(Error::Overflow { context: "INDEX_ROOT" })?;
        let entries_end = header_start
            .checked_add(index_length)
            .ok_or(Error::Overflow { context: "INDEX_ROOT" })?;

        if entries_end > value.len() {
            return Err(Error::Truncated {
                context: "INDEX_ROOT entries",
                offset: entries_start,
                needed: index_length - entries_offset,
            });
        }

        let entries = slice(
            value,
            entries_start,
            index_length - entries_offset,
            "INDEX_ROOT entries",
        )?;

        Ok(Self {
            attribute_type,
            collation_rule,
            index_block_size,
            clusters_per_index_block,
            flags,
            entries,
        })
    }

    pub fn entries(&self) -> IndexEntryIter<'a> {
        IndexEntryIter::new(self.entries)
    }

    pub fn is_large(&self) -> bool {
        self.flags & 1 != 0
    }
}

/// 一个 `INDX` 索引分配块，调用方需先应用 fixup。
#[derive(Clone, Debug)]
pub struct IndxBlock<'a> {
    pub vcn: u64,
    pub flags: u32,
    entries: &'a [u8],
}

impl<'a> IndxBlock<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Self> {
        let magic = slice(bytes, 0, 4, "INDX block")?;
        if magic != b"INDX" {
            return Err(Error::InvalidSignature {
                context: "INDX block",
                expected: b"INDX",
            });
        }

        let vcn = u64_at(bytes, 0x10, "INDX block")?;
        let header_start = 0x18;
        let entries_offset = u32_at(bytes, header_start, "INDX block")? as usize;
        let index_length = u32_at(bytes, header_start + 4, "INDX block")? as usize;
        let flags = u32_at(bytes, header_start + 0x0C, "INDX block")?;

        if entries_offset < INDEX_HEADER_SIZE || index_length < entries_offset {
            return Err(Error::InvalidField {
                context: "INDX header",
                offset: header_start,
            });
        }

        let entries_start = header_start
            .checked_add(entries_offset)
            .ok_or(Error::Overflow { context: "INDX block" })?;
        let entries_end = header_start
            .checked_add(index_length)
            .ok_or(Error::Overflow { context: "INDX block" })?;

        if entries_end > bytes.len() {
            return Err(Error::Truncated {
                context: "INDX entries",
                offset: entries_start,
                needed: index_length - entries_offset,
            });
        }

        let entries = slice(
            bytes,
            entries_start,
            index_length - entries_offset,
            "INDX entries",
        )?;

        Ok(Self {
            vcn,
            flags,
            entries,
        })
    }

    pub fn entries(&self) -> IndexEntryIter<'a> {
        IndexEntryIter::new(self.entries)
    }
}

/// 一条目录索引项。
#[derive(Clone, Debug)]
pub struct IndexEntry<'a> {
    pub file_reference: FileReference,
    pub flags: u16,
    pub subnode: Option<u64>,
    pub file_name: Option<FileName<'a>>,
}

impl IndexEntry<'_> {
    pub fn is_last(&self) -> bool {
        self.flags & INDEX_ENTRY_END != 0
    }
}

/// 遍历一个索引节点中的条目。
#[derive(Clone, Debug)]
pub struct IndexEntryIter<'a> {
    source: &'a [u8],
    offset: usize,
    done: bool,
}

impl<'a> IndexEntryIter<'a> {
    fn new(source: &'a [u8]) -> Self {
        Self {
            source,
            offset: 0,
            done: false,
        }
    }
}

impl<'a> Iterator for IndexEntryIter<'a> {
    type Item = Result<IndexEntry<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done || self.offset >= self.source.len() {
            return None;
        }

        if self
            .offset
            .checked_add(INDEX_ENTRY_HEADER_SIZE)
            .is_none_or(|value| value > self.source.len())
        {
            self.done = true;
            return Some(Err(Error::Truncated {
                context: "INDEX_ENTRY",
                offset: self.offset,
                needed: INDEX_ENTRY_HEADER_SIZE,
            }));
        }

        let file_reference_raw = match u64_at(self.source, self.offset, "INDEX_ENTRY") {
            Ok(value) => value,
            Err(error) => {
                self.done = true;
                return Some(Err(error));
            }
        };

        let entry_length = match u16_at(self.source, self.offset + 8, "INDEX_ENTRY") {
            Ok(value) => value as usize,
            Err(error) => {
                self.done = true;
                return Some(Err(error));
            }
        };
        let key_length = match u16_at(self.source, self.offset + 0x0A, "INDEX_ENTRY") {
            Ok(value) => value as usize,
            Err(error) => {
                self.done = true;
                return Some(Err(error));
            }
        };
        let flags = match u16_at(self.source, self.offset + 0x0C, "INDEX_ENTRY") {
            Ok(value) => value,
            Err(error) => {
                self.done = true;
                return Some(Err(error));
            }
        };

        if flags & !(INDEX_ENTRY_NODE | INDEX_ENTRY_END) != 0 {
            self.done = true;
            return Some(Err(Error::InvalidField {
                context: "INDEX_ENTRY flags",
                offset: self.offset + 0x0C,
            }));
        }

        if entry_length < INDEX_ENTRY_HEADER_SIZE || !entry_length.is_multiple_of(8) {
            self.done = true;
            return Some(Err(Error::InvalidField {
                context: "INDEX_ENTRY length",
                offset: self.offset + 8,
            }));
        }

        let entry_end = match self.offset.checked_add(entry_length) {
            Some(value) if value <= self.source.len() => value,
            _ => {
                self.done = true;
                return Some(Err(Error::Truncated {
                    context: "INDEX_ENTRY",
                    offset: self.offset,
                    needed: entry_length,
                }));
            }
        };

        let entry = match slice(self.source, self.offset, entry_length, "INDEX_ENTRY") {
            Ok(value) => value,
            Err(error) => {
                self.done = true;
                return Some(Err(error));
            }
        };

        let key_end = match INDEX_ENTRY_HEADER_SIZE.checked_add(key_length) {
            Some(value) if value <= entry_length => value,
            _ => {
                self.done = true;
                return Some(Err(Error::InvalidField {
                    context: "INDEX_ENTRY key length",
                    offset: self.offset + 0x0A,
                }));
            }
        };

        let subnode = if flags & INDEX_ENTRY_NODE != 0 {
            if entry_length < INDEX_ENTRY_HEADER_SIZE + 8 || key_end > entry_length - 8 {
                self.done = true;
                return Some(Err(Error::InvalidField {
                    context: "INDEX_ENTRY subnode",
                    offset: self.offset,
                }));
            }

            let subnode_offset = entry_length - 8;
            match u64_at(entry, subnode_offset, "INDEX_ENTRY subnode") {
                Ok(value) => Some(value),
                Err(error) => {
                    self.done = true;
                    return Some(Err(error));
                }
            }
        } else {
            None
        };

        let key = match slice(entry, INDEX_ENTRY_HEADER_SIZE, key_length, "INDEX_ENTRY key") {
            Ok(value) => value,
            Err(error) => {
                self.done = true;
                return Some(Err(error));
            }
        };

        let is_last = flags & INDEX_ENTRY_END != 0;
        let file_name = if is_last {
            if key_length != 0 {
                self.done = true;
                return Some(Err(Error::InvalidField {
                    context: "INDEX_ENTRY last key length",
                    offset: self.offset + 0x0A,
                }));
            }
            None
        } else {
            match FileName::parse(key) {
                Ok(value) => Some(value),
                Err(error) => {
                    self.done = true;
                    return Some(Err(error));
                }
            }
        };

        self.offset = entry_end;
        if is_last {
            self.done = true;
        }

        Some(Ok(IndexEntry {
            file_reference: FileReference::from_raw(file_reference_raw),
            flags,
            subnode,
            file_name,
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

    fn file_name_value(name: &str) -> Vec<u8> {
        let mut value = vec![0u8; 0x42];
        value[0x40] = name.encode_utf16().count() as u8;
        value[0x41] = 1;

        for unit in name.encode_utf16() {
            value.extend_from_slice(&unit.to_le_bytes());
        }

        value
    }

    fn index_entry(key: &[u8], flags: u16, subnode: Option<u64>) -> Vec<u8> {
        let raw_length = INDEX_ENTRY_HEADER_SIZE + key.len() + usize::from(subnode.is_some()) * 8;
        let entry_length = raw_length.next_multiple_of(8);
        let mut entry = vec![0u8; entry_length];

        let file_reference = 7u64 | (3u64 << 48);
        entry[..8].copy_from_slice(&file_reference.to_le_bytes());
        put_u16(&mut entry, 8, entry_length as u16);
        put_u16(&mut entry, 0x0A, key.len() as u16);
        put_u16(&mut entry, 0x0C, flags);
        entry[INDEX_ENTRY_HEADER_SIZE..INDEX_ENTRY_HEADER_SIZE + key.len()].copy_from_slice(key);

        if let Some(vcn) = subnode {
            let offset = entry_length - 8;
            entry[offset..offset + 8].copy_from_slice(&vcn.to_le_bytes());
        }

        entry
    }

    fn index_root_with_entry() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let key = file_name_value("a");
        let first = index_entry(&key, 0, None);
        let last = index_entry(&[], INDEX_ENTRY_END | INDEX_ENTRY_NODE, Some(16));

        let entries_offset = INDEX_HEADER_SIZE;
        let index_length = entries_offset + first.len() + last.len();
        let mut value = vec![0u8; 0x10 + index_length];

        put_u32(&mut value, 0x00, 0x30);
        put_u32(&mut value, 0x04, 1);
        put_u32(&mut value, 0x08, 4096);
        value[0x0C] = 8;
        put_u32(&mut value, 0x10, entries_offset as u32);
        put_u32(&mut value, 0x14, index_length as u32);
        let value_len = value.len() as u32;
        put_u32(&mut value, 0x18, value_len);
        put_u32(&mut value, 0x1C, 0);

        let entries_start = 0x10 + entries_offset;
        value[entries_start..entries_start + first.len()].copy_from_slice(&first);
        let second_start = entries_start + first.len();
        value[second_start..second_start + last.len()].copy_from_slice(&last);

        (value, first, last)
    }

    #[test]
    fn parses_index_root_entries() {
        let (value, _, _) = index_root_with_entry();
        let root = IndexRoot::parse(&value).expect("INDEX_ROOT 应能解析");

        assert_eq!(root.attribute_type, 0x30);
        assert_eq!(root.index_block_size, 4096);
        assert_eq!(root.clusters_per_index_block, 8);
        assert!(!root.is_large());

        let mut entries = root.entries();
        let first = entries
            .next()
            .expect("应有第一条索引")
            .expect("第一条索引应能解析");
        assert_eq!(first.file_reference.record_number, 7);
        assert_eq!(first.file_name.as_ref().map(FileName::name_lossy), Some("a".to_string()));
        assert_eq!(first.subnode, None);

        let last = entries
            .next()
            .expect("应有结束索引")
            .expect("结束索引应能解析");
        assert!(last.is_last());
        assert_eq!(last.subnode, Some(16));

        assert!(entries.next().is_none());
    }

    #[test]
    fn parses_indx_block() {
        let last = index_entry(&[], INDEX_ENTRY_END | INDEX_ENTRY_NODE, Some(32));
        let entries_offset = INDEX_HEADER_SIZE;
        let index_length = entries_offset + last.len();
        let mut block = vec![0u8; 512];

        block[..4].copy_from_slice(b"INDX");
        block[0x10..0x18].copy_from_slice(&16u64.to_le_bytes());
        put_u32(&mut block, 0x18, entries_offset as u32);
        put_u32(&mut block, 0x1C, index_length as u32);
        let block_len = block.len() as u32;
        put_u32(&mut block, 0x20, block_len);
        put_u32(&mut block, 0x24, 0);

        let entries_start = 0x18 + entries_offset;
        block[entries_start..entries_start + last.len()].copy_from_slice(&last);

        let block = IndxBlock::parse(&block).expect("INDX 应能解析");
        assert_eq!(block.vcn, 16);

        let last = block
            .entries()
            .next()
            .expect("应有结束索引")
            .expect("结束索引应能解析");
        assert!(last.is_last());
        assert_eq!(last.subnode, Some(32));
    }
}
