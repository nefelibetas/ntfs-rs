use std::collections::HashSet;

use ntfs_core::{
    apply_fixup, IndexEntryIter, IndexRoot, IndxBlock, MftRecord, Namespace,
    ATTRIBUTE_INDEX_ALLOCATION, ATTRIBUTE_INDEX_ROOT,
};

use crate::error::{Error, Result};

use super::attributes::{merge_non_resident, ResolvedStream};
use super::data::read_stream;
use super::{DirEntry, NtfsVolume, ReadAt};

/// 防御异常索引头导致巨量分配。
const MAX_INDEX_BLOCK_SIZE: usize = 16 * 1024 * 1024;

/// `$I30` 的 UTF-16LE 字节。
const I30_NAME: &[u8] = &[0x24, 0x00, 0x49, 0x00, 0x33, 0x00, 0x30, 0x00];

impl<R: ReadAt> NtfsVolume<R> {
    /// 枚举一个目录记录的索引项。
    ///
    /// 目录索引可能由驻留的 `$INDEX_ROOT` 和非驻留的 `$INDEX_ALLOCATION`
    /// 共同组成；这里会遍历所有可达的 INDX 块，并合并属性列表里的扩展记录。
    pub fn list_directory(&mut self, index: u64) -> Result<Vec<DirEntry>> {
        let record_bytes = self.read_mft_record(index)?;
        let record = MftRecord::parse(&record_bytes)?;

        if !record.header().is_directory() {
            return Err(Error::Unsupported {
                feature: "在非目录记录上枚举索引",
            });
        }

        let index_attributes = self.resolve_attributes_matching(&record, index, |kind, name| {
            matches!(
                kind,
                ATTRIBUTE_INDEX_ROOT | ATTRIBUTE_INDEX_ALLOCATION
            ) && (name == I30_NAME || name.is_empty())
        })?;

        let (root_attributes, allocation_attributes): (Vec<_>, Vec<_>) = index_attributes
            .into_iter()
            .partition(|attribute| attribute.type_code == ATTRIBUTE_INDEX_ROOT);

        let root_value = root_attributes
            .iter()
            .find_map(|attribute| attribute.resident.as_deref())
            .ok_or(Error::Unsupported {
                feature: "非驻留 INDEX_ROOT",
            })?;

        let index_root = IndexRoot::parse(root_value)?;

        let index_allocation = if allocation_attributes.is_empty() {
            None
        } else {
            match merge_non_resident(allocation_attributes)? {
                ResolvedStream::NonResident { runs, .. } => Some(runs),
                ResolvedStream::Resident { .. } => {
                    return Err(Error::Unsupported {
                        feature: "驻留 INDEX_ALLOCATION",
                    });
                }
            }
        };

        let bytes_per_cluster = self.boot.bytes_per_cluster as u64;
        let bytes_per_sector = self.boot.bytes_per_sector as usize;
        let block_size = index_root.index_block_size as usize;

        let mut entries = Vec::new();
        let mut pending = Vec::new();
        collect_index_entries(index_root.entries(), &mut entries, &mut pending)?;

        let mut visited = HashSet::new();

        while let Some(vcn) = pending.pop() {
            if !visited.insert(vcn) {
                continue;
            }

            if block_size == 0 || block_size > MAX_INDEX_BLOCK_SIZE {
                return Err(Error::Unsupported {
                    feature: "异常 INDEX 块大小",
                });
            }

            let runs = index_allocation.as_ref().ok_or(Error::AttributeNotFound {
                name: "$I30 INDEX_ALLOCATION",
            })?;

            let offset = vcn
                .checked_mul(bytes_per_cluster)
                .ok_or(Error::Overflow {
                    context: "INDEX block offset",
                })?;

            let mut block = vec![0u8; block_size];
            read_stream(&mut self.reader, runs, bytes_per_cluster, offset, &mut block)?;
            apply_fixup(&mut block, bytes_per_sector)?;

            let indx = IndxBlock::parse(&block)?;
            collect_index_entries(indx.entries(), &mut entries, &mut pending)?;
        }

        Ok(entries)
    }
}

fn collect_index_entries<'a>(
    iter: IndexEntryIter<'a>,
    entries: &mut Vec<DirEntry>,
    pending: &mut Vec<u64>,
) -> Result<()> {
    for entry in iter {
        let entry = entry?;

        if let Some(subnode) = entry.subnode {
            pending.push(subnode);
        }

        if entry.is_last() {
            continue;
        }

        let Some(file_name) = entry.file_name else {
            continue;
        };

        // 8.3 短名是同一文件的别名，目录列表里不重复展示。
        if file_name.namespace == Namespace::Dos {
            continue;
        }

        entries.push(DirEntry {
            file_reference: entry.file_reference,
            name: file_name.name_lossy(),
            namespace: file_name.namespace,
            file_attributes: file_name.flags,
        });
    }

    Ok(())
}
