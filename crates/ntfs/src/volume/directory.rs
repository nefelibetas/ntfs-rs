use std::cmp::Ordering;
use std::collections::HashSet;

use ntfs_core::{
    apply_fixup, FileReference, IndexEntryIter, IndexRoot, IndxBlock, MftRecord, Namespace, Runlist,
    ATTRIBUTE_INDEX_ALLOCATION, ATTRIBUTE_INDEX_ROOT,
};

use crate::error::{Error, Result};

use super::attributes::{merge_non_resident, ResolvedStream};
use super::data::read_stream;
use super::{DirEntry, NtfsVolume, ReadAt};

/// 防御异常索引头导致巨量分配。
const MAX_INDEX_BLOCK_SIZE: usize = 16 * 1024 * 1024;

/// 索引块小于簇大小时，INDX 子节点 VCN 以 512 字节为单位。
const FALLBACK_VCN_UNIT: u64 = 512;

/// `$I30` 的 UTF-16LE 字节。
const I30_NAME: &[u8] = &[0x24, 0x00, 0x49, 0x00, 0x33, 0x00, 0x30, 0x00];

/// 当前索引节点的查找结果。
enum IndexSearch {
    Found(DirEntry),
    Descend(u64),
    NotFound,
    /// 遇到 DOS 别名，无法仅凭该节点判断是否存在同名 Win32 项。
    Fallback,
}

impl<R: ReadAt> NtfsVolume<R> {
    /// 枚举一个目录记录的索引项。
    ///
    /// 目录索引可能由驻留的 `$INDEX_ROOT` 和非驻留的 `$INDEX_ALLOCATION`
    /// 共同组成；这里会遍历所有可达的 INDX 块，并合并属性列表里的扩展记录。
    pub fn list_directory(&mut self, index: u64) -> Result<Vec<DirEntry>> {
        let (root_value, index_allocation) = self.index_layout(index, None)?;
        self.collect_directory(&root_value, index_allocation)
    }

    /// 按文件引用枚举目录，并校验序列号。
    pub fn list_directory_at(&mut self, reference: FileReference) -> Result<Vec<DirEntry>> {
        let (root_value, index_allocation) =
            self.index_layout(reference.record_number, Some(reference.sequence_number))?;
        self.collect_directory(&root_value, index_allocation)
    }

    /// 按路径枚举目录。
    ///
    /// 路径中的重解析点不会被跟随；需要跟随时先调用 `lookup_following`。
    pub fn list_directory_path(&mut self, path: &str) -> Result<Vec<DirEntry>> {
        let entry = self.lookup(path)?;
        self.list_directory_at(entry.file_reference)
    }

    fn collect_directory(
        &mut self,
        root_value: &[u8],
        index_allocation: Option<Runlist>,
    ) -> Result<Vec<DirEntry>> {
        let index_root = IndexRoot::parse(root_value)?;
        let block_size = index_root.index_block_size as usize;
        let bytes_per_cluster = self.boot.bytes_per_cluster as u64;
        let vcn_unit = if bytes_per_cluster <= block_size as u64 {
            bytes_per_cluster
        } else {
            FALLBACK_VCN_UNIT
        };
        let bytes_per_sector = self.boot.bytes_per_sector as usize;

        let mut entries = Vec::new();
        let mut pending = Vec::new();
        collect_index_entries(index_root.entries(), &mut entries, &mut pending)?;

        let mut visited = HashSet::new();

        while let Some(vcn) = pending.pop() {
            if !visited.insert(vcn) {
                continue;
            }

            let runs = index_allocation.as_ref().ok_or(Error::AttributeNotFound {
                name: "$I30 INDEX_ALLOCATION",
            })?;
            let block = self.read_index_block(
                runs,
                vcn,
                vcn_unit,
                block_size,
                bytes_per_cluster,
                bytes_per_sector,
            )?;
            let indx = IndxBlock::parse(&block)?;
            collect_index_entries(indx.entries(), &mut entries, &mut pending)?;
        }

        Ok(entries)
    }

    /// 在目录索引中定向查找一个名称，不遍历整个目录。
    ///
    /// 只读取从根节点到目标叶节点路径上的 INDX 块。返回 `None` 表示
    /// 名称不存在；遇到 DOS 别名歧义时回退到完整枚举。
    pub(super) fn find_directory_entry(
        &mut self,
        index: u64,
        expected_sequence: Option<u16>,
        name: &str,
    ) -> Result<Option<DirEntry>> {
        let (root_value, index_allocation) = self.index_layout(index, expected_sequence)?;
        let index_root = IndexRoot::parse(&root_value)?;
        let block_size = index_root.index_block_size as usize;
        let bytes_per_cluster = self.boot.bytes_per_cluster as u64;
        let vcn_unit = if bytes_per_cluster <= block_size as u64 {
            bytes_per_cluster
        } else {
            FALLBACK_VCN_UNIT
        };
        let bytes_per_sector = self.boot.bytes_per_sector as usize;

        let mut next = match self.search_index_node(index_root.entries(), name)? {
            IndexSearch::Found(entry) => return Ok(Some(entry)),
            IndexSearch::Descend(vcn) => Some(vcn),
            IndexSearch::NotFound => None,
            IndexSearch::Fallback => return self.find_listed_entry(index, name),
        };

        let mut visited = HashSet::new();

        while let Some(vcn) = next {
            if !visited.insert(vcn) {
                return Err(Error::Unsupported {
                    feature: "目录索引成环",
                });
            }

            let runs = index_allocation.as_ref().ok_or(Error::AttributeNotFound {
                name: "$I30 INDEX_ALLOCATION",
            })?;
            let block = self.read_index_block(
                runs,
                vcn,
                vcn_unit,
                block_size,
                bytes_per_cluster,
                bytes_per_sector,
            )?;
            let indx = IndxBlock::parse(&block)?;

            next = match self.search_index_node(indx.entries(), name)? {
                IndexSearch::Found(entry) => return Ok(Some(entry)),
                IndexSearch::Descend(vcn) => Some(vcn),
                IndexSearch::NotFound => None,
                IndexSearch::Fallback => return self.find_listed_entry(index, name),
            };
        }

        Ok(None)
    }

    /// 读取目录的 `$INDEX_ROOT` 值和可选的 `$INDEX_ALLOCATION` 运行列表。
    fn index_layout(
        &mut self,
        index: u64,
        expected_sequence: Option<u16>,
    ) -> Result<(Vec<u8>, Option<Runlist>)> {
        let record_bytes = self.read_mft_record(index)?;
        let record = MftRecord::parse(&record_bytes)?;

        if let Some(expected) = expected_sequence
            && record.header().sequence_number != expected
        {
            return Err(Error::StaleReference {
                record_number: index,
            });
        }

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
            })?
            .to_vec();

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

        Ok((root_value, index_allocation))
    }

    /// 读取并修复一个 INDX 块。
    fn read_index_block(
        &mut self,
        runs: &Runlist,
        vcn: u64,
        vcn_unit: u64,
        block_size: usize,
        bytes_per_cluster: u64,
        bytes_per_sector: usize,
    ) -> Result<Vec<u8>> {
        if block_size == 0 || block_size > MAX_INDEX_BLOCK_SIZE {
            return Err(Error::Unsupported {
                feature: "异常 INDEX 块大小",
            });
        }

        let offset = vcn
            .checked_mul(vcn_unit)
            .ok_or(Error::Overflow {
                context: "INDEX block offset",
            })?;

        let mut block = vec![0u8; block_size];
        read_stream(&mut self.reader, runs, bytes_per_cluster, offset, &mut block)?;
        apply_fixup(&mut block, bytes_per_sector)?;

        Ok(block)
    }

    /// 在一个索引节点内定位下一层节点或目标项。
    fn search_index_node<'a>(
        &mut self,
        entries: IndexEntryIter<'a>,
        name: &str,
    ) -> Result<IndexSearch> {
        for entry in entries {
            let entry = entry?;

            if entry.is_last() {
                return Ok(entry
                    .subnode
                    .map(IndexSearch::Descend)
                    .unwrap_or(IndexSearch::NotFound));
            }

            let Some(file_name) = entry.file_name else {
                continue;
            };
            let entry_name = file_name.name_lossy();

            match self.compare_names(&entry_name, name)? {
                Ordering::Less => continue,
                Ordering::Equal => {
                    // DOS 短名与 Win32 长名可能排序相同，继续查找会丢失歧义信息。
                    if file_name.namespace == Namespace::Dos {
                        return Ok(IndexSearch::Fallback);
                    }

                    return Ok(IndexSearch::Found(DirEntry {
                        file_reference: entry.file_reference,
                        name: entry_name,
                        namespace: file_name.namespace,
                        file_attributes: file_name.flags,
                    }));
                }
                Ordering::Greater => {
                    return Ok(entry
                        .subnode
                        .map(IndexSearch::Descend)
                        .unwrap_or(IndexSearch::NotFound));
                }
            }
        }

        Ok(IndexSearch::NotFound)
    }

    /// DOS 别名歧义时回退到完整枚举。
    fn find_listed_entry(&mut self, index: u64, name: &str) -> Result<Option<DirEntry>> {
        for entry in self.list_directory(index)? {
            if self.compare_names(&entry.name, name)? == Ordering::Equal {
                return Ok(Some(entry));
            }
        }

        Ok(None)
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
