use std::collections::HashSet;

use ntfs_core::{
    apply_fixup, Attribute, AttributeData, AttributeList, BootSector, FileName, FileReference,
    IndexEntryIter, IndexRoot, IndxBlock, MftRecord, Namespace, ReparsePoint, Runlist,
    StandardInformation, UsnRecordIter, VolumeInformation, ATTRIBUTE_ATTRIBUTE_LIST,
    ATTRIBUTE_DATA, ATTRIBUTE_FILE_NAME, ATTRIBUTE_INDEX_ALLOCATION, ATTRIBUTE_INDEX_ROOT,
    ATTRIBUTE_REPARSE_POINT, ATTRIBUTE_STANDARD_INFORMATION, ATTRIBUTE_VOLUME_INFORMATION,
    ATTRIBUTE_VOLUME_NAME, BOOT_SECTOR_SIZE,
};
use ntfs_win32::{NtfsVolumeData, RawVolume, UsnCursor, UsnReadOptions};

use crate::error::{Error, Result};
use crate::file::{DataStreamInfo, FileInfo, FileNameInfo, ReparsePointInfo, VolumeInfo};
use crate::usn::{UsnBatch, UsnEvent};

/// 防御异常索引头导致巨量分配。
const MAX_INDEX_BLOCK_SIZE: usize = 16 * 1024 * 1024;

const EMPTY_NAME: &[u8] = &[];

/// `$I30` 的 UTF-16LE 字节。
const I30_NAME: &[u8] = &[0x24, 0x00, 0x49, 0x00, 0x33, 0x00, 0x30, 0x00];

/// 目录索引中的一条记录。
#[derive(Clone, Debug)]
pub struct DirEntry {
    pub file_reference: FileReference,
    pub name: String,
    pub namespace: Namespace,
    pub file_attributes: u32,
}

impl DirEntry {
    pub fn is_directory(&self) -> bool {
        // `$FILE_NAME` 的目录位是 0x10000000（MFT 记录标志的副本）；
        // 同时兼容标准 FILE_ATTRIBUTE_DIRECTORY 0x10。
        self.file_attributes & (0x0000_0010 | 0x1000_0000) != 0
    }
}

/// 按偏移读取字节的抽象。
///
/// `RawVolume` 是生产实现；内存镜像测试可以实现这个 trait，复用完整解析流程。
/// 这个 trait 本身不缓存；需要块缓存的调用方可以在自己的实现里加。
pub trait ReadAt {
    fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()>;
}

impl ReadAt for RawVolume {
    fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
        ntfs_win32::RawVolume::read_exact_at(self, offset, buf).map_err(Error::from)
    }
}

/// 一个已打开、可读取 MFT 的 NTFS 卷。
///
/// 打开流程：
/// 1. 通过 `FSCTL_GET_NTFS_VOLUME_DATA` 取几何信息；
/// 2. 读引导扇区，解析 MFT 起点和记录大小；
/// 3. 读 MFT 记录 0，解析 `$MFT` 的无名 `$DATA` 运行列表；
/// 4. 后续按记录号读取 MFT。
///
/// 这个类型不缓存 MFT 记录或索引块：每次查询都读取卷的当前状态，
/// 避免调用方拿到过期元数据。只懒加载不可变的 `$UpCase` 表。
pub struct NtfsVolume<R = RawVolume> {
    reader: R,
    boot: BootSector,
    mft_runs: Runlist,
    record_size: usize,
    /// 懒加载的 `$UpCase` 表，65536 个 UTF-16 大写映射。
    upcase: Option<Vec<u16>>,
}

impl NtfsVolume<RawVolume> {
    /// 打开卷并完成 MFT 引导。
    pub fn open(mut raw: RawVolume) -> Result<Self> {
        let geometry = raw.ntfs_volume_data()?;

        let mut boot_bytes = [0u8; BOOT_SECTOR_SIZE];
        raw.read_exact_at(0, &mut boot_bytes)?;
        let boot = BootSector::parse(&boot_bytes)?;

        validate_geometry(&geometry, &boot)?;

        let (mft_runs, record_size) = bootstrap(&mut raw, &boot)?;

        Ok(Self {
            reader: raw,
            boot,
            mft_runs,
            record_size,
            upcase: None,
        })
    }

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
}

impl<R: ReadAt> NtfsVolume<R> {
    /// 使用调用方提供的引导扇区和读取器打开卷。
    ///
    /// 这个入口不做 `FSCTL_GET_NTFS_VOLUME_DATA` 交叉校验，适合内存镜像测试
    /// 或已经通过其他方式拿到几何信息的调用方。
    pub fn open_with_boot(mut reader: R, boot: BootSector) -> Result<Self> {
        let (mft_runs, record_size) = bootstrap(&mut reader, &boot)?;

        Ok(Self {
            reader,
            boot,
            mft_runs,
            record_size,
            upcase: None,
        })
    }

    pub fn boot(&self) -> &BootSector {
        &self.boot
    }

    pub fn mft_runs(&self) -> &Runlist {
        &self.mft_runs
    }

    pub fn record_size(&self) -> usize {
        self.record_size
    }

    /// 读取 `$Volume` 记录中的卷标和 NTFS 版本。
    pub fn volume_info(&mut self) -> Result<VolumeInfo> {
        let record_bytes = self.read_mft_record(3)?;
        let record = MftRecord::parse(&record_bytes)?;

        let attributes = self.resolve_attributes_matching(&record, 3, |kind, name| {
            name.is_empty()
                && matches!(
                    kind,
                    ATTRIBUTE_VOLUME_NAME | ATTRIBUTE_VOLUME_INFORMATION
                )
        })?;

        let label = attributes
            .iter()
            .find(|attribute| attribute.type_code == ATTRIBUTE_VOLUME_NAME)
            .and_then(|attribute| attribute.resident.as_deref())
            .map(decode_utf16)
            .unwrap_or_default();

        let value = attributes
            .iter()
            .find(|attribute| attribute.type_code == ATTRIBUTE_VOLUME_INFORMATION)
            .and_then(|attribute| attribute.resident.as_deref())
            .ok_or(Error::AttributeNotFound {
                name: "$VOLUME_INFORMATION",
            })?;
        let information = VolumeInformation::parse(value)?;

        Ok(VolumeInfo {
            label,
            major_version: information.major_version,
            minor_version: information.minor_version,
            flags: information.flags,
        })
    }

    /// 按记录号读取一条 MFT 记录，返回已经应用 fixup 的原始字节。
    ///
    /// 调用方随后可以用 `ntfs_core::MftRecord::parse` 解析。
    pub fn read_mft_record(&mut self, index: u64) -> Result<Vec<u8>> {
        read_mft_record_with_runs(
            &mut self.reader,
            &self.boot,
            &self.mft_runs,
            self.record_size,
            index,
        )
    }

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

    /// 从卷根目录解析相对路径。
    ///
    /// 分隔符支持 `\` 和 `/`，不包含盘符。名称比较优先走 ASCII 快速路径，
    /// 遇到非 ASCII 字符时加载 `$UpCase` 表做大小写不敏感比较。
    pub fn lookup(&mut self, path: &str) -> Result<DirEntry> {
        let components: Vec<&str> = path
            .split(['\\', '/'])
            .filter(|component| !component.is_empty())
            .collect();

        if components.is_empty() {
            return Err(Error::InvalidPath {
                path: path.to_string(),
            });
        }

        let mut current = 5u64;

        for (index, component) in components.iter().enumerate() {
            let entries = self.list_directory(current)?;
            let mut found = None;

            for entry in entries {
                if self.names_equal(&entry.name, component)? {
                    found = Some(entry);
                    break;
                }
            }

            let entry = found.ok_or_else(|| Error::PathNotFound {
                path: path.to_string(),
            })?;

            if index + 1 == components.len() {
                return Ok(entry);
            }

            if !entry.is_directory() {
                return Err(Error::NotDirectory {
                    path: path.to_string(),
                });
            }

            let child_bytes = self.read_mft_record(entry.file_reference.record_number)?;
            let child = MftRecord::parse(&child_bytes)?;

            if child.header().sequence_number != entry.file_reference.sequence_number {
                return Err(Error::StaleReference {
                    record_number: entry.file_reference.record_number,
                });
            }

            current = entry.file_reference.record_number;
        }

        Err(Error::InvalidPath {
            path: path.to_string(),
        })
    }

    /// 读取整个文件的无名 `$DATA` 流。
    pub fn read_file(&mut self, path: &str) -> Result<Vec<u8>> {
        let entry = self.lookup(path)?;
        self.read_entry_stream_all(&entry, EMPTY_NAME)
    }

    /// 读取文件无名 `$DATA` 流的一段，返回实际读取的字节数。
    pub fn read_file_range(
        &mut self,
        entry: &DirEntry,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize> {
        self.read_entry_data(entry, offset, buf)
    }

    /// 读取文件元数据：标准信息、所有 `$FILE_NAME`、无名数据流大小。
    pub fn file_info(&mut self, entry: &DirEntry) -> Result<FileInfo> {
        let record_bytes = self.read_mft_record(entry.file_reference.record_number)?;
        let record = MftRecord::parse(&record_bytes)?;
        self.validate_sequence(&record, entry)?;

        let attributes = self.resolve_attributes_matching(
            &record,
            entry.file_reference.record_number,
            |kind, name| {
                name.is_empty()
                    && matches!(
                        kind,
                        ATTRIBUTE_STANDARD_INFORMATION
                            | ATTRIBUTE_FILE_NAME
                            | ATTRIBUTE_DATA
                            | ATTRIBUTE_REPARSE_POINT
                    )
            },
        )?;

        let standard = attributes
            .iter()
            .find(|attribute| attribute.type_code == ATTRIBUTE_STANDARD_INFORMATION)
            .and_then(|attribute| attribute.resident.as_deref())
            .map(StandardInformation::parse)
            .transpose()?;

        let names = attributes
            .iter()
            .filter(|attribute| attribute.type_code == ATTRIBUTE_FILE_NAME)
            .filter_map(|attribute| attribute.resident.as_deref())
            .map(|value| {
                let file_name = FileName::parse(value)?;

                Ok(FileNameInfo {
                    name: file_name.name_lossy(),
                    parent: file_name.parent,
                    namespace: file_name.namespace,
                    real_size: file_name.real_size,
                    allocated_size: file_name.allocated_size,
                    flags: file_name.flags,
                })
            })
            .collect::<Result<Vec<_>>>()?;

        let reparse = attributes
            .iter()
            .find(|attribute| attribute.type_code == ATTRIBUTE_REPARSE_POINT)
            .and_then(|attribute| attribute.resident.as_deref())
            .map(|value| {
                let reparse = ReparsePoint::parse(value)?;
                let target = reparse.target()?;

                Ok::<_, Error>(ReparsePointInfo {
                    tag: reparse.tag,
                    data: reparse.data.to_vec(),
                    target,
                })
            })
            .transpose()?;

        let is_directory = record.header().is_directory();

        let (data_size, allocated_size) = if is_directory {
            (0, 0)
        } else {
            let data_attributes: Vec<_> = attributes
                .into_iter()
                .filter(|attribute| attribute.type_code == ATTRIBUTE_DATA)
                .collect();

            if data_attributes.is_empty() {
                (0, 0)
            } else {
                match resolve_stream_attributes(data_attributes)? {
                    ResolvedStream::Resident { value, .. } => {
                        (value.len() as u64, value.len() as u64)
                    }
                    ResolvedStream::NonResident {
                        data_size,
                        allocated_size,
                        ..
                    } => (data_size, allocated_size),
                }
            }
        };

        Ok(FileInfo {
            file_reference: entry.file_reference,
            is_directory,
            standard,
            names,
            reparse,
            data_size,
            allocated_size,
        })
    }

    /// 列出文件的所有有名/无名 `$DATA` 流。
    pub fn list_data_streams(&mut self, entry: &DirEntry) -> Result<Vec<DataStreamInfo>> {
        let record_bytes = self.read_mft_record(entry.file_reference.record_number)?;
        let record = MftRecord::parse(&record_bytes)?;
        self.validate_sequence(&record, entry)?;

        let attributes = self.resolve_attributes_all(
            &record,
            entry.file_reference.record_number,
            ATTRIBUTE_DATA,
        )?;

        let mut groups: Vec<(String, Vec<ResolvedAttribute>)> = Vec::new();

        for attribute in attributes {
            let position = groups
                .iter()
                .position(|(name, _)| name == &attribute.name);

            if let Some(index) = position {
                groups[index].1.push(attribute);
            } else {
                groups.push((attribute.name.clone(), vec![attribute]));
            }
        }

        let mut streams = Vec::new();

        for (name, attributes) in groups {
            let stream = resolve_stream_attributes(attributes)?;
            let (size, allocated_size) = match stream {
                ResolvedStream::Resident { value, .. } => {
                    (value.len() as u64, value.len() as u64)
                }
                ResolvedStream::NonResident {
                    data_size,
                    allocated_size,
                    ..
                } => (data_size, allocated_size),
            };

            streams.push(DataStreamInfo {
                name,
                size,
                allocated_size,
            });
        }

        streams.sort_by(|left, right| left.name.cmp(&right.name));
        Ok(streams)
    }

    /// 读取指定数据流的一段；`name` 为空表示无名流。
    pub fn read_named_stream_range(
        &mut self,
        entry: &DirEntry,
        name: &str,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize> {
        let encoded: Vec<u8> = name
            .encode_utf16()
            .flat_map(|unit| unit.to_le_bytes())
            .collect();

        self.read_entry_data_named(entry, &encoded, offset, buf)
    }

    /// 用 USN 事件里的父引用和名称解析当前路径。
    ///
    /// 删除/重命名后父目录可能已变化，解析失败时返回错误。
    pub fn resolve_usn_path(&mut self, event: &UsnEvent) -> Result<String> {
        let parent = event
            .parent_file_reference()
            .ok_or(Error::Unsupported {
                feature: "128 位 USN 父文件 ID",
            })?;
        let parent_path = self.path_of_directory(parent)?;

        if parent_path.is_empty() {
            Ok(event.name.clone())
        } else {
            Ok(format!("{parent_path}\\{}", event.name))
        }
    }

    fn path_of_directory(&mut self, reference: FileReference) -> Result<String> {
        let mut components = Vec::new();
        let mut current = reference;
        let mut seen = HashSet::new();

        for _ in 0..256 {
            if current.record_number == 5 {
                components.reverse();
                return Ok(components.join("\\"));
            }

            if !seen.insert(current.record_number) {
                return Err(Error::Unsupported {
                    feature: "目录父引用成环",
                });
            }

            let record_bytes = self.read_mft_record(current.record_number)?;
            let record = MftRecord::parse(&record_bytes)?;

            if record.header().sequence_number != current.sequence_number {
                return Err(Error::StaleReference {
                    record_number: current.record_number,
                });
            }

            if !record.header().is_directory() {
                return Err(Error::Unsupported {
                    feature: "USN 父引用不是目录",
                });
            }

            let mut chosen = None;
            let mut fallback = None;

            for attribute in record.attributes() {
                let attribute = attribute?;

                if attribute.header().type_code != ATTRIBUTE_FILE_NAME {
                    continue;
                }

                let file_name = attribute.as_file_name()?;
                let value = (file_name.name_lossy(), file_name.parent);

                if file_name.namespace.is_win32() {
                    chosen = Some(value);
                    break;
                }

                if fallback.is_none() {
                    fallback = Some(value);
                }
            }

            let (name, parent) = chosen.or(fallback).ok_or(Error::AttributeNotFound {
                name: "$FILE_NAME",
            })?;

            components.push(name);
            current = parent;
        }

        Err(Error::Unsupported {
            feature: "目录层级过深",
        })
    }

    fn read_entry_stream_all(&mut self, entry: &DirEntry, name: &[u8]) -> Result<Vec<u8>> {
        let record_bytes = self.read_mft_record(entry.file_reference.record_number)?;
        let record = MftRecord::parse(&record_bytes)?;
        self.validate_reference(&record, entry)?;

        let stream = self.resolve_stream(
            &record,
            entry.file_reference.record_number,
            ATTRIBUTE_DATA,
            &[name],
        )?;

        let size = match &stream {
            ResolvedStream::Resident { value, .. } => value.len() as u64,
            ResolvedStream::NonResident { data_size, .. } => *data_size,
        };
        let size = usize::try_from(size).map_err(|_| Error::Unsupported {
            feature: "文件大小超出地址空间",
        })?;

        let mut data = Vec::new();
        data.try_reserve_exact(size)
            .map_err(|_| Error::Unsupported {
                feature: "文件过大，无法一次性读入",
            })?;
        data.resize(size, 0);

        let read = self.read_stream_data(stream, 0, &mut data)?;
        data.truncate(read);

        Ok(data)
    }

    fn resolve_attributes(
        &mut self,
        record: &MftRecord<'_>,
        record_number: u64,
        type_code: u32,
        names: &[&[u8]],
    ) -> Result<Vec<ResolvedAttribute>> {
        self.resolve_attributes_matching(record, record_number, |kind, name| {
            kind == type_code && name_matches(name, names)
        })
    }

    fn resolve_attributes_all(
        &mut self,
        record: &MftRecord<'_>,
        record_number: u64,
        type_code: u32,
    ) -> Result<Vec<ResolvedAttribute>> {
        self.resolve_attributes_matching(record, record_number, |kind, _| kind == type_code)
    }

    fn resolve_attributes_matching<F>(
        &mut self,
        record: &MftRecord<'_>,
        record_number: u64,
        matches: F,
    ) -> Result<Vec<ResolvedAttribute>>
    where
        F: Fn(u32, &[u8]) -> bool,
    {
        let mut resolved = Vec::new();

        for attribute in record.attributes() {
            let attribute = attribute?;

            if matches(attribute.header().type_code, attribute.name_bytes()) {
                resolved.push(ResolvedAttribute::from_attribute(&attribute)?);
            }
        }

        let mut list_value = None;

        for attribute in record.attributes() {
            let attribute = attribute?;

            if attribute.header().type_code == ATTRIBUTE_ATTRIBUTE_LIST {
                list_value = Some(attribute.resident_value().ok_or(Error::Unsupported {
                    feature: "非驻留 ATTRIBUTE_LIST",
                })?);
                break;
            }
        }

        let Some(value) = list_value else {
            return Ok(resolved);
        };

        let list = AttributeList::parse(value)?;
        let mut entries = Vec::new();

        for entry in list.entries() {
            let entry = entry?;

            if entry.file_reference.record_number == record_number
                || !matches(entry.type_code, entry.name)
            {
                continue;
            }

            entries.push(entry);
        }

        entries.sort_by_key(|entry| entry.file_reference.record_number);

        let mut seen = HashSet::new();
        let mut index = 0;

        while index < entries.len() {
            let extension_number = entries[index].file_reference.record_number;
            let extension_bytes = self.read_mft_record(extension_number)?;
            let extension = MftRecord::parse(&extension_bytes)?;

            while index < entries.len()
                && entries[index].file_reference.record_number == extension_number
            {
                let entry = &entries[index];
                index += 1;

                if extension.header().sequence_number != entry.file_reference.sequence_number {
                    return Err(Error::StaleReference {
                        record_number: extension_number,
                    });
                }

                if !seen.insert((extension_number, entry.attribute_id, entry.lowest_vcn)) {
                    continue;
                }

                let mut found = false;

                for attribute in extension.attributes() {
                    let attribute = attribute?;

                    if attribute.header().type_code == entry.type_code
                        && attribute.header().attribute_id == entry.attribute_id
                        && matches(attribute.header().type_code, attribute.name_bytes())
                        && attribute_lowest_vcn(&attribute) == entry.lowest_vcn
                    {
                        resolved.push(ResolvedAttribute::from_attribute(&attribute)?);
                        found = true;
                        break;
                    }
                }

                if !found {
                    return Err(Error::AttributeNotFound {
                        name: "ATTRIBUTE_LIST 指向的属性",
                    });
                }
            }
        }

        Ok(resolved)
    }

    fn resolve_stream(
        &mut self,
        record: &MftRecord<'_>,
        record_number: u64,
        type_code: u32,
        names: &[&[u8]],
    ) -> Result<ResolvedStream> {
        let attributes = self.resolve_attributes(record, record_number, type_code, names)?;
        resolve_stream_attributes(attributes)
    }

    fn names_equal(&mut self, left: &str, right: &str) -> Result<bool> {
        if left.eq_ignore_ascii_case(right) {
            return Ok(true);
        }

        if left.is_ascii() && right.is_ascii() {
            return Ok(false);
        }

        self.ensure_upcase()?;

        let table = self.upcase.as_deref().ok_or(Error::InconsistentGeometry {
            field: "$UpCase table",
        })?;

        Ok(upcase_eq(table, left, right))
    }

    fn ensure_upcase(&mut self) -> Result<()> {
        if self.upcase.is_none() {
            self.upcase = Some(self.load_upcase()?);
        }

        Ok(())
    }

    fn load_upcase(&mut self) -> Result<Vec<u16>> {
        let entry = self.record_entry(10)?;
        let bytes = self.read_entry_stream_all(&entry, EMPTY_NAME)?;

        if bytes.len() != 128 * 1024 {
            return Err(Error::Unsupported {
                feature: "$UpCase 表大小不是 128 KiB",
            });
        }

        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .collect();

        if units.len() != 65536 {
            return Err(Error::Unsupported {
                feature: "$UpCase 表条目数异常",
            });
        }

        Ok(units)
    }

    fn record_entry(&mut self, index: u64) -> Result<DirEntry> {
        let record_bytes = self.read_mft_record(index)?;
        let record = MftRecord::parse(&record_bytes)?;

        if record.header().is_directory() {
            return Err(Error::Unsupported {
                feature: "元数据记录是目录",
            });
        }

        Ok(DirEntry {
            file_reference: FileReference {
                record_number: index,
                sequence_number: record.header().sequence_number,
            },
            name: String::new(),
            namespace: Namespace::Win32,
            file_attributes: 0,
        })
    }

    fn validate_sequence(&self, record: &MftRecord<'_>, entry: &DirEntry) -> Result<()> {
        if record.header().sequence_number != entry.file_reference.sequence_number {
            return Err(Error::StaleReference {
                record_number: entry.file_reference.record_number,
            });
        }

        Ok(())
    }

    fn validate_reference(&self, record: &MftRecord<'_>, entry: &DirEntry) -> Result<()> {
        self.validate_sequence(record, entry)?;

        if record.header().is_directory() {
            return Err(Error::Unsupported {
                feature: "把目录当作文件读取",
            });
        }

        Ok(())
    }

    fn read_entry_data(
        &mut self,
        entry: &DirEntry,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize> {
        self.read_entry_data_named(entry, EMPTY_NAME, offset, buf)
    }

    fn read_entry_data_named(
        &mut self,
        entry: &DirEntry,
        name: &[u8],
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize> {
        let record_bytes = self.read_mft_record(entry.file_reference.record_number)?;
        let record = MftRecord::parse(&record_bytes)?;
        self.validate_reference(&record, entry)?;

        let stream = self.resolve_stream(
            &record,
            entry.file_reference.record_number,
            ATTRIBUTE_DATA,
            &[name],
        )?;

        self.read_stream_data(stream, offset, buf)
    }

    fn read_stream_data(
        &mut self,
        stream: ResolvedStream,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize> {
        let flags = match &stream {
            ResolvedStream::Resident { flags, .. } => *flags,
            ResolvedStream::NonResident { flags, .. } => *flags,
        };
        check_data_flags(flags)?;

        if flags & 0x0001 != 0 {
            let ResolvedStream::NonResident {
                runs,
                data_size,
                initialized_size,
                compression_unit,
                ..
            } = stream
            else {
                return Err(Error::Unsupported {
                    feature: "驻留的压缩 $DATA",
                });
            };

            return self.read_compressed_stream(
                &runs,
                data_size,
                initialized_size,
                compression_unit,
                offset,
                buf,
            );
        }

        let bytes_per_cluster = self.boot.bytes_per_cluster as u64;

        match stream {
            ResolvedStream::Resident { value, .. } => {
                let size = value.len() as u64;
                let available = size.saturating_sub(offset);
                let len = (buf.len() as u64).min(available) as usize;

                if len == 0 {
                    return Ok(0);
                }

                let start = usize::try_from(offset).map_err(|_| Error::Overflow {
                    context: "resident offset",
                })?;
                buf[..len].copy_from_slice(&value[start..start + len]);

                Ok(len)
            }
            ResolvedStream::NonResident {
                runs,
                data_size,
                initialized_size,
                ..
            } => {
                let available = data_size.saturating_sub(offset);
                let len = (buf.len() as u64).min(available) as usize;

                if len == 0 {
                    return Ok(0);
                }

                let initialized = initialized_size.saturating_sub(offset);
                let initialized_len = (len as u64).min(initialized) as usize;

                if initialized_len > 0 {
                    read_stream(
                        &mut self.reader,
                        &runs,
                        bytes_per_cluster,
                        offset,
                        &mut buf[..initialized_len],
                    )?;
                }

                if initialized_len < len {
                    buf[initialized_len..len].fill(0);
                }

                Ok(len)
            }
        }
    }

    fn read_compressed_stream(
        &mut self,
        runs: &Runlist,
        data_size: u64,
        initialized_size: u64,
        compression_unit: u16,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize> {
        let cluster_size = self.boot.bytes_per_cluster as u64;

        if compression_unit == 0 || compression_unit > 16 {
            return Err(Error::Unsupported {
                feature: "异常压缩单元大小",
            });
        }

        let cu_clusters = 1u64 << compression_unit;
        let cu_bytes = cu_clusters
            .checked_mul(cluster_size)
            .ok_or(Error::Overflow {
                context: "compression unit size",
            })?;

        let mut written = 0usize;
        let mut current = offset;

        while written < buf.len() && current < data_size {
            let cu_index = current / cu_bytes;
            let cu_start = cu_index.checked_mul(cu_bytes).ok_or(Error::Overflow {
                context: "compression unit start",
            })?;
            let cu_offset = current - cu_start;
            let cu_logical_len = (data_size - cu_start).min(cu_bytes);

            let cu_cluster_count = cu_logical_len
                .checked_add(cluster_size - 1)
                .ok_or(Error::Overflow {
                    context: "compression unit clusters",
                })?
                / cluster_size;
            let cu_start_vcn = cu_index.checked_mul(cu_clusters).ok_or(Error::Overflow {
                context: "compression unit VCN",
            })?;
            let cu_end_vcn = cu_start_vcn
                .checked_add(cu_cluster_count)
                .ok_or(Error::Overflow {
                    context: "compression unit VCN",
                })?;

            let cu_remaining =
                usize::try_from(cu_logical_len - cu_offset).map_err(|_| Error::Unsupported {
                    feature: "压缩单元过大",
                })?;
            let chunk = (buf.len() - written).min(cu_remaining);

            let initialized_available = initialized_size.saturating_sub(current);
            let initialized_chunk = (chunk as u64).min(initialized_available) as usize;

            let mut segments: Vec<(u64, u64)> = Vec::new();
            let mut allocated_clusters = 0u64;
            let mut vcn = cu_start_vcn;

            while vcn < cu_end_vcn {
                let run = runs.find_run(vcn).ok_or(Error::MissingRun { vcn })?;
                let run_end = run.vcn.checked_add(run.clusters).ok_or(Error::Overflow {
                    context: "compressed run end",
                })?;
                let segment_end = run_end.min(cu_end_vcn);
                let clusters = segment_end - vcn;

                if let Some(lcn) = run.lcn {
                    let run_offset = vcn - run.vcn;
                    let disk_lcn = lcn.checked_add(run_offset).ok_or(Error::Overflow {
                        context: "compressed run LCN",
                    })?;
                    let disk_offset = disk_lcn
                        .checked_mul(cluster_size)
                        .ok_or(Error::Overflow {
                            context: "compressed run offset",
                        })?;

                    segments.push((disk_offset, clusters));
                    allocated_clusters = allocated_clusters
                        .checked_add(clusters)
                        .ok_or(Error::Overflow {
                            context: "compressed clusters",
                        })?;
                }

                vcn = segment_end;
            }

            if initialized_chunk == 0 {
                buf[written..written + chunk].fill(0);
                written += chunk;
                current += chunk as u64;
                continue;
            }

            if allocated_clusters == 0 {
                buf[written..written + chunk].fill(0);
            } else if allocated_clusters == cu_cluster_count {
                read_stream(
                    &mut self.reader,
                    runs,
                    cluster_size,
                    current,
                    &mut buf[written..written + initialized_chunk],
                )?;

                if initialized_chunk < chunk {
                    buf[written + initialized_chunk..written + chunk].fill(0);
                }
            } else if allocated_clusters < cu_cluster_count {
                let compressed_len =
                    usize::try_from(allocated_clusters * cluster_size).map_err(|_| {
                        Error::Unsupported {
                            feature: "压缩单元过大",
                        }
                    })?;
                let mut compressed = vec![0u8; compressed_len];
                let mut compressed_offset = 0usize;

                for (disk_offset, clusters) in segments {
                    let len =
                        usize::try_from(clusters * cluster_size).map_err(|_| {
                            Error::Unsupported {
                                feature: "压缩段过大",
                            }
                        })?;
                    let end = compressed_offset.checked_add(len).ok_or(Error::Overflow {
                        context: "compressed buffer",
                    })?;

                    self.reader
                        .read_exact_at(disk_offset, &mut compressed[compressed_offset..end])?;
                    compressed_offset = end;
                }

                let cu_len = usize::try_from(cu_logical_len).map_err(|_| {
                    Error::Unsupported {
                        feature: "压缩单元过大",
                    }
                })?;
                let decompressed = ntfs_core::lznt1_decompress(&compressed, cu_len)?;
                let source_start =
                    usize::try_from(cu_offset).map_err(|_| Error::Unsupported {
                        feature: "压缩单元过大",
                    })?;
                let source_end =
                    source_start
                        .checked_add(initialized_chunk)
                        .ok_or(Error::Overflow {
                            context: "decompressed buffer",
                        })?;

                if source_end > decompressed.len() {
                    return Err(Error::InconsistentGeometry {
                        field: "decompressed compression unit",
                    });
                }

                buf[written..written + initialized_chunk]
                    .copy_from_slice(&decompressed[source_start..source_end]);

                if initialized_chunk < chunk {
                    buf[written + initialized_chunk..written + chunk].fill(0);
                }
            } else {
                return Err(Error::InconsistentGeometry {
                    field: "compressed unit clusters",
                });
            }

            written += chunk;
            current += chunk as u64;
        }

        Ok(written)
    }
}

fn bootstrap<R: ReadAt>(reader: &mut R, boot: &BootSector) -> Result<(Runlist, usize)> {
    let record_size = boot.bytes_per_file_record as usize;
    let mft_offset = boot
        .mft_lcn
        .checked_mul(boot.bytes_per_cluster as u64)
        .ok_or(Error::Overflow {
            context: "MFT offset",
        })?;

    let mut record_bytes = vec![0u8; record_size];
    reader.read_exact_at(mft_offset, &mut record_bytes)?;
    apply_fixup(&mut record_bytes, boot.bytes_per_sector as usize)?;

    let record = MftRecord::parse(&record_bytes)?;
    let base_attributes = unnamed_data_attributes(&record)?;
    let mut runs = merge_attribute_runlists(base_attributes)?;

    let mut extents = mft_data_extents(&record)?;
    extents.retain(|extent| extent.file_reference.record_number != 0);
    extents.sort_by_key(|extent| extent.lowest_vcn);

    let mut seen = HashSet::new();

    for extent in extents {
        if !seen.insert((
            extent.file_reference.record_number,
            extent.attribute_id,
            extent.lowest_vcn,
        )) {
            continue;
        }

        let extension_bytes = read_mft_record_with_runs(
            reader,
            boot,
            &runs,
            record_size,
            extent.file_reference.record_number,
        )
        .map_err(|error| match error {
            Error::MissingRun { .. } => Error::Unsupported {
                feature: "分段 $MFT 数据引导（扩展记录不在已知 MFT 范围）",
            },
            other => other,
        })?;

        let extension = MftRecord::parse(&extension_bytes)?;

        if extension.header().sequence_number != extent.file_reference.sequence_number {
            return Err(Error::StaleReference {
                record_number: extent.file_reference.record_number,
            });
        }

        let mut found = false;

        for attribute in extension.attributes() {
            let attribute = attribute?;

            if attribute.header().type_code != ATTRIBUTE_DATA
                || !attribute.is_unnamed()
                || attribute.header().attribute_id != extent.attribute_id
                || attribute_lowest_vcn(&attribute) != extent.lowest_vcn
            {
                continue;
            }

            let resolved = ResolvedAttribute::from_attribute(&attribute)?;
            let extension_runs = resolved.runs.ok_or(Error::Unsupported {
                feature: "驻留的 $MFT 扩展数据",
            })?;
            runs = Runlist::merge(&[runs, extension_runs])?;
            found = true;
            break;
        }

        if !found {
            return Err(Error::AttributeNotFound {
                name: "$MFT 扩展 $DATA",
            });
        }
    }

    if runs.runs().first().map(|run| run.vcn) != Some(0) {
        return Err(Error::InconsistentGeometry {
            field: "$MFT data runlist start",
        });
    }

    Ok((runs, record_size))
}

fn read_mft_record_with_runs<R: ReadAt>(
    reader: &mut R,
    boot: &BootSector,
    runs: &Runlist,
    record_size: usize,
    index: u64,
) -> Result<Vec<u8>> {
    let offset = index
        .checked_mul(record_size as u64)
        .ok_or(Error::Overflow {
            context: "MFT record offset",
        })?;

    let mut record = vec![0u8; record_size];
    read_stream(
        reader,
        runs,
        boot.bytes_per_cluster as u64,
        offset,
        &mut record,
    )?;
    apply_fixup(&mut record, boot.bytes_per_sector as usize)?;

    Ok(record)
}

fn unnamed_data_attributes(record: &MftRecord<'_>) -> Result<Vec<ResolvedAttribute>> {
    let mut attributes = Vec::new();

    for attribute in record.attributes() {
        let attribute = attribute?;

        if attribute.header().type_code == ATTRIBUTE_DATA && attribute.is_unnamed() {
            attributes.push(ResolvedAttribute::from_attribute(&attribute)?);
        }
    }

    Ok(attributes)
}

fn merge_attribute_runlists(mut attributes: Vec<ResolvedAttribute>) -> Result<Runlist> {
    if attributes.is_empty() {
        return Err(Error::AttributeNotFound {
            name: "$MFT::$DATA",
        });
    }

    attributes.sort_by_key(|attribute| attribute.lowest_vcn);

    if attributes[0].lowest_vcn != 0 {
        return Err(Error::Unsupported {
            feature: "分段 $MFT 数据引导（首段 VCN 非 0）",
        });
    }

    let mut extents = Vec::with_capacity(attributes.len());

    for attribute in attributes {
        let runs = attribute.runs.ok_or(Error::Unsupported {
            feature: "驻留的 $MFT 数据",
        })?;
        extents.push(runs);
    }

    Ok(Runlist::merge(&extents)?)
}

struct MftDataExtent {
    lowest_vcn: u64,
    file_reference: FileReference,
    attribute_id: u16,
}

fn mft_data_extents(record: &MftRecord<'_>) -> Result<Vec<MftDataExtent>> {
    let mut extents = Vec::new();

    for attribute in record.attributes() {
        let attribute = attribute?;

        if attribute.header().type_code != ATTRIBUTE_ATTRIBUTE_LIST {
            continue;
        }

        let value = attribute.resident_value().ok_or(Error::Unsupported {
            feature: "非驻留 $MFT ATTRIBUTE_LIST",
        })?;
        let list = AttributeList::parse(value)?;

        for entry in list.entries() {
            let entry = entry?;

            if entry.type_code == ATTRIBUTE_DATA && entry.is_unnamed() {
                extents.push(MftDataExtent {
                    lowest_vcn: entry.lowest_vcn,
                    file_reference: entry.file_reference,
                    attribute_id: entry.attribute_id,
                });
            }
        }
    }

    Ok(extents)
}

fn validate_geometry(geometry: &NtfsVolumeData, boot: &BootSector) -> Result<()> {
    let checks = [
        (
            "bytes_per_sector",
            geometry.bytes_per_sector == boot.bytes_per_sector as u32,
        ),
        (
            "bytes_per_cluster",
            geometry.bytes_per_cluster == boot.bytes_per_cluster,
        ),
        (
            "bytes_per_file_record",
            geometry.bytes_per_file_record == boot.bytes_per_file_record,
        ),
        ("mft_start_lcn", geometry.mft_start_lcn == boot.mft_lcn),
        (
            "mft2_start_lcn",
            geometry.mft2_start_lcn == boot.mft_mirror_lcn,
        ),
        (
            "number_sectors",
            geometry.number_sectors == boot.total_sectors,
        ),
        ("total_clusters", geometry.total_clusters == boot.total_clusters),
    ];

    for (field, matches) in checks {
        if !matches {
            return Err(Error::InconsistentGeometry { field });
        }
    }

    Ok(())
}

struct ResolvedAttribute {
    type_code: u32,
    name: String,
    lowest_vcn: u64,
    flags: u16,
    data: AttributeData,
    resident: Option<Vec<u8>>,
    runs: Option<Runlist>,
}

impl ResolvedAttribute {
    fn from_attribute(attribute: &Attribute<'_>) -> Result<Self> {
        let type_code = attribute.header().type_code;
        let name = attribute.name_lossy();
        let data = attribute.header().data;
        let flags = attribute.header().flags;

        match data {
            AttributeData::Resident { .. } => {
                let value = attribute.resident_value().ok_or(Error::InconsistentGeometry {
                    field: "resident attribute value",
                })?;

                Ok(Self {
                    type_code,
                    name,
                    lowest_vcn: 0,
                    flags,
                    data,
                    resident: Some(value.to_vec()),
                    runs: None,
                })
            }
            AttributeData::NonResident { lowest_vcn, .. } => {
                let runs = attribute.runlist()?.ok_or(Error::InconsistentGeometry {
                    field: "non-resident attribute runlist",
                })?;

                Ok(Self {
                    type_code,
                    name,
                    lowest_vcn: lowest_vcn as u64,
                    flags,
                    data,
                    resident: None,
                    runs: Some(runs),
                })
            }
        }
    }
}

fn resolve_stream_attributes(attributes: Vec<ResolvedAttribute>) -> Result<ResolvedStream> {
    if attributes.is_empty() {
        return Err(Error::AttributeNotFound { name: "属性流" });
    }

    if attributes
        .iter()
        .any(|attribute| attribute.resident.is_some())
    {
        if attributes.len() != 1 {
            return Err(Error::InconsistentGeometry {
                field: "resident attribute extents",
            });
        }

        let attribute = attributes
            .into_iter()
            .next()
            .ok_or(Error::InconsistentGeometry {
                field: "resident attribute",
            })?;
        let value = attribute.resident.ok_or(Error::InconsistentGeometry {
            field: "resident attribute value",
        })?;

        return Ok(ResolvedStream::Resident {
            value,
            flags: attribute.flags,
        });
    }

    merge_non_resident(attributes)
}

enum ResolvedStream {
    Resident {
        value: Vec<u8>,
        flags: u16,
    },
    NonResident {
        runs: Runlist,
        data_size: u64,
        allocated_size: u64,
        initialized_size: u64,
        compression_unit: u16,
        flags: u16,
    },
}

fn merge_non_resident(mut attributes: Vec<ResolvedAttribute>) -> Result<ResolvedStream> {
    attributes.sort_by_key(|attribute| attribute.lowest_vcn);

    let Some(first) = attributes.first() else {
        return Err(Error::AttributeNotFound {
            name: "非驻留属性",
        });
    };

    if first.lowest_vcn != 0 {
        return Err(Error::InconsistentGeometry {
            field: "attribute extent start",
        });
    }

    let (data_size, allocated_size, initialized_size, compression_unit) = match first.data {
        AttributeData::NonResident {
            data_size,
            allocated_size,
            initialized_size,
            compression_unit,
            ..
        } => (
            data_size,
            allocated_size,
            initialized_size,
            compression_unit,
        ),
        _ => {
            return Err(Error::InconsistentGeometry {
                field: "attribute extent type",
            });
        }
    };
    let flags = first.flags;
    let mut extents = Vec::with_capacity(attributes.len());

    for attribute in attributes {
        if attribute.flags != flags {
            return Err(Error::InconsistentGeometry {
                field: "attribute extent flags",
            });
        }

        let extent_compression_unit = match attribute.data {
            AttributeData::NonResident {
                compression_unit, ..
            } => compression_unit,
            _ => {
                return Err(Error::InconsistentGeometry {
                    field: "attribute extent type",
                });
            }
        };

        if extent_compression_unit != compression_unit {
            return Err(Error::InconsistentGeometry {
                field: "attribute extent compression unit",
            });
        }

        let runs = attribute.runs.ok_or(Error::InconsistentGeometry {
            field: "attribute extent runlist",
        })?;
        extents.push(runs);
    }

    let runs = Runlist::merge(&extents)?;

    Ok(ResolvedStream::NonResident {
        runs,
        data_size,
        allocated_size,
        initialized_size,
        compression_unit,
        flags,
    })
}

fn attribute_lowest_vcn(attribute: &Attribute<'_>) -> u64 {
    match attribute.header().data {
        AttributeData::Resident { .. } => 0,
        AttributeData::NonResident { lowest_vcn, .. } => lowest_vcn as u64,
    }
}

fn name_matches(name: &[u8], candidates: &[&[u8]]) -> bool {
    candidates.contains(&name)
}

fn decode_utf16(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .collect();

    String::from_utf16_lossy(&units)
}

fn check_data_flags(flags: u16) -> Result<()> {
    if flags & 0x4000 != 0 {
        return Err(Error::Unsupported { feature: "加密文件" });
    }

    Ok(())
}

/// 按 `$UpCase` 表比较两个 UTF-16 字符串。
fn upcase_eq(table: &[u16], left: &str, right: &str) -> bool {
    let mut left = left.encode_utf16();
    let mut right = right.encode_utf16();

    loop {
        match (left.next(), right.next()) {
            (None, None) => return true,
            (Some(left), Some(right)) => {
                let left = table.get(left as usize).copied().unwrap_or(left);
                let right = table.get(right as usize).copied().unwrap_or(right);

                if left != right {
                    return false;
                }
            }
            _ => return false,
        }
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

/// 按数据运行列表读取一段属性流。
fn read_stream<R: ReadAt>(
    reader: &mut R,
    runs: &Runlist,
    bytes_per_cluster: u64,
    mut offset: u64,
    mut buf: &mut [u8],
) -> Result<()> {
    if bytes_per_cluster == 0 {
        return Err(Error::InconsistentGeometry {
            field: "bytes_per_cluster",
        });
    }

    while !buf.is_empty() {
        let vcn = offset / bytes_per_cluster;
        let in_cluster = offset % bytes_per_cluster;

        let run = runs.find_run(vcn).ok_or(Error::MissingRun { vcn })?;
        let run_end_vcn = run
            .vcn
            .checked_add(run.clusters)
            .ok_or(Error::Overflow { context: "run end VCN" })?;
        let run_end_offset = run_end_vcn
            .checked_mul(bytes_per_cluster)
            .ok_or(Error::Overflow {
                context: "run end offset",
            })?;
        let available = run_end_offset
            .checked_sub(offset)
            .ok_or(Error::MissingRun { vcn })?;

        if available == 0 {
            return Err(Error::MissingRun { vcn });
        }

        let chunk = (buf.len() as u64).min(available) as usize;

        match run.lcn {
            Some(lcn) => {
                let run_offset = vcn
                    .checked_sub(run.vcn)
                    .ok_or(Error::Overflow { context: "run VCN offset" })?;
                let disk_offset = lcn
                    .checked_mul(bytes_per_cluster)
                    .and_then(|value| {
                        run_offset
                            .checked_mul(bytes_per_cluster)
                            .and_then(|offset| value.checked_add(offset))
                    })
                    .and_then(|value| value.checked_add(in_cluster))
                    .ok_or(Error::Overflow {
                        context: "disk offset",
                    })?;

                reader.read_exact_at(disk_offset, &mut buf[..chunk])?;
            }
            None => buf[..chunk].fill(0),
        }

        offset = offset.checked_add(chunk as u64).ok_or(Error::Overflow {
            context: "stream offset",
        })?;
        buf = &mut buf[chunk..];
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::upcase_eq;

    #[test]
    fn upcase_comparison_uses_table() {
        let mut table: Vec<u16> = (0..=u16::MAX).collect();

        for letter in b'a'..=b'z' {
            table[letter as usize] = (letter as u16) - 0x20;
        }

        table[0x017F] = 'S' as u16;

        assert!(upcase_eq(&table, "$UpCase", "$UPCA\u{017F}E"));
        assert!(!upcase_eq(&table, "abc", "abd"));
    }
}
