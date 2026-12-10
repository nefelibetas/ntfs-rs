//! NTFS 卷访问层。
//!
//! `mod.rs` 保留卷生命周期、路径查找和 USN 路径解析；
//! 属性解析、目录索引、数据流读取和 MFT 引导分别放在子模块里，
//! 避免单文件过大。

use std::cmp::Ordering;
use std::collections::HashSet;
use std::path::PathBuf;

use ntfs_core::{
    apply_fixup, BootSector, FileReference, IndxBlock, MftRecord, Namespace, ReparseTarget,
    Runlist, ATTRIBUTE_FILE_NAME, BOOT_SECTOR_SIZE,
};
use ntfs_win32::{RawVolume, Volume};

use crate::error::{Error, Result};
use crate::usn::UsnEvent;

mod attributes;
mod data;
mod directory;
mod mft;
mod scan;

pub use data::DataStream;
pub use mft::{
    CarvedMftRecord, MftIter, MftRecordBuffer, RecoveryCandidate, RecoveryEntry, RecoveryStatus,
};
pub use scan::{LogPageKind, LOG_PAGE_SIZE};

use mft::{bootstrap, validate_geometry};

pub(super) const EMPTY_NAME: &[u8] = &[];

const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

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
    mft_data_size: u64,
    mft_record_count: u64,
    mount_points: Vec<PathBuf>,
    volume_name: Option<PathBuf>,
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

        let (mft_runs, record_size, mft_data_size) = bootstrap(&mut raw, &boot)?;
        let mft_record_count = if record_size == 0 {
            0
        } else {
            mft_data_size / record_size as u64
        };

        Ok(Self {
            reader: raw,
            boot,
            mft_runs,
            record_size,
            mft_data_size,
            mft_record_count,
            mount_points: Vec::new(),
            volume_name: None,
            upcase: None,
        })
    }

    /// 使用卷枚举结果打开卷，并保留挂载点和卷 GUID。
    ///
    /// 绝对重解析点只有通过这个入口打开时才能判断是否属于当前卷。
    pub fn open_volume(volume: &Volume) -> Result<Self> {
        let raw = volume.open_raw()?;
        let mut ntfs = Self::open(raw)?;
        ntfs.mount_points = volume.mount_points.clone();
        ntfs.volume_name = volume.volume_name.clone();

        Ok(ntfs)
    }
}

impl<R: ReadAt> NtfsVolume<R> {
    /// 使用调用方提供的引导扇区和读取器打开卷。
    ///
    /// 这个入口不做 `FSCTL_GET_NTFS_VOLUME_DATA` 交叉校验，适合内存镜像测试
    /// 或已经通过其他方式拿到几何信息的调用方。
    pub fn open_with_boot(mut reader: R, boot: BootSector) -> Result<Self> {
        let (mft_runs, record_size, mft_data_size) = bootstrap(&mut reader, &boot)?;
        let mft_record_count = if record_size == 0 {
            0
        } else {
            mft_data_size / record_size as u64
        };

        Ok(Self {
            reader,
            boot,
            mft_runs,
            record_size,
            mft_data_size,
            mft_record_count,
            mount_points: Vec::new(),
            volume_name: None,
            upcase: None,
        })
    }

    /// 从读取器读取引导扇区并打开卷。
    ///
    /// 适合磁盘镜像；真实卷仍建议使用 `open` 或 `open_volume`，
    /// 以便通过 `FSCTL` 交叉校验几何信息并保留卷身份。
    pub fn open_reader(mut reader: R) -> Result<Self> {
        let mut boot_bytes = [0u8; BOOT_SECTOR_SIZE];
        reader.read_exact_at(0, &mut boot_bytes)?;
        let boot = BootSector::parse(&boot_bytes)?;

        Self::open_with_boot(reader, boot)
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

    /// 读取卷的原始字节，不经过 NTFS 运行列表。
    ///
    /// 用于 `$LogFile` 原始扫描或特征雕刻；库不会缓存或修改卷。
    pub fn read_raw_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
        self.reader.read_exact_at(offset, buf)?;
        Ok(())
    }

    /// 在原始卷区间内扫描字节签名。
    ///
    /// 回调收到命中偏移，可以通过 `read_raw_at` 读取完整结构。
    /// 内部按 1 MiB 分块并保留跨块重叠，适合查找 `FILE`、`INDX`、
    /// `RSTR`、`RCRD` 等签名的雕刻入口。
    pub fn scan_raw_magic<F>(
        &mut self,
        start: u64,
        end: u64,
        magic: &[u8],
        mut visit: F,
    ) -> Result<()>
    where
        F: FnMut(&mut NtfsVolume<R>, u64) -> Result<()>,
    {
        const CHUNK: usize = 1024 * 1024;

        if magic.is_empty() || magic.len() > CHUNK {
            return Err(Error::Unsupported {
                feature: "原始扫描签名长度",
            });
        }

        let volume_end = self
            .boot
            .total_sectors
            .saturating_mul(self.boot.bytes_per_sector as u64);
        let end = end.min(volume_end);
        let start = start.min(end);

        if start == end {
            return Ok(());
        }

        let mut prefix = Vec::new();
        let mut offset = start;

        while offset < end {
            let len = usize::try_from(end - offset)
                .unwrap_or(usize::MAX)
                .min(CHUNK);
            let mut buffer = vec![0u8; prefix.len() + len];
            buffer[..prefix.len()].copy_from_slice(&prefix);
            self.read_raw_at(offset, &mut buffer[prefix.len()..])?;

            let base = offset - prefix.len() as u64;
            let mut search = 0;

            while let Some(index) = find_bytes(&buffer[search..], magic) {
                let position = search + index;
                let absolute = base + position as u64;
                let match_end = absolute.saturating_add(magic.len() as u64);

                if absolute >= start && match_end > offset {
                    visit(self, absolute)?;
                }

                search = position + 1;
            }

            let keep = (magic.len() - 1).min(buffer.len());
            prefix.clear();
            prefix.extend_from_slice(&buffer[buffer.len() - keep..]);
            offset = offset.checked_add(len as u64).ok_or(Error::Overflow {
                context: "raw scan offset",
            })?;
        }

        Ok(())
    }

    /// 扫描原始卷中的 `FILE` 记录，应用 fixup 并只回调可解析记录。
    pub fn scan_raw_file_records<F>(
        &mut self,
        start: u64,
        end: u64,
        mut visit: F,
    ) -> Result<()>
    where
        F: FnMut(&mut NtfsVolume<R>, u64, &[u8]) -> Result<()>,
    {
        let record_size = self.record_size;
        let bytes_per_sector = self.boot.bytes_per_sector as usize;

        if record_size == 0 {
            return Err(Error::Unsupported {
                feature: "原始 FILE 记录大小",
            });
        }

        self.scan_raw_magic(start, end, b"FILE", |volume, offset| {
            let mut record = vec![0u8; record_size];

            if volume.read_raw_at(offset, &mut record).is_err() {
                return Ok(());
            }
            if apply_fixup(&mut record, bytes_per_sector).is_err() {
                return Ok(());
            }
            if MftRecord::parse(&record).is_err() {
                return Ok(());
            }

            visit(volume, offset, &record)
        })
    }

    /// 扫描原始卷中的 `INDX` 块，应用 fixup 并只回调可解析块。
    pub fn scan_raw_index_blocks<F>(
        &mut self,
        start: u64,
        end: u64,
        mut visit: F,
    ) -> Result<()>
    where
        F: FnMut(&mut NtfsVolume<R>, u64, &[u8]) -> Result<()>,
    {
        let block_size = self.boot.bytes_per_index_buffer as usize;
        let bytes_per_sector = self.boot.bytes_per_sector as usize;

        if block_size == 0 {
            return Err(Error::Unsupported {
                feature: "原始 INDX 块大小",
            });
        }

        self.scan_raw_magic(start, end, b"INDX", |volume, offset| {
            let mut block = vec![0u8; block_size];

            if volume.read_raw_at(offset, &mut block).is_err() {
                return Ok(());
            }
            if apply_fixup(&mut block, bytes_per_sector).is_err() {
                return Ok(());
            }
            if IndxBlock::parse(&block).is_err() {
                return Ok(());
            }

            visit(volume, offset, &block)
        })
    }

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
        let mut expected_sequence = None;

        for (index, component) in components.iter().enumerate() {
            let entry = self
                .find_directory_entry(current, expected_sequence, component)?
                .ok_or_else(|| Error::PathNotFound {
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

            current = entry.file_reference.record_number;
            expected_sequence = Some(entry.file_reference.sequence_number);
        }

        Err(Error::InvalidPath {
            path: path.to_string(),
        })
    }
    /// 按路径查找，并跟随相对符号链接。
    ///
    /// 只跟随 `SYMLINK_FLAG_RELATIVE` 的符号链接；绝对目标、挂载点和
    /// 跨卷目标返回 `Unsupported`。`max_depth` 限制连续跟随的重解析点数量。
    pub fn lookup_following(&mut self, path: &str, max_depth: usize) -> Result<DirEntry> {
        let mut pending = split_path_components(path);

        if pending.is_empty() {
            return Err(Error::InvalidPath {
                path: path.to_string(),
            });
        }

        pending.reverse();

        let mut current = 5u64;
        let mut current_sequence = None;
        let mut followed = 0usize;

        while let Some(component) = pending.pop() {
            if component == "." {
                continue;
            }

            if component == ".." {
                if current == 5 {
                    continue;
                }

                let record_bytes = self.read_mft_record(current)?;
                let record = MftRecord::parse(&record_bytes)?;

                if let Some(sequence) = current_sequence {
                    self.validate_sequence(
                        &record,
                        FileReference {
                            record_number: current,
                            sequence_number: sequence,
                        },
                    )?;
                }

                let (_, parent) = file_name_of_record(&record)?;
                current = parent.record_number;
                current_sequence = Some(parent.sequence_number);
                continue;
            }

            let entry = self
                .find_directory_entry(current, current_sequence, &component)?
                .ok_or_else(|| Error::PathNotFound {
                    path: path.to_string(),
                })?;
            let is_last = pending.is_empty();

            if entry.file_attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                followed += 1;

                if followed > max_depth {
                    return Err(Error::Unsupported {
                        feature: "重解析点跟随层数超限",
                    });
                }

                let target = self.reparse_target_of(&entry)?;
                let is_relative = target.symlink_flags.is_some_and(|flags| flags & 1 != 0);

                let target_components = if is_relative {
                    if target.substitute_name.starts_with('\\')
                        || target.substitute_name.starts_with('/')
                        || target.substitute_name.as_bytes().get(1) == Some(&b':')
                    {
                        return Err(Error::Unsupported {
                            feature: "绝对重解析目标",
                        });
                    }

                    let components = split_path_components(&target.substitute_name);

                    if components.is_empty() {
                        return Err(Error::Unsupported {
                            feature: "空重解析目标",
                        });
                    }

                    components
                } else {
                    let components = absolute_target_components(
                        &target.substitute_name,
                        &self.mount_points,
                        self.volume_name.as_ref(),
                    )
                    .ok_or(Error::Unsupported {
                        feature: "绝对重解析目标",
                    })?;

                    if components.is_empty() {
                        return Err(Error::Unsupported {
                            feature: "空重解析目标",
                        });
                    }

                    current = 5;
                    current_sequence = None;
                    components
                };

                for component in target_components.into_iter().rev() {
                    pending.push(component);
                }

                continue;
            }

            if is_last {
                return Ok(entry);
            }

            if !entry.is_directory() {
                return Err(Error::NotDirectory {
                    path: path.to_string(),
                });
            }

            current = entry.file_reference.record_number;
            current_sequence = Some(entry.file_reference.sequence_number);
        }

        Err(Error::PathNotFound {
            path: path.to_string(),
        })
    }

    fn reparse_target_of(&mut self, entry: &DirEntry) -> Result<ReparseTarget> {
        let info = self.file_info_at(entry.file_reference)?;
        let reparse = info.reparse.ok_or(Error::AttributeNotFound {
            name: "$REPARSE_POINT",
        })?;

        reparse.target.ok_or(Error::Unsupported {
            feature: "不支持的重解析点",
        })
    }

    pub fn read_file(&mut self, path: &str) -> Result<Vec<u8>> {
        let entry = self.lookup(path)?;
        self.read_entry_stream_all(&entry, EMPTY_NAME)
    }

    /// 读取整个文件，并跟随相对/同卷绝对符号链接。
    pub fn read_file_following(&mut self, path: &str, max_depth: usize) -> Result<Vec<u8>> {
        let entry = self.lookup_following(path, max_depth)?;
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

    /// 按文件引用解析当前路径。
    ///
    /// 目录返回自身路径，文件返回父目录加文件名；根目录返回空字符串。
    /// 序列号不匹配时返回 `StaleReference`。
    pub fn resolve_path(&mut self, reference: FileReference) -> Result<String> {
        if reference.record_number == 5 {
            let record_bytes = self.read_mft_record(5)?;
            let record = MftRecord::parse(&record_bytes)?;
            self.validate_sequence(&record, reference)?;
            return Ok(String::new());
        }

        let record_bytes = self.read_mft_record(reference.record_number)?;
        let record = MftRecord::parse(&record_bytes)?;
        self.validate_sequence(&record, reference)?;

        if record.header().is_directory() {
            return self.path_of_directory(reference);
        }

        let (name, parent) = file_name_of_record(&record)?;
        let parent_path = self.path_of_directory(parent)?;

        if parent_path.is_empty() {
            Ok(name)
        } else {
            Ok(format!("{parent_path}\\{name}"))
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
            self.validate_sequence(&record, current)?;

            if !record.header().is_directory() {
                return Err(Error::Unsupported {
                    feature: "父引用不是目录",
                });
            }

            let (name, parent) = file_name_of_record(&record)?;
            components.push(name);
            current = parent;
        }

        Err(Error::Unsupported {
            feature: "目录层级过深",
        })
    }
    pub(super) fn compare_names(&mut self, left: &str, right: &str) -> Result<Ordering> {
        if left.is_ascii() && right.is_ascii() {
            return Ok(left
                .bytes()
                .map(|byte| byte.to_ascii_uppercase())
                .cmp(right.bytes().map(|byte| byte.to_ascii_uppercase())));
        }

        self.ensure_upcase()?;

        let table = self.upcase.as_deref().ok_or(Error::InconsistentGeometry {
            field: "$UpCase table",
        })?;

        Ok(upcase_cmp(table, left, right))
    }
    pub(super) fn record_entry(&mut self, index: u64) -> Result<DirEntry> {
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

    pub(super) fn validate_sequence(
        &self,
        record: &MftRecord<'_>,
        reference: FileReference,
    ) -> Result<()> {
        if record.header().sequence_number != reference.sequence_number {
            return Err(Error::StaleReference {
                record_number: reference.record_number,
            });
        }

        Ok(())
    }

    pub(super) fn validate_reference(
        &self,
        record: &MftRecord<'_>,
        reference: FileReference,
    ) -> Result<()> {
        self.validate_sequence(record, reference)?;

        if record.header().is_directory() {
            return Err(Error::Unsupported {
                feature: "把目录当作文件读取",
            });
        }

        Ok(())
    }
}

fn split_path_components(path: &str) -> Vec<String> {
    path.split(['\\', '/'])
        .filter(|component| !component.is_empty())
        .map(str::to_string)
        .collect()
}

fn starts_with_ignore_ascii_case(value: &str, prefix: &str) -> bool {
    value
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}

fn absolute_target_components(
    target: &str,
    mount_points: &[PathBuf],
    volume_name: Option<&PathBuf>,
) -> Option<Vec<String>> {
    let target = target.replace('/', "\\");
    let target = target
        .strip_prefix("\\\\?\\")
        .or_else(|| target.strip_prefix("\\??\\"))
        .unwrap_or(&target);

    if let Some(volume_name) = volume_name {
        let volume_name = volume_name.to_string_lossy().replace('/', "\\");
        let volume_name = volume_name
            .strip_prefix("\\\\?\\")
            .unwrap_or(&volume_name);

        if starts_with_ignore_ascii_case(target, volume_name) {
            return Some(split_path_components(&target[volume_name.len()..]));
        }
    }

    let mut best = None;

    for mount in mount_points {
        let mount = mount.to_string_lossy().replace('/', "\\");

        if starts_with_ignore_ascii_case(target, &mount)
            && best.is_none_or(|length| mount.len() > length)
        {
            best = Some(mount.len());
        }
    }

    if let Some(length) = best {
        return Some(split_path_components(&target[length..]));
    }

    if target.starts_with("\\\\") {
        return None;
    }

    target
        .strip_prefix('\\')
        .map(split_path_components)
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn file_name_of_record(record: &MftRecord<'_>) -> Result<(String, FileReference)> {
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

    chosen
        .or(fallback)
        .ok_or(Error::AttributeNotFound { name: "$FILE_NAME" })
}

fn upcase_cmp(table: &[u16], left: &str, right: &str) -> Ordering {
    let mut left = left.encode_utf16();
    let mut right = right.encode_utf16();

    loop {
        match (left.next(), right.next()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(left), Some(right)) => {
                let left = table.get(left as usize).copied().unwrap_or(left);
                let right = table.get(right as usize).copied().unwrap_or(right);

                match left.cmp(&right) {
                    Ordering::Equal => continue,
                    other => return other,
                }
            }
        }
    }
}
#[cfg(test)]
mod tests {
    use std::cmp::Ordering;
    use std::path::PathBuf;

    use super::{absolute_target_components, upcase_cmp};

    #[test]
    fn upcase_comparison_uses_table() {
        let mut table: Vec<u16> = (0..=u16::MAX).collect();

        for letter in b'a'..=b'z' {
            table[letter as usize] = (letter as u16) - 0x20;
        }

        table[0x017F] = 'S' as u16;

        assert_eq!(
            upcase_cmp(&table, "$UpCase", "$UPCA\u{017F}E"),
            Ordering::Equal
        );
        assert_eq!(upcase_cmp(&table, "abc", "abd"), Ordering::Less);
        assert_eq!(upcase_cmp(&table, "abd", "abc"), Ordering::Greater);
    }

    #[test]
    fn normalizes_absolute_reparse_targets() {
        let mounts = vec![PathBuf::from("C:\\"), PathBuf::from("C:\\Mount\\")];
        let volume = Some(PathBuf::from("\\\\?\\Volume{ABC}\\"));

        let components =
            |target: &str| absolute_target_components(target, &mounts, volume.as_ref());

        assert_eq!(
            components("\\??\\C:\\foo\\bar"),
            Some(vec!["foo".to_string(), "bar".to_string()])
        );
        assert_eq!(
            components("\\\\?\\C:\\foo"),
            Some(vec!["foo".to_string()])
        );
        assert_eq!(
            components("C:\\Mount\\file"),
            Some(vec!["file".to_string()])
        );
        assert_eq!(
            components("\\??\\volume{abc}\\file"),
            Some(vec!["file".to_string()])
        );
        assert_eq!(
            components("\\Windows"),
            Some(vec!["Windows".to_string()])
        );
        assert_eq!(components("D:\\file"), None);
        assert_eq!(components("file"), None);
        assert_eq!(components("\\\\server\\share\\file"), None);
    }
}
