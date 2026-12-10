use std::collections::HashSet;

use ntfs_core::{
    apply_fixup, AttributeData, AttributeList, Bitmap, BootSector, FileReference, MftRecord, Runlist,
    ATTRIBUTE_ATTRIBUTE_LIST, ATTRIBUTE_DATA,
};
use ntfs_win32::NtfsVolumeData;

use crate::error::{Error, Result};
use crate::file::FileInfo;

use super::attributes::{attribute_lowest_vcn, ResolvedAttribute};
use super::data::{read_stream, DataStream};
use super::{NtfsVolume, ReadAt, EMPTY_NAME};

impl<R: ReadAt> NtfsVolume<R> {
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

    /// 读取 MFT 记录原始字节，不应用 USA fixup。
    ///
    /// 用于恢复损坏记录；调用方需要自行处理扇区尾的更新序列。
    pub fn read_mft_record_raw(&mut self, index: u64) -> Result<Vec<u8>> {
        read_mft_record_raw_with_runs(
            &mut self.reader,
            &self.boot,
            &self.mft_runs,
            self.record_size,
            index,
        )
    }

    /// `$MFT::$DATA` 的有效数据长度。
    pub fn mft_data_size(&self) -> u64 {
        self.mft_data_size
    }

    /// 有效 MFT 记录数。
    pub fn mft_record_count(&self) -> u64 {
        self.mft_record_count
    }

    /// 遍历所有有效 MFT 记录。
    ///
    /// 每条记录单独读取；损坏或不存在的记录会作为 `Err` 返回，迭代继续。
    pub fn iter_mft(&mut self) -> MftIter<'_, R> {
        MftIter::new(self, 0, self.mft_record_count)
    }

    /// 扫描所有未使用的 MFT 记录，返回可解析的候选恢复项。
    ///
    /// 单条记录读取或解析失败会跳过；没有 `$FILE_NAME` 的记录也会跳过。
    /// 目录项同样返回，但其 `$DATA` 通常不可读。
    pub fn scan_deleted(&mut self) -> Vec<RecoveryEntry> {
        let count = self.mft_record_count;
        let mut entries = Vec::new();

        for index in 0..count {
            let record_bytes = match self.read_mft_record(index) {
                Ok(bytes) => bytes,
                Err(_) => continue,
            };
            let record = match MftRecord::parse(&record_bytes) {
                Ok(record) => record,
                Err(_) => continue,
            };

            if record.header().is_in_use() {
                continue;
            }

            let reference = FileReference {
                record_number: index,
                sequence_number: record.header().sequence_number,
            };
            let info = match self.file_info_at(reference) {
                Ok(info) => info,
                Err(_) => continue,
            };

            if info.names.is_empty() {
                continue;
            }

            entries.push(RecoveryEntry { reference, info });
        }

        entries
    }

    /// 判断删除记录的数据是否可能已被覆盖。
    ///
    /// 驻留流直接返回 `resident = true`；非驻留流按 `$Bitmap`
    /// 统计分配簇中仍空闲和被重新分配的数量。
    pub fn recovery_status(&mut self, reference: FileReference) -> Result<RecoveryStatus> {
        let stream = self.open_data_stream_at(reference)?;

        if stream.is_resident() {
            return recovery_status_for_stream(&stream, None);
        }

        let bitmap_bytes = self.read_cluster_bitmap()?;
        let bitmap = Bitmap::parse(&bitmap_bytes);

        recovery_status_for_stream(&stream, Some(&bitmap))
    }

    /// 扫描删除记录并计算数据占用状态。
    pub fn scan_deleted_with_status(&mut self) -> Vec<RecoveryCandidate> {
        let entries = self.scan_deleted();
        let mut bitmap_bytes: Option<Vec<u8>> = None;
        let mut candidates = Vec::new();

        for entry in entries {
            let stream = match self.open_data_stream_at(entry.reference) {
                Ok(stream) => stream,
                Err(_) => continue,
            };

            if !stream.is_resident() && bitmap_bytes.is_none() {
                match self.read_cluster_bitmap() {
                    Ok(bytes) => bitmap_bytes = Some(bytes),
                    Err(_) => break,
                }
            }

            let bitmap = bitmap_bytes.as_deref().map(Bitmap::parse);
            let status = match recovery_status_for_stream(&stream, bitmap.as_ref()) {
                Ok(status) => status,
                Err(_) => continue,
            };

            candidates.push(RecoveryCandidate { entry, status });
        }

        candidates
    }

    /// 读取一个恢复候选的无名 `$DATA` 流。
    ///
    /// 目录或没有数据流的记录会返回错误；调用方应先用
    /// `recovery_status` 判断簇是否可能已被覆盖。
    pub fn open_recovery_stream(&mut self, entry: &RecoveryEntry) -> Result<DataStream> {
        if entry.info.is_directory {
            return Err(Error::Unsupported {
                feature: "恢复目录数据",
            });
        }

        self.open_data_stream_at(entry.reference)
    }

    /// 读取一个恢复候选的无名 `$DATA` 流。
    pub fn read_recovery(&mut self, entry: &RecoveryEntry) -> Result<Vec<u8>> {
        let stream = self.open_recovery_stream(entry)?;
        let size = usize::try_from(stream.size()).map_err(|_| Error::Unsupported {
            feature: "恢复文件大小超出地址空间",
        })?;

        let mut data = Vec::new();
        data.try_reserve_exact(size)
            .map_err(|_| Error::Unsupported {
                feature: "恢复文件过大，无法一次性读入",
            })?;
        data.resize(size, 0);

        let read = stream.read(self, 0, &mut data)?;
        data.truncate(read);

        Ok(data)
    }

    /// 只返回没有发现簇被重新占用的候选。
    pub fn scan_deleted_intact(&mut self) -> Vec<RecoveryCandidate> {
        self.scan_deleted_with_status()
            .into_iter()
            .filter(|candidate| candidate.likely_intact())
            .collect()
    }

    /// 遍历指定范围内的 MFT 记录。
    ///
    /// `start` 和 `end` 会被限制在 `0..=mft_record_count()`。
    pub fn iter_mft_range(&mut self, start: u64, end: u64) -> MftIter<'_, R> {
        MftIter::new(self, start, end)
    }

    /// 扫描 MFT，回调中可以继续使用卷读取属性或数据。
    ///
    /// 单条记录读取失败会跳过；回调返回错误时立即停止。
    pub fn scan_mft<F>(&mut self, visit: F) -> Result<()>
    where
        F: FnMut(&mut NtfsVolume<R>, u64, &[u8]) -> Result<()>,
    {
        self.scan_mft_range(0, self.mft_record_count, visit)
    }

    /// 扫描指定范围的 MFT 记录，回调中可以继续使用卷。
    ///
    /// 单条记录读取失败会跳过；回调返回错误时立即停止。
    pub fn scan_mft_range<F>(&mut self, start: u64, end: u64, mut visit: F) -> Result<()>
    where
        F: FnMut(&mut NtfsVolume<R>, u64, &[u8]) -> Result<()>,
    {
        let end = end.min(self.mft_record_count);
        let start = start.min(end);

        for index in start..end {
            let bytes = match self.read_mft_record(index) {
                Ok(bytes) => bytes,
                Err(_) => continue,
            };

            visit(self, index, &bytes)?;
        }

        Ok(())
    }

    /// 扫描 MFT 原始记录，不应用 USA fixup。
    ///
    /// 适合损坏记录的恢复扫描；单条记录读取失败会跳过。
    pub fn scan_mft_raw<F>(&mut self, visit: F) -> Result<()>
    where
        F: FnMut(&mut NtfsVolume<R>, u64, &[u8]) -> Result<()>,
    {
        self.scan_mft_raw_range(0, self.mft_record_count, visit)
    }

    /// 扫描指定范围的原始 MFT 记录。
    pub fn scan_mft_raw_range<F>(&mut self, start: u64, end: u64, mut visit: F) -> Result<()>
    where
        F: FnMut(&mut NtfsVolume<R>, u64, &[u8]) -> Result<()>,
    {
        let end = end.min(self.mft_record_count);
        let start = start.min(end);

        for index in start..end {
            let bytes = match self.read_mft_record_raw(index) {
                Ok(bytes) => bytes,
                Err(_) => continue,
            };

            visit(self, index, &bytes)?;
        }

        Ok(())
    }

    /// 扫描原始卷并收集可解析的 `FILE` 记录。
    pub fn carve_file_records(
        &mut self,
        start: u64,
        end: u64,
    ) -> Result<Vec<CarvedMftRecord>> {
        let mut records = Vec::new();

        self.scan_raw_file_records(start, end, |_volume, offset, bytes| {
            if let Ok(record) = MftRecord::parse(bytes) {
                let header = record.header();

                records.push(CarvedMftRecord {
                    offset,
                    record_number: header.record_number as u64,
                    sequence_number: header.sequence_number,
                    is_in_use: header.is_in_use(),
                    is_directory: header.is_directory(),
                    bytes: bytes.to_vec(),
                });
            }

            Ok(())
        })?;

        Ok(records)
    }
}

/// 从原始卷雕刻出的 FILE 记录。
#[derive(Clone, Debug)]
pub struct CarvedMftRecord {
    pub offset: u64,
    pub record_number: u64,
    pub sequence_number: u16,
    pub is_in_use: bool,
    pub is_directory: bool,
    pub bytes: Vec<u8>,
}

impl CarvedMftRecord {
    /// 解析雕刻记录。
    pub fn parse(&self) -> Result<MftRecord<'_>> {
        Ok(MftRecord::parse(&self.bytes)?)
    }

    fn reference(&self) -> FileReference {
        FileReference {
            record_number: self.record_number,
            sequence_number: self.sequence_number,
        }
    }

    /// 从雕刻字节直接解析文件信息。
    pub fn file_info<R: ReadAt>(
        &self,
        volume: &mut NtfsVolume<R>,
    ) -> Result<FileInfo> {
        let record = self.parse()?;
        volume.file_info_from_record(&record, self.reference())
    }

    /// 从雕刻字节直接打开无名 `$DATA` 流。
    pub fn open_data_stream<R: ReadAt>(
        &self,
        volume: &mut NtfsVolume<R>,
    ) -> Result<DataStream> {
        let record = self.parse()?;
        volume.open_data_stream_from_record(&record, self.reference(), EMPTY_NAME)
    }

    /// 从雕刻字节读取无名 `$DATA` 流全部内容。
    pub fn read_data<R: ReadAt>(
        &self,
        volume: &mut NtfsVolume<R>,
    ) -> Result<Vec<u8>> {
        let stream = self.open_data_stream(volume)?;
        let size = usize::try_from(stream.size()).map_err(|_| Error::Unsupported {
            feature: "雕刻文件大小超出地址空间",
        })?;
        let mut data = vec![0u8; size];
        let read = stream.read(volume, 0, &mut data)?;
        data.truncate(read);

        Ok(data)
    }
}

/// 一条未使用 MFT 记录对应的候选恢复项。
#[derive(Clone, Debug)]
pub struct RecoveryEntry {
    pub reference: FileReference,
    pub info: FileInfo,
}

impl RecoveryEntry {
    /// 优先返回 Win32 命名空间名称，否则返回第一个名称。
    pub fn primary_name(&self) -> Option<&str> {
        self.info
            .names
            .iter()
            .find(|name| name.namespace.is_win32())
            .or_else(|| self.info.names.first())
            .map(|name| name.name.as_str())
    }
}

/// 删除记录的数据占用状态。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RecoveryStatus {
    /// 数据驻留在 MFT 记录内。
    pub resident: bool,
    /// 非驻留运行列表中的已分配簇数。
    pub allocated_clusters: u64,
    /// 仍空闲的簇数。
    pub free_clusters: u64,
    /// 已被其他数据占用的簇数。
    pub used_clusters: u64,
}

impl RecoveryStatus {
    /// 是否没有发现被重新占用的簇。
    ///
    /// 这只能说明数据“可能完整”；仍需实际读取校验。
    pub fn likely_intact(&self) -> bool {
        self.used_clusters == 0
    }
}

/// 一个删除记录及其数据占用状态。
#[derive(Clone, Debug)]
pub struct RecoveryCandidate {
    pub entry: RecoveryEntry,
    pub status: RecoveryStatus,
}

impl RecoveryCandidate {
    /// 是否没有发现被重新占用的簇。
    pub fn likely_intact(&self) -> bool {
        self.status.likely_intact()
    }
}

fn recovery_status_for_stream(
    stream: &DataStream,
    bitmap: Option<&Bitmap<'_>>,
) -> Result<RecoveryStatus> {
    if stream.is_resident() {
        return Ok(RecoveryStatus {
            resident: true,
            ..RecoveryStatus::default()
        });
    }

    let bitmap = bitmap.ok_or(Error::Unsupported {
        feature: "簇位图不可用",
    })?;
    let runs = stream.runs().ok_or(Error::InconsistentGeometry {
        field: "non-resident stream runs",
    })?;
    let mut status = RecoveryStatus::default();

    for run in runs.runs() {
        let Some(lcn) = run.lcn else {
            continue;
        };

        status.allocated_clusters = status
            .allocated_clusters
            .checked_add(run.clusters)
            .ok_or(Error::Overflow {
                context: "recovery allocated clusters",
            })?;
        let end = lcn.checked_add(run.clusters).ok_or(Error::Overflow {
            context: "recovery cluster range",
        })?;

        for cluster in lcn..end {
            if bitmap.is_used(cluster) {
                status.used_clusters += 1;
            } else {
                status.free_clusters += 1;
            }
        }
    }

    Ok(status)
}

/// 一条已读取并应用 fixup 的 MFT 记录。
#[derive(Clone, Debug)]
pub struct MftRecordBuffer {
    index: u64,
    bytes: Vec<u8>,
}

impl MftRecordBuffer {
    /// MFT 记录号。
    pub fn index(&self) -> u64 {
        self.index
    }

    /// 已应用 fixup 的原始记录字节。
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// 解析为 `ntfs_core::MftRecord`。
    pub fn parse(&self) -> Result<MftRecord<'_>> {
        Ok(MftRecord::parse(&self.bytes)?)
    }
}

/// 按记录号顺序遍历 MFT。
pub struct MftIter<'a, R> {
    volume: &'a mut NtfsVolume<R>,
    next: u64,
    end: u64,
}

impl<'a, R: ReadAt> MftIter<'a, R> {
    fn new(volume: &'a mut NtfsVolume<R>, start: u64, end: u64) -> Self {
        let end = end.min(volume.mft_record_count);
        let start = start.min(end);

        Self {
            volume,
            next: start,
            end,
        }
    }
}

impl<R: ReadAt> Iterator for MftIter<'_, R> {
    type Item = Result<MftRecordBuffer>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.next >= self.end {
            return None;
        }

        let index = self.next;
        self.next += 1;

        Some(
            self.volume
                .read_mft_record(index)
                .map(|bytes| MftRecordBuffer { index, bytes }),
        )
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let remaining = usize::try_from(self.end - self.next).unwrap_or(usize::MAX);
        (remaining, Some(remaining))
    }
}

impl<R: ReadAt> ExactSizeIterator for MftIter<'_, R> {}

fn load_record_zero<R: ReadAt>(reader: &mut R, boot: &BootSector) -> Result<Vec<u8>> {
    if let Ok(bytes) = read_fixed_record(reader, boot, boot.mft_lcn)
        && MftRecord::parse(&bytes).is_ok()
    {
        return Ok(bytes);
    }

    let bytes = read_fixed_record(reader, boot, boot.mft_mirror_lcn)?;
    MftRecord::parse(&bytes)?;

    Ok(bytes)
}

fn read_fixed_record<R: ReadAt>(
    reader: &mut R,
    boot: &BootSector,
    lcn: u64,
) -> Result<Vec<u8>> {
    let offset = lcn
        .checked_mul(boot.bytes_per_cluster as u64)
        .ok_or(Error::Overflow {
            context: "MFT record 0 offset",
        })?;

    let mut record = vec![0u8; boot.bytes_per_file_record as usize];
    reader.read_exact_at(offset, &mut record)?;
    apply_fixup(&mut record, boot.bytes_per_sector as usize)?;

    Ok(record)
}

pub(super) fn bootstrap<R: ReadAt>(
    reader: &mut R,
    boot: &BootSector,
) -> Result<(Runlist, usize, u64)> {
    let record_size = boot.bytes_per_file_record as usize;
    let record_bytes = load_record_zero(reader, boot)?;
    let record = MftRecord::parse(&record_bytes)?;
    let base_attributes = unnamed_data_attributes(&record)?;
    let data_size = mft_data_size(&base_attributes)?;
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

    Ok((runs, record_size, data_size))
}

fn read_mft_record_with_runs<R: ReadAt>(
    reader: &mut R,
    boot: &BootSector,
    runs: &Runlist,
    record_size: usize,
    index: u64,
) -> Result<Vec<u8>> {
    let mut record = read_mft_record_raw_with_runs(reader, boot, runs, record_size, index)?;
    apply_fixup(&mut record, boot.bytes_per_sector as usize)?;

    Ok(record)
}

fn read_mft_record_raw_with_runs<R: ReadAt>(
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

fn mft_data_size(attributes: &[ResolvedAttribute]) -> Result<u64> {
    let mut data_size = 0u64;

    for attribute in attributes {
        match attribute.data {
            AttributeData::NonResident { data_size: size, .. } => {
                data_size = data_size.max(size);
            }
            AttributeData::Resident { .. } => {
                return Err(Error::Unsupported {
                    feature: "驻留的 $MFT 数据",
                });
            }
        }
    }

    if data_size == 0 {
        return Err(Error::AttributeNotFound {
            name: "$MFT::$DATA",
        });
    }

    Ok(data_size)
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

pub(super) fn validate_geometry(geometry: &NtfsVolumeData, boot: &BootSector) -> Result<()> {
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

