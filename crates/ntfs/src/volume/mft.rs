use std::collections::HashSet;

use ntfs_core::{
    apply_fixup, AttributeData, AttributeList, BootSector, FileReference, MftRecord, Runlist,
    ATTRIBUTE_ATTRIBUTE_LIST, ATTRIBUTE_DATA,
};
use ntfs_win32::NtfsVolumeData;

use crate::error::{Error, Result};

use super::attributes::{attribute_lowest_vcn, ResolvedAttribute};
use super::data::read_stream;
use super::{NtfsVolume, ReadAt};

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

    /// 遍历指定范围内的 MFT 记录。
    ///
    /// `start` 和 `end` 会被限制在 `0..=mft_record_count()`。
    pub fn iter_mft_range(&mut self, start: u64, end: u64) -> MftIter<'_, R> {
        MftIter::new(self, start, end)
    }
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

pub(super) fn bootstrap<R: ReadAt>(
    reader: &mut R,
    boot: &BootSector,
) -> Result<(Runlist, usize, u64)> {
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

