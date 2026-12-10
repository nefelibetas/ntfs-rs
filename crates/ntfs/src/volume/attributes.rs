use std::collections::HashSet;

use ntfs_core::{
    Attribute, AttributeData, AttributeList, FileName, FileReference, MftRecord, ReparsePoint,
    Runlist, StandardInformation, VolumeInformation, ATTRIBUTE_ATTRIBUTE_LIST, ATTRIBUTE_DATA,
    ATTRIBUTE_FILE_NAME, ATTRIBUTE_REPARSE_POINT, ATTRIBUTE_STANDARD_INFORMATION,
    ATTRIBUTE_VOLUME_INFORMATION, ATTRIBUTE_VOLUME_NAME,
};

use crate::error::{Error, Result};
use crate::file::{DataStreamInfo, FileInfo, FileNameInfo, ReparsePointInfo, VolumeInfo};

use super::{DirEntry, NtfsVolume, ReadAt};

impl<R: ReadAt> NtfsVolume<R> {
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

    /// 读取文件元数据：标准信息、所有 `$FILE_NAME`、无名数据流大小。
    pub fn file_info(&mut self, entry: &DirEntry) -> Result<FileInfo> {
        self.file_info_at(entry.file_reference)
    }

    /// 按文件引用读取文件元数据。
    pub fn file_info_at(&mut self, reference: FileReference) -> Result<FileInfo> {
        let record_bytes = self.read_mft_record(reference.record_number)?;
        let record = MftRecord::parse(&record_bytes)?;
        self.validate_sequence(&record, reference)?;

        self.file_info_from_record(&record, reference)
    }

    /// 从已经解析的记录读取文件元数据。
    pub(super) fn file_info_from_record(
        &mut self,
        record: &MftRecord<'_>,
        reference: FileReference,
    ) -> Result<FileInfo> {
        let attributes = self.resolve_attributes_matching(
            record,
            reference.record_number,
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
            file_reference: reference,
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
        self.list_data_streams_at(entry.file_reference)
    }

    /// 按文件引用列出所有 `$DATA` 流。
    pub fn list_data_streams_at(&mut self, reference: FileReference) -> Result<Vec<DataStreamInfo>> {
        let record_bytes = self.read_mft_record(reference.record_number)?;
        let record = MftRecord::parse(&record_bytes)?;
        self.validate_sequence(&record, reference)?;

        let attributes =
            self.resolve_attributes_all(&record, reference.record_number, ATTRIBUTE_DATA)?;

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

    pub(super) fn resolve_attributes_matching<F>(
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

    pub(super) fn resolve_stream(
        &mut self,
        record: &MftRecord<'_>,
        record_number: u64,
        type_code: u32,
        names: &[&[u8]],
    ) -> Result<ResolvedStream> {
        let attributes = self.resolve_attributes(record, record_number, type_code, names)?;
        resolve_stream_attributes(attributes)
    }

}

pub(super) struct ResolvedAttribute {
    pub(super) type_code: u32,
    pub(super) name: String,
    pub(super) lowest_vcn: u64,
    pub(super) flags: u16,
    pub(super) data: AttributeData,
    pub(super) resident: Option<Vec<u8>>,
    pub(super) runs: Option<Runlist>,
}

impl ResolvedAttribute {
    pub(super) fn from_attribute(attribute: &Attribute<'_>) -> Result<Self> {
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

#[derive(Clone, Debug)]
pub(super) enum ResolvedStream {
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
pub(super) fn merge_non_resident(mut attributes: Vec<ResolvedAttribute>) -> Result<ResolvedStream> {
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

pub(super) fn attribute_lowest_vcn(attribute: &Attribute<'_>) -> u64 {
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

