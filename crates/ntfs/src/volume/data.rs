use ntfs_core::{FileReference, MftRecord, Runlist, ATTRIBUTE_DATA};

use crate::error::{Error, Result};

use super::attributes::ResolvedStream;
use super::{DirEntry, NtfsVolume, ReadAt, EMPTY_NAME};

impl<R: ReadAt> NtfsVolume<R> {
    /// 解析文件的 `$DATA` 流并返回可重复读取的句柄。
    ///
    /// 句柄持有本次解析出的运行列表，不是缓存：卷后续变化不会自动反映，
    /// 需要最新状态时重新打开。
    pub fn open_data_stream(&mut self, entry: &DirEntry) -> Result<DataStream> {
        self.open_data_stream_at(entry.file_reference)
    }

    /// 按文件引用解析无名 `$DATA` 流。
    pub fn open_data_stream_at(&mut self, reference: FileReference) -> Result<DataStream> {
        self.open_data_stream_bytes(reference, EMPTY_NAME)
    }

    /// 按路径解析无名 `$DATA` 流。
    pub fn open_data_stream_path(&mut self, path: &str) -> Result<DataStream> {
        let entry = self.lookup(path)?;
        self.open_data_stream(&entry)
    }

    /// 解析指定命名 `$DATA` 流并返回可重复读取的句柄。
    pub fn open_named_data_stream(&mut self, entry: &DirEntry, name: &str) -> Result<DataStream> {
        self.open_named_data_stream_at(entry.file_reference, name)
    }

    /// 按文件引用解析指定命名 `$DATA` 流。
    pub fn open_named_data_stream_at(
        &mut self,
        reference: FileReference,
        name: &str,
    ) -> Result<DataStream> {
        let encoded: Vec<u8> = name
            .encode_utf16()
            .flat_map(|unit| unit.to_le_bytes())
            .collect();

        self.open_data_stream_bytes(reference, &encoded)
    }

    /// 按路径解析指定命名 `$DATA` 流。
    pub fn open_named_data_stream_path(
        &mut self,
        path: &str,
        name: &str,
    ) -> Result<DataStream> {
        let entry = self.lookup(path)?;
        self.open_named_data_stream(&entry, name)
    }

    /// 按路径读取指定命名 `$DATA` 流；`name` 为空表示无名流。
    pub fn read_named_stream(&mut self, path: &str, name: &str) -> Result<Vec<u8>> {
        let entry = self.lookup(path)?;
        let encoded: Vec<u8> = name
            .encode_utf16()
            .flat_map(|unit| unit.to_le_bytes())
            .collect();

        self.read_entry_stream_all(&entry, &encoded)
    }

    /// 按 MFT 记录号打开无名 `$DATA` 流。
    ///
    /// 适合 `$LogFile`、`$Secure` 等系统文件；不做 in-use 检查。
    pub fn open_record_data_stream(&mut self, record_number: u64) -> Result<DataStream> {
        let record_bytes = self.read_mft_record(record_number)?;
        let record = MftRecord::parse(&record_bytes)?;
        let reference = FileReference {
            record_number,
            sequence_number: record.header().sequence_number,
        };

        self.open_data_stream_at(reference)
    }

    /// 打开 `$LogFile` 的无名 `$DATA` 流。
    pub fn open_log_file(&mut self) -> Result<DataStream> {
        self.open_record_data_stream(2)
    }

    /// 读取 `$Bitmap` 的原始字节。
    ///
    /// 每个簇对应 1 bit，低位在前。调用方可以用 `ntfs_core::Bitmap`
    /// 查询簇是否已分配。
    pub fn read_cluster_bitmap(&mut self) -> Result<Vec<u8>> {
        let record_bytes = self.read_mft_record(6)?;
        let record = MftRecord::parse(&record_bytes)?;
        let reference = FileReference {
            record_number: 6,
            sequence_number: record.header().sequence_number,
        };

        self.read_entry_stream_all_at(reference, EMPTY_NAME)
    }

    fn open_data_stream_bytes(
        &mut self,
        reference: FileReference,
        name: &[u8],
    ) -> Result<DataStream> {
        let record_bytes = self.read_mft_record(reference.record_number)?;
        let record = MftRecord::parse(&record_bytes)?;

        self.open_data_stream_from_record_bytes(&record, reference, name)
    }

    pub fn open_data_stream_from_record(
        &mut self,
        record: &MftRecord<'_>,
        reference: FileReference,
        name: &str,
    ) -> Result<DataStream> {
        let encoded: Vec<u8> = name
            .encode_utf16()
            .flat_map(|unit| unit.to_le_bytes())
            .collect();

        self.open_data_stream_from_record_bytes(record, reference, &encoded)
    }

    fn open_data_stream_from_record_bytes(
        &mut self,
        record: &MftRecord<'_>,
        reference: FileReference,
        name: &[u8],
    ) -> Result<DataStream> {
        self.validate_reference(record, reference)?;

        let stream = self.resolve_stream(
            record,
            reference.record_number,
            ATTRIBUTE_DATA,
            &[name],
        )?;

        Ok(DataStream { stream })
    }

    /// 解析一次流并读取全部内容。
    pub(super) fn read_entry_stream_all(
        &mut self,
        entry: &DirEntry,
        name: &[u8],
    ) -> Result<Vec<u8>> {
        self.read_entry_stream_all_at(entry.file_reference, name)
    }

    fn read_entry_stream_all_at(
        &mut self,
        reference: FileReference,
        name: &[u8],
    ) -> Result<Vec<u8>> {
        let stream = self.open_data_stream_bytes(reference, name)?;
        let size = usize::try_from(stream.size()).map_err(|_| Error::Unsupported {
            feature: "文件大小超出地址空间",
        })?;

        let mut data = Vec::new();
        data.try_reserve_exact(size)
            .map_err(|_| Error::Unsupported {
                feature: "文件过大，无法一次性读入",
            })?;
        data.resize(size, 0);

        let read = stream.read(self, 0, &mut data)?;
        data.truncate(read);

        Ok(data)
    }

    pub(super) fn ensure_upcase(&mut self) -> Result<()> {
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

    pub(super) fn read_entry_data(
        &mut self,
        entry: &DirEntry,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize> {
        self.read_entry_data_named(entry, EMPTY_NAME, offset, buf)
    }

    pub(super) fn read_entry_data_named(
        &mut self,
        entry: &DirEntry,
        name: &[u8],
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize> {
        let stream = self.open_data_stream_bytes(entry.file_reference, name)?;
        stream.read(self, offset, buf)
    }

    fn read_stream_data(
        &mut self,
        stream: &ResolvedStream,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize> {
        let flags = match stream {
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
                runs,
                *data_size,
                *initialized_size,
                *compression_unit,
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
                        runs,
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

/// 已解析的 `$DATA` 流句柄。
///
/// 持有本次解析出的驻留数据或运行列表，用于对同一文件连续读取多段，
/// 避免每次范围读取都重新读取并解析 MFT 记录。它不是缓存：
/// 句柄反映创建时的卷状态，卷变化后需要重新打开。
#[derive(Clone, Debug)]
pub struct DataStream {
    stream: ResolvedStream,
}

impl DataStream {
    /// 流是否驻留在 MFT 记录中。
    pub fn is_resident(&self) -> bool {
        matches!(self.stream, ResolvedStream::Resident { .. })
    }

    /// 非驻留流的运行列表；驻留流返回 `None`。
    pub fn runs(&self) -> Option<&Runlist> {
        match &self.stream {
            ResolvedStream::Resident { .. } => None,
            ResolvedStream::NonResident { runs, .. } => Some(runs),
        }
    }

    /// 流的逻辑大小。
    pub fn size(&self) -> u64 {
        match &self.stream {
            ResolvedStream::Resident { value, .. } => value.len() as u64,
            ResolvedStream::NonResident { data_size, .. } => *data_size,
        }
    }

    /// 流的分配大小。
    pub fn allocated_size(&self) -> u64 {
        match &self.stream {
            ResolvedStream::Resident { value, .. } => value.len() as u64,
            ResolvedStream::NonResident { allocated_size, .. } => *allocated_size,
        }
    }

    /// 从流中读取一段，返回实际读取的字节数。
    pub fn read<R: ReadAt>(
        &self,
        volume: &mut NtfsVolume<R>,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize> {
        volume.read_stream_data(&self.stream, offset, buf)
    }
}
/// 拒绝当前层不支持的加密属性。
fn check_data_flags(flags: u16) -> Result<()> {
    if flags & 0x4000 != 0 {
        return Err(Error::Unsupported { feature: "加密文件" });
    }

    Ok(())
}


/// 按数据运行列表读取一段属性流。
pub(super) fn read_stream<R: ReadAt>(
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

