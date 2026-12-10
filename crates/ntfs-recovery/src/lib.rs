//! NTFS 删除记录扫描、簇占用判断和原始雕刻。
//!
//! 这一层是恢复策略，不属于 `ntfs` 只读访问原语：
//! - 扫描未使用 MFT 记录；
//! - 用 `$Bitmap` 判断数据簇是否可能已被覆盖；
//! - 从原始卷雕刻 `FILE` 记录；
//! - 从雕刻记录直接读取元数据/数据。

use ntfs::{
    Bitmap, DataStream, Error, FileInfo, FileReference, NtfsVolume, ReadAt, Result, UsnEvent,
};
use ntfs_core::MftRecord;

pub trait RecoveryExt<R: ReadAt> {
    /// 扫描所有未使用的 MFT 记录，返回可解析的候选恢复项。
    fn scan_deleted(&mut self) -> Vec<RecoveryEntry>;

    /// 判断删除记录的数据是否可能已被覆盖。
    fn recovery_status(&mut self, reference: FileReference) -> Result<RecoveryStatus>;

    /// 扫描删除记录并计算数据占用状态。
    fn scan_deleted_with_status(&mut self) -> Vec<RecoveryCandidate>;

    /// 只返回没有发现簇被重新占用的候选。
    fn scan_deleted_intact(&mut self) -> Vec<RecoveryCandidate>;

    /// 打开恢复候选的无名 `$DATA` 流。
    fn open_recovery_stream(&mut self, entry: &RecoveryEntry) -> Result<DataStream>;

    /// 读取恢复候选的无名 `$DATA` 流。
    fn read_recovery(&mut self, entry: &RecoveryEntry) -> Result<Vec<u8>>;

    /// 扫描原始卷并收集可解析的 `FILE` 记录。
    fn carve_file_records(&mut self, start: u64, end: u64) -> Result<Vec<CarvedMftRecord>>;

    /// 按 USN 事件的文件引用计算恢复簇占用状态。
    fn usn_event_recovery_status(&mut self, event: &UsnEvent) -> Result<RecoveryStatus>;
}

impl<R: ReadAt> RecoveryExt<R> for NtfsVolume<R> {
    fn scan_deleted(&mut self) -> Vec<RecoveryEntry> {
        let count = self.mft_record_count();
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

    fn recovery_status(&mut self, reference: FileReference) -> Result<RecoveryStatus> {
        let stream = self.open_data_stream_at(reference)?;

        if stream.is_resident() {
            return recovery_status_for_stream(&stream, None);
        }

        let bitmap_bytes = self.read_cluster_bitmap()?;
        let bitmap = Bitmap::parse(&bitmap_bytes);

        recovery_status_for_stream(&stream, Some(&bitmap))
    }

    fn scan_deleted_with_status(&mut self) -> Vec<RecoveryCandidate> {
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

    fn scan_deleted_intact(&mut self) -> Vec<RecoveryCandidate> {
        self.scan_deleted_with_status()
            .into_iter()
            .filter(|candidate| candidate.likely_intact())
            .collect()
    }

    fn open_recovery_stream(&mut self, entry: &RecoveryEntry) -> Result<DataStream> {
        if entry.info.is_directory {
            return Err(Error::Unsupported {
                feature: "恢复目录数据",
            });
        }

        self.open_data_stream_at(entry.reference)
    }

    fn read_recovery(&mut self, entry: &RecoveryEntry) -> Result<Vec<u8>> {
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

    fn carve_file_records(&mut self, start: u64, end: u64) -> Result<Vec<CarvedMftRecord>> {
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

    fn usn_event_recovery_status(&mut self, event: &UsnEvent) -> Result<RecoveryStatus> {
        let reference = event.file_reference().ok_or(Error::Unsupported {
            feature: "128 位 USN 文件 ID",
        })?;

        self.recovery_status(reference)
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
    pub fn file_info<R: ReadAt>(&self, volume: &mut NtfsVolume<R>) -> Result<FileInfo> {
        let record = self.parse()?;
        volume.file_info_from_record(&record, self.reference())
    }

    /// 从雕刻字节直接打开无名 `$DATA` 流。
    pub fn open_data_stream<R: ReadAt>(
        &self,
        volume: &mut NtfsVolume<R>,
    ) -> Result<DataStream> {
        let record = self.parse()?;
        volume.open_data_stream_from_record(&record, self.reference(), "")
    }

    /// 从雕刻字节读取无名 `$DATA` 流全部内容。
    pub fn read_data<R: ReadAt>(&self, volume: &mut NtfsVolume<R>) -> Result<Vec<u8>> {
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
