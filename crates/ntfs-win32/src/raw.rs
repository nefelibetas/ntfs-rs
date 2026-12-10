use std::ffi::{c_void, OsStr};
use std::mem::size_of;
use std::ptr;
use windows_sys::Win32::{
    Foundation::{
        CloseHandle, ERROR_INVALID_FUNCTION, ERROR_INVALID_LEVEL, ERROR_INVALID_PARAMETER,
        ERROR_MORE_DATA, GENERIC_READ, HANDLE, INVALID_HANDLE_VALUE,
    },
    Storage::FileSystem::{
        CreateFileW, ReadFile, SetFilePointerEx, FILE_BEGIN, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    },
    System::IO::DeviceIoControl,
    System::Ioctl::{
        FSCTL_GET_NTFS_VOLUME_DATA, FSCTL_QUERY_USN_JOURNAL, FSCTL_READ_USN_JOURNAL,
        NTFS_EXTENDED_VOLUME_DATA, NTFS_VOLUME_DATA_BUFFER, READ_USN_JOURNAL_DATA_V0,
        READ_USN_JOURNAL_DATA_V1, USN_JOURNAL_DATA_V0, USN_JOURNAL_DATA_V1,
        USN_JOURNAL_DATA_V2,
    },
};
use crate::{
    error::{Error, Result},
    ntfs::NtfsVolumeData,
    usn::{UsnCursor, UsnJournalData, UsnRead, UsnReadOptions},
    wide::to_wide,
};

/// 原始卷句柄的安全封装。
///
/// 这个类型持有 `CreateFileW` 返回的 HANDLE，负责在 Drop 时关闭。
/// 所有原始读取和 `DeviceIoControl` 都从这里走，上层不会接触到 HANDLE。
pub struct RawVolume {
    handle: HANDLE,
    /// `ntfs_volume_data` 查询到的扇区大小；0 表示尚未查询。
    bytes_per_sector: u32,
    /// 老系统可能不支持 `READ_USN_JOURNAL_DATA_V1`，首次失败后回退到 V0。
    usn_input_v1: bool,
}

impl RawVolume {
    /// 以只读方式打开原始卷。
    ///
    /// 路径应为设备路径，例如 `\\.\C:` 或 `\\?\Volume{GUID}`。
    /// 打开原始卷通常需要管理员权限，失败时会返回 `AccessDenied`。
    pub fn open(path: &OsStr) -> Result<Self> {
        let path = to_wide(path);

        // SAFETY: path 是带 NUL 结尾的宽字符串，其余参数均为合法的打开选项。
        let handle = unsafe {
            CreateFileW(
                path.as_ptr(),
                GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                0,
                ptr::null_mut(),
            )
        };

        // 注意：CreateFileW 失败返回的是 INVALID_HANDLE_VALUE，而不是空指针。
        if handle == INVALID_HANDLE_VALUE {
            return Err(Error::last("CreateFileW"));
        }

        Ok(Self {
            handle,
            bytes_per_sector: 0,
            usn_input_v1: true,
        })
    }

    /// 从指定偏移读取恰好 `buf.len()` 字节。
    ///
    /// 如果已经通过 `ntfs_volume_data` 拿到扇区大小，`offset` 和长度都可以
    /// 任意：实现会按扇区窗口读取，再裁剪/拼接调用方缓冲区。
    /// 尚未查询几何信息时，调用方必须保证偏移和长度满足卷句柄的对齐要求。
    pub fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
        if buf.is_empty() {
            return Ok(());
        }

        let sector = self.bytes_per_sector as u64;
        if sector == 0 {
            return self.read_raw_exact_at(offset, buf);
        }

        let sector_size = sector as usize;
        // 单次 ReadFile 的长度仍受 u32 限制，取不超过 u32::MAX 的扇区整数倍。
        let max_direct = (u32::MAX as usize) / sector_size * sector_size;
        let mut written = 0usize;

        while written < buf.len() {
            let current = offset
                .checked_add(written as u64)
                .ok_or(Error::UnexpectedEof { offset })?;
            let in_sector = (current % sector) as usize;

            if in_sector != 0 {
                let aligned = current - in_sector as u64;
                let mut head = vec![0u8; sector_size];
                self.read_raw_exact_at(aligned, &mut head)?;

                let head_len = (sector_size - in_sector).min(buf.len() - written);
                buf[written..written + head_len]
                    .copy_from_slice(&head[in_sector..in_sector + head_len]);
                written += head_len;
                continue;
            }

            let remaining = buf.len() - written;
            let direct_len = (remaining / sector_size * sector_size).min(max_direct);

            if direct_len > 0 {
                self.read_raw_exact_at(current, &mut buf[written..written + direct_len])?;
                written += direct_len;
                continue;
            }

            // 尾巴不足一个扇区，读一个完整扇区后裁剪。
            let mut tail = vec![0u8; sector_size];
            self.read_raw_exact_at(current, &mut tail)?;
            let tail_len = remaining.min(sector_size);
            buf[written..written + tail_len].copy_from_slice(&tail[..tail_len]);
            written += tail_len;
        }

        Ok(())
    }

    /// 从指定偏移读取恰好 `buf.len()` 字节。
    ///
    /// 调用方必须保证偏移和长度满足卷句柄的对齐要求；这个函数不做二次对齐。
    fn read_raw_exact_at(&mut self, mut offset: u64, mut buf: &mut [u8]) -> Result<()> {
        while !buf.is_empty() {
            let position = i64::try_from(offset)
                .map_err(|_| Error::UnexpectedEof { offset })?;

            // SAFETY: handle 有效，position 已转换为 i64。
            let ok = unsafe {
                SetFilePointerEx(self.handle, position, ptr::null_mut(), FILE_BEGIN)
            };
            if ok == 0 {
                return Err(Error::last("SetFilePointerEx"));
            }

            let want = buf.len().min(u32::MAX as usize) as u32;
            let mut got = 0u32;

            // SAFETY: buf 可写，长度为 want，OVERLAPPED 为空表示使用文件指针。
            let ok = unsafe {
                ReadFile(
                    self.handle,
                    buf.as_mut_ptr(),
                    want,
                    &mut got,
                    ptr::null_mut(),
                )
            };
            if ok == 0 {
                return Err(Error::last("ReadFile"));
            }

            if got == 0 {
                return Err(Error::UnexpectedEof { offset });
            }

            // 防御驱动/系统异常返回：正常情况下 ReadFile 不会写超过请求长度。
            if got as usize > buf.len() {
                return Err(Error::InvalidData {
                    operation: "ReadFile",
                });
            }

            offset = offset
                .checked_add(got as u64)
                .ok_or(Error::UnexpectedEof { offset })?;
            buf = &mut buf[got as usize..];
        }

        Ok(())
    }

    /// 读取 NTFS 卷的几何信息。
    ///
    /// `FSCTL_GET_NTFS_VOLUME_DATA` 的返回值包含基础信息和扩展信息两部分，
    /// 这里一次性申请足够大的缓冲区，但只对外暴露当前需要的字段。
    pub fn ntfs_volume_data(&mut self) -> Result<NtfsVolumeData> {
        #[repr(C)]
        struct VolumeDataBuffer {
            base: NTFS_VOLUME_DATA_BUFFER,
            extended: NTFS_EXTENDED_VOLUME_DATA,
        }

        let mut buffer = VolumeDataBuffer {
            base: Default::default(),
            extended: Default::default(),
        };

        let returned = self.ioctl_raw(
            "FSCTL_GET_NTFS_VOLUME_DATA",
            FSCTL_GET_NTFS_VOLUME_DATA,
            ptr::null(),
            0,
            (&mut buffer as *mut VolumeDataBuffer).cast(),
            size_of::<VolumeDataBuffer>() as u32,
        )?;

        // 扩展信息暂时不对外暴露，但保留字段以满足 ioctl 的输出布局。
        let _ = buffer.extended;

        if (returned as usize) < size_of::<NTFS_VOLUME_DATA_BUFFER>() {
            return Err(Error::BufferTooSmall {
                needed: size_of::<NTFS_VOLUME_DATA_BUFFER>() as u32,
            });
        }

        let data = buffer.base;

        // 这些字段来自内核，仍然要做基本校验，避免损坏卷导致后续除零或溢出。
        if data.BytesPerSector == 0
            || !data.BytesPerSector.is_power_of_two()
            || data.BytesPerCluster == 0
            || !data.BytesPerCluster.is_multiple_of(data.BytesPerSector)
            || data.BytesPerFileRecordSegment == 0
            || !data.BytesPerFileRecordSegment.is_power_of_two()
            || data.NumberSectors <= 0
            || data.TotalClusters <= 0
            || data.FreeClusters < 0
            || data.FreeClusters > data.TotalClusters
            || data.MftValidDataLength <= 0
            || !(data.MftValidDataLength as u64)
                .is_multiple_of(data.BytesPerFileRecordSegment as u64)
            || data.MftStartLcn < 0
            || data.MftStartLcn as u64 >= data.TotalClusters as u64
            || data.Mft2StartLcn < 0
            || data.Mft2StartLcn as u64 >= data.TotalClusters as u64
        {
            return Err(Error::InvalidData {
                operation: "FSCTL_GET_NTFS_VOLUME_DATA",
            });
        }

        // 缓存扇区大小，后续 read_exact_at 遇到非对齐偏移时据此做缓冲。
        self.bytes_per_sector = data.BytesPerSector;

        Ok(NtfsVolumeData {
            // 卷序列号是 64 位标识，允许最高位为 1，因此按位模式转换而不是数值转换。
            volume_serial: data.VolumeSerialNumber as u64,
            bytes_per_sector: data.BytesPerSector,
            bytes_per_cluster: data.BytesPerCluster,
            bytes_per_file_record: data.BytesPerFileRecordSegment,
            mft_valid_data_length: data.MftValidDataLength as u64,
            mft_start_lcn: data.MftStartLcn as u64,
            mft2_start_lcn: data.Mft2StartLcn as u64,
            number_sectors: data.NumberSectors as u64,
            total_clusters: data.TotalClusters as u64,
            free_clusters: data.FreeClusters as u64,
        })
    }

    /// 查询 USN 日志元数据。
    ///
    /// 优先请求 V2 结构；老系统可能因为结构更大而返回 `ERROR_INVALID_PARAMETER`，
    /// 此时依次回退到 V1、V0。所有版本的前缀字段是相同的。
    pub fn usn_query(&mut self) -> Result<UsnJournalData> {
        let mut data_v2 = USN_JOURNAL_DATA_V2::default();
        match self.ioctl_raw(
            "FSCTL_QUERY_USN_JOURNAL",
            FSCTL_QUERY_USN_JOURNAL,
            ptr::null(),
            0,
            (&mut data_v2 as *mut USN_JOURNAL_DATA_V2).cast(),
            size_of::<USN_JOURNAL_DATA_V2>() as u32,
        ) {
            Ok(returned) => return usn_data_from_v2(&data_v2, returned),
            Err(error) if is_version_unsupported(&error) => {}
            Err(error) => return Err(error),
        }

        let mut data_v1 = USN_JOURNAL_DATA_V1::default();
        match self.ioctl_raw(
            "FSCTL_QUERY_USN_JOURNAL",
            FSCTL_QUERY_USN_JOURNAL,
            ptr::null(),
            0,
            (&mut data_v1 as *mut USN_JOURNAL_DATA_V1).cast(),
            size_of::<USN_JOURNAL_DATA_V1>() as u32,
        ) {
            Ok(returned) => return usn_data_from_v1(&data_v1, returned),
            Err(error) if is_version_unsupported(&error) => {}
            Err(error) => return Err(error),
        }

        let mut data_v0 = USN_JOURNAL_DATA_V0::default();
        let returned = self.ioctl_raw(
            "FSCTL_QUERY_USN_JOURNAL",
            FSCTL_QUERY_USN_JOURNAL,
            ptr::null(),
            0,
            (&mut data_v0 as *mut USN_JOURNAL_DATA_V0).cast(),
            size_of::<USN_JOURNAL_DATA_V0>() as u32,
        )?;

        usn_data_from_v0(&data_v0, returned)
    }

    /// 从 USN 日志读取一批原始记录。
    ///
    /// 输出缓冲区的前 8 字节是下一次读取的 USN，后面的字节是原始
    /// `USN_RECORD_*` 记录，由 `ntfs-core` 负责解析。
    ///
    /// `options` 控制返回哪些变更原因，以及是否只在句柄关闭时返回；
    /// 需要全部记录时传 `UsnReadOptions::default()`。
    ///
    /// 缓冲区至少需要 8 字节；如果返回的 `records` 为空且 `next_usn`
    /// 没有前进，调用方应扩大缓冲区后重试。
    pub fn usn_read<'a>(
        &mut self,
        cursor: &UsnCursor,
        options: UsnReadOptions,
        out: &'a mut [u8],
    ) -> Result<UsnRead<'a>> {
        if out.len() < 8 {
            return Err(Error::BufferTooSmall { needed: 8 });
        }

        if out.len() > u32::MAX as usize {
            return Err(Error::BufferTooSmall { needed: u32::MAX });
        }

        let returned = if self.usn_input_v1 {
            match self.usn_read_v1(cursor, options, out) {
                Ok(returned) => returned,
                Err(error) if is_version_unsupported(&error) => {
                    // 当前系统不支持 V1 输入结构，后续都使用 V0。
                    self.usn_input_v1 = false;
                    self.usn_read_v0(cursor, options, out)?
                }
                Err(error) => return Err(error),
            }
        } else {
            self.usn_read_v0(cursor, options, out)?
        };

        if returned < 8 {
            return Err(Error::InvalidData {
                operation: "FSCTL_READ_USN_JOURNAL",
            });
        }

        let returned = returned as usize;
        if returned > out.len() {
            return Err(Error::InvalidData {
                operation: "FSCTL_READ_USN_JOURNAL",
            });
        }

        let mut next_usn = [0u8; 8];
        next_usn.copy_from_slice(&out[..8]);

        Ok(UsnRead {
            next_usn: i64::from_le_bytes(next_usn),
            records: &out[8..returned],
        })
    }

    /// 发送 ioctl，返回实际写入输出缓冲区的字节数。
    fn ioctl_raw(
        &self,
        operation: &'static str,
        code: u32,
        input: *const c_void,
        input_len: u32,
        output: *mut c_void,
        output_len: u32,
    ) -> Result<u32> {
        let (ok, error_code, returned) =
            self.ioctl_status(code, input, input_len, output, output_len);

        if ok == 0 {
            return Err(Error::from_code(operation, error_code));
        }

        Ok(returned)
    }

    /// 某些 FSCTL 在缓冲区较小时返回 `ERROR_MORE_DATA`，但输出中仍有有效数据。
    fn ioctl_allow_more_data(
        &self,
        operation: &'static str,
        code: u32,
        input: *const c_void,
        input_len: u32,
        output: *mut c_void,
        output_len: u32,
    ) -> Result<u32> {
        let (ok, error_code, returned) =
            self.ioctl_status(code, input, input_len, output, output_len);

        if ok == 0 && error_code != ERROR_MORE_DATA {
            return Err(Error::from_code(operation, error_code));
        }

        Ok(returned)
    }

    /// 统一调用 `DeviceIoControl`，并立即保存失败时的错误码。
    fn ioctl_status(
        &self,
        code: u32,
        input: *const c_void,
        input_len: u32,
        output: *mut c_void,
        output_len: u32,
    ) -> (i32, u32, u32) {
        let mut returned = 0u32;

        // SAFETY: handle 由本对象持有；input/output 指针和长度由调用方保证。
        let ok = unsafe {
            DeviceIoControl(
                self.handle,
                code,
                input,
                input_len,
                output,
                output_len,
                &mut returned,
                ptr::null_mut(),
            )
        };

        if ok != 0 {
            return (ok, 0, returned);
        }

        let code = std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(0) as u32;

        (0, code, returned)
    }

    /// 使用 V1 输入结构读取 USN 记录。
    fn usn_read_v1(
        &self,
        cursor: &UsnCursor,
        options: UsnReadOptions,
        out: &mut [u8],
    ) -> Result<u32> {
        let input = READ_USN_JOURNAL_DATA_V1 {
            StartUsn: cursor.next_usn,
            ReasonMask: options.reason_mask,
            ReturnOnlyOnClose: u32::from(options.return_only_on_close),
            Timeout: 0,
            BytesToWaitFor: 0,
            UsnJournalID: cursor.journal_id,
            MinMajorVersion: 2,
            MaxMajorVersion: 3,
        };

        self.ioctl_allow_more_data(
            "FSCTL_READ_USN_JOURNAL",
            FSCTL_READ_USN_JOURNAL,
            (&input as *const READ_USN_JOURNAL_DATA_V1).cast(),
            size_of::<READ_USN_JOURNAL_DATA_V1>() as u32,
            out.as_mut_ptr().cast(),
            out.len() as u32,
        )
    }

    /// 使用 V0 输入结构读取 USN 记录，兼容不支持版本范围参数的系统。
    fn usn_read_v0(
        &self,
        cursor: &UsnCursor,
        options: UsnReadOptions,
        out: &mut [u8],
    ) -> Result<u32> {
        let input = READ_USN_JOURNAL_DATA_V0 {
            StartUsn: cursor.next_usn,
            ReasonMask: options.reason_mask,
            ReturnOnlyOnClose: u32::from(options.return_only_on_close),
            Timeout: 0,
            BytesToWaitFor: 0,
            UsnJournalID: cursor.journal_id,
        };

        self.ioctl_allow_more_data(
            "FSCTL_READ_USN_JOURNAL",
            FSCTL_READ_USN_JOURNAL,
            (&input as *const READ_USN_JOURNAL_DATA_V0).cast(),
            size_of::<READ_USN_JOURNAL_DATA_V0>() as u32,
            out.as_mut_ptr().cast(),
            out.len() as u32,
        )
    }
}

impl Drop for RawVolume {
    fn drop(&mut self) {
        // SAFETY: handle 由 CreateFileW 返回，并且只在这里关闭一次。
        unsafe {
            CloseHandle(self.handle);
        }
    }
}

/// USN 结构版本不被当前系统接受时，调用方应回退到更旧的版本。
fn is_version_unsupported(error: &Error) -> bool {
    matches!(
        error,
        Error::Api {
            code: ERROR_INVALID_FUNCTION | ERROR_INVALID_LEVEL | ERROR_INVALID_PARAMETER,
            ..
        }
    )
}

/// 把 V2 查询结果映射成上层使用的普通结构。
fn usn_data_from_v2(data: &USN_JOURNAL_DATA_V2, returned: u32) -> Result<UsnJournalData> {
    ensure_usn_output(returned)?;

    let has_versions = returned as usize >= size_of::<USN_JOURNAL_DATA_V1>();

    Ok(UsnJournalData {
        journal_id: data.UsnJournalID,
        first_usn: data.FirstUsn,
        next_usn: data.NextUsn,
        lowest_valid_usn: data.LowestValidUsn,
        max_usn: data.MaxUsn,
        maximum_size: data.MaximumSize,
        allocation_delta: data.AllocationDelta,
        min_major_version: if has_versions {
            data.MinSupportedMajorVersion
        } else {
            2
        },
        max_major_version: if has_versions {
            data.MaxSupportedMajorVersion
        } else {
            3
        },
    })
}

/// 把 V1 查询结果映射成上层使用的普通结构。
fn usn_data_from_v1(data: &USN_JOURNAL_DATA_V1, returned: u32) -> Result<UsnJournalData> {
    ensure_usn_output(returned)?;

    let has_versions = returned as usize >= size_of::<USN_JOURNAL_DATA_V1>();

    Ok(UsnJournalData {
        journal_id: data.UsnJournalID,
        first_usn: data.FirstUsn,
        next_usn: data.NextUsn,
        lowest_valid_usn: data.LowestValidUsn,
        max_usn: data.MaxUsn,
        maximum_size: data.MaximumSize,
        allocation_delta: data.AllocationDelta,
        min_major_version: if has_versions {
            data.MinSupportedMajorVersion
        } else {
            2
        },
        max_major_version: if has_versions {
            data.MaxSupportedMajorVersion
        } else {
            3
        },
    })
}

/// 把 V0 查询结果映射成上层使用的普通结构。
fn usn_data_from_v0(data: &USN_JOURNAL_DATA_V0, returned: u32) -> Result<UsnJournalData> {
    ensure_usn_output(returned)?;

    Ok(UsnJournalData {
        journal_id: data.UsnJournalID,
        first_usn: data.FirstUsn,
        next_usn: data.NextUsn,
        lowest_valid_usn: data.LowestValidUsn,
        max_usn: data.MaxUsn,
        maximum_size: data.MaximumSize,
        allocation_delta: data.AllocationDelta,
        // V0 没有版本范围字段，按 NTFS 常见的 V2 记录作为默认值。
        min_major_version: 2,
        max_major_version: 3,
    })
}

/// 确认查询结果至少包含 V0 的公共前缀。
fn ensure_usn_output(returned: u32) -> Result<()> {
    if (returned as usize) < size_of::<USN_JOURNAL_DATA_V0>() {
        return Err(Error::BufferTooSmall {
            needed: size_of::<USN_JOURNAL_DATA_V0>() as u32,
        });
    }

    Ok(())
}
