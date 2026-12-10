use crate::error::{Error, Result};
use crate::util::{i64_at, slice, u16_at, u64_at, u8_at};

/// NTFS 引导扇区固定为 512 字节。
pub const BOOT_SECTOR_SIZE: usize = 512;

/// NTFS 允许的最大簇大小（Windows 当前上限为 2 MiB）。
const MAX_CLUSTER_SIZE: u32 = 2 * 1024 * 1024;

/// 解析器接受的最大记录/索引块大小，避免异常字段导致巨量分配。
const MAX_RECORD_SIZE: u32 = 1024 * 1024;

/// 从引导扇区解析出的 NTFS 卷几何信息。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootSector {
    pub bytes_per_sector: u16,
    pub sectors_per_cluster: u8,
    pub bytes_per_cluster: u32,
    pub total_sectors: u64,
    pub total_clusters: u64,
    pub mft_lcn: u64,
    pub mft_mirror_lcn: u64,
    pub bytes_per_file_record: u32,
    pub bytes_per_index_buffer: u32,
    pub volume_serial: u64,
}

impl BootSector {
    /// 解析 512 字节引导扇区。
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let sector = slice(bytes, 0, BOOT_SECTOR_SIZE, "boot sector")?;

        if &sector[3..11] != b"NTFS    " {
            return Err(Error::InvalidSignature {
                context: "boot sector OEM",
                expected: b"NTFS    ",
            });
        }

        let bytes_per_sector = u16_at(sector, 0x0B, "boot sector")?;
        let sectors_per_cluster = u8_at(sector, 0x0D, "boot sector")?;

        if !(512..=4096).contains(&bytes_per_sector) || !bytes_per_sector.is_power_of_two() {
            return Err(invalid(0x0B));
        }

        if sectors_per_cluster == 0 || !sectors_per_cluster.is_power_of_two() {
            return Err(invalid(0x0D));
        }

        let bytes_per_cluster = (bytes_per_sector as u32) * (sectors_per_cluster as u32);
        if bytes_per_cluster > MAX_CLUSTER_SIZE {
            return Err(invalid(0x0B));
        }

        let total_sectors = i64_at(sector, 0x28, "boot sector")?;
        if total_sectors <= 0 {
            return Err(invalid(0x28));
        }
        let total_sectors = total_sectors as u64;
        let total_clusters = total_sectors / sectors_per_cluster as u64;
        if total_clusters == 0 {
            return Err(invalid(0x28));
        }

        let mft_lcn = i64_at(sector, 0x30, "boot sector")?;
        if mft_lcn < 0 || mft_lcn as u64 >= total_clusters {
            return Err(invalid(0x30));
        }

        let mft_mirror_lcn = i64_at(sector, 0x38, "boot sector")?;
        if mft_mirror_lcn < 0 || mft_mirror_lcn as u64 >= total_clusters {
            return Err(invalid(0x38));
        }

        let bytes_per_file_record = record_size_from_clusters(
            u8_at(sector, 0x40, "boot sector")? as i8,
            bytes_per_cluster,
            "file record size",
            0x40,
        )?;
        // Windows 在索引块大小等于一个簇时会写 0。
        let index_clusters = u8_at(sector, 0x41, "boot sector")? as i8;
        let bytes_per_index_buffer = if index_clusters == 0 {
            bytes_per_cluster
        } else {
            record_size_from_clusters(
                index_clusters,
                bytes_per_cluster,
                "index buffer size",
                0x41,
            )?
        };
        let volume_serial = u64_at(sector, 0x48, "boot sector")?;

        Ok(Self {
            bytes_per_sector,
            sectors_per_cluster,
            bytes_per_cluster,
            total_sectors,
            total_clusters,
            mft_lcn: mft_lcn as u64,
            mft_mirror_lcn: mft_mirror_lcn as u64,
            bytes_per_file_record,
            bytes_per_index_buffer,
            volume_serial,
        })
    }
}

fn invalid(offset: usize) -> Error {
    Error::InvalidField {
        context: "boot sector",
        offset,
    }
}

/// `clusters_per_file_record` / `clusters_per_index_buffer` 是带符号的：
/// 正数表示簇数，负数表示 `1 << -value` 字节。
fn record_size_from_clusters(
    value: i8,
    bytes_per_cluster: u32,
    context: &'static str,
    offset: usize,
) -> Result<u32> {
    let size = if value > 0 {
        (value as u32)
            .checked_mul(bytes_per_cluster)
            .ok_or(Error::Overflow { context })?
    } else if value < 0 {
        let shift = value.unsigned_abs() as u32;
        if shift >= 31 {
            return Err(Error::InvalidField { context, offset });
        }
        1u32
            .checked_shl(shift)
            .ok_or(Error::Overflow { context })?
    } else {
        return Err(Error::InvalidField { context, offset });
    };

    if size < BOOT_SECTOR_SIZE as u32 || size > MAX_RECORD_SIZE || !size.is_power_of_two() {
        return Err(Error::InvalidField { context, offset });
    }

    Ok(size)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn boot_sector() -> [u8; BOOT_SECTOR_SIZE] {
        let mut bytes = [0u8; BOOT_SECTOR_SIZE];
        bytes[3..11].copy_from_slice(b"NTFS    ");
        bytes[0x0B..0x0D].copy_from_slice(&512u16.to_le_bytes());
        bytes[0x0D] = 8;
        bytes[0x28..0x30].copy_from_slice(&(4096i64).to_le_bytes());
        bytes[0x30..0x38].copy_from_slice(&(4i64).to_le_bytes());
        bytes[0x38..0x40].copy_from_slice(&(8i64).to_le_bytes());
        bytes[0x40] = (-10i8) as u8;
        bytes[0x41] = 1;
        bytes[0x48..0x50].copy_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());
        bytes
    }

    #[test]
    fn parses_valid_boot_sector() {
        let boot = BootSector::parse(&boot_sector()).expect("boot sector 应能解析");

        assert_eq!(boot.bytes_per_sector, 512);
        assert_eq!(boot.sectors_per_cluster, 8);
        assert_eq!(boot.bytes_per_cluster, 4096);
        assert_eq!(boot.total_sectors, 4096);
        assert_eq!(boot.total_clusters, 512);
        assert_eq!(boot.mft_lcn, 4);
        assert_eq!(boot.mft_mirror_lcn, 8);
        assert_eq!(boot.bytes_per_file_record, 1024);
        assert_eq!(boot.bytes_per_index_buffer, 4096);
        assert_eq!(boot.volume_serial, 0x1122_3344_5566_7788);
    }

    #[test]
    fn rejects_unknown_oem() {
        let mut bytes = boot_sector();
        bytes[3] = b'X';

        assert!(matches!(
            BootSector::parse(&bytes),
            Err(Error::InvalidSignature { .. })
        ));
    }

    #[test]
    fn rejects_bad_record_size() {
        let mut bytes = boot_sector();
        bytes[0x40] = 0;

        assert!(matches!(
            BootSector::parse(&bytes),
            Err(Error::InvalidField { .. })
        ));
    }

    #[test]
    fn zero_index_clusters_means_one_cluster() {
        let mut bytes = boot_sector();
        bytes[0x41] = 0;

        let boot = BootSector::parse(&bytes).expect("索引块大小为 0 应能解析");
        assert_eq!(boot.bytes_per_index_buffer, boot.bytes_per_cluster);
    }
}
