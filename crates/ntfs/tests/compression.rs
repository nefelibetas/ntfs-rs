//! 合成镜像验证 NTFS 压缩单元读取。

use ntfs::{DirEntry, Error, NtfsVolume, ReadAt};
use ntfs_core::{BootSector, FileReference, Namespace, ATTRIBUTE_DATA};

const SECTOR_SIZE: usize = 512;
const CLUSTER_SIZE: usize = 512;
const RECORD_SIZE: usize = 1024;
const TOTAL_SECTORS: usize = 4096;
const MFT_LCN: u64 = 4;
const MFT_CLUSTERS: u8 = 64;
const COMPRESSED_LCN: u8 = 100;
const RAW_LCN: u8 = 200;
const RECORD_NUMBER: u64 = 20;
const SEQUENCE: u16 = 1;
const DATA_SIZE: u64 = 16 * 1024;
const INITIALIZED_SIZE: u64 = 12_000;

struct MemoryImage {
    data: Vec<u8>,
}

impl ReadAt for MemoryImage {
    fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> ntfs::Result<()> {
        let start = usize::try_from(offset).map_err(|_| Error::Unsupported {
            feature: "test image offset",
        })?;
        let end = start.checked_add(buf.len()).ok_or(Error::Unsupported {
            feature: "test image range",
        })?;
        let source = self.data.get(start..end).ok_or(Error::Unsupported {
            feature: "test image out of range",
        })?;

        buf.copy_from_slice(source);
        Ok(())
    }
}

fn put_u16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn boot() -> BootSector {
    let mut bytes = [0u8; SECTOR_SIZE];

    bytes[3..11].copy_from_slice(b"NTFS    ");
    put_u16(&mut bytes, 0x0B, SECTOR_SIZE as u16);
    bytes[0x0D] = 1;
    put_u64(&mut bytes, 0x28, TOTAL_SECTORS as u64);
    put_u64(&mut bytes, 0x30, MFT_LCN);
    put_u64(&mut bytes, 0x38, 300);
    bytes[0x40] = (RECORD_SIZE / CLUSTER_SIZE) as u8;
    bytes[0x41] = 8;
    put_u64(&mut bytes, 0x48, 0x1122_3344_5566_7788);

    BootSector::parse(&bytes).expect("测试引导扇区应能解析")
}

fn build_record(record_number: u32, attributes: &[Vec<u8>]) -> Vec<u8> {
    let mut record = vec![0u8; RECORD_SIZE];

    record[..4].copy_from_slice(b"FILE");
    put_u16(&mut record, 0x04, 0x30);
    put_u16(&mut record, 0x06, 3);
    put_u16(&mut record, 0x10, SEQUENCE);
    put_u16(&mut record, 0x12, 1);
    put_u16(&mut record, 0x14, 0x38);
    put_u16(&mut record, 0x16, 1);
    put_u32(&mut record, 0x1C, RECORD_SIZE as u32);
    put_u16(&mut record, 0x28, attributes.len() as u16 + 1);
    put_u32(&mut record, 0x2C, record_number);

    put_u16(&mut record, 0x30, 0xAAAA);
    put_u16(&mut record, 0x32, 0x1111);
    put_u16(&mut record, 0x34, 0x2222);
    put_u16(&mut record, 510, 0xAAAA);
    put_u16(&mut record, 1022, 0xAAAA);

    let mut offset = 0x38;

    for attribute in attributes {
        record[offset..offset + attribute.len()].copy_from_slice(attribute);
        offset += attribute.len();
    }

    put_u32(&mut record, offset, 0xFFFF_FFFF);
    put_u32(&mut record, 0x18, (offset + 4) as u32);

    record
}

fn non_resident_mft() -> Vec<u8> {
    let runlist = [0x11, MFT_CLUSTERS, MFT_LCN as u8, 0x00];
    let length = (0x40 + runlist.len()).next_multiple_of(8);
    let mut attribute = vec![0u8; length];

    put_u32(&mut attribute, 0x00, ATTRIBUTE_DATA);
    put_u32(&mut attribute, 0x04, length as u32);
    attribute[0x08] = 1;
    put_u16(&mut attribute, 0x20, 0x40);
    put_u64(&mut attribute, 0x28, MFT_CLUSTERS as u64 * CLUSTER_SIZE as u64);
    put_u64(&mut attribute, 0x30, MFT_CLUSTERS as u64 * CLUSTER_SIZE as u64);
    put_u64(&mut attribute, 0x38, MFT_CLUSTERS as u64 * CLUSTER_SIZE as u64);
    attribute[0x40..0x40 + runlist.len()].copy_from_slice(&runlist);

    attribute
}

fn compressed_data() -> Vec<u8> {
    // 两个 LZNT1 块，各解压为 4096 个 'A'：
    // flag=0x01：literal 'A' + back-reference(offset=1, length=4095)。
    let runlist = [
        0x11, 0x01, COMPRESSED_LCN, // vcn 0, lcn 100, 1 簇
        0x01, 0x0F, // vcn 1, sparse, 15 簇
        0x21, 0x10, RAW_LCN - COMPRESSED_LCN, 0x00, // vcn 16, lcn 200, 16 簇
        0x00,
    ];
    let length = (0x48 + runlist.len()).next_multiple_of(8);
    let mut attribute = vec![0u8; length];

    put_u32(&mut attribute, 0x00, ATTRIBUTE_DATA);
    put_u32(&mut attribute, 0x04, length as u32);
    attribute[0x08] = 1;
    put_u16(&mut attribute, 0x0C, 0x0001);
    put_u64(&mut attribute, 0x18, 31);
    put_u16(&mut attribute, 0x20, 0x48);
    put_u16(&mut attribute, 0x22, 4);
    put_u64(&mut attribute, 0x28, CLUSTER_SIZE as u64 + 16 * CLUSTER_SIZE as u64);
    put_u64(&mut attribute, 0x30, DATA_SIZE);
    put_u64(&mut attribute, 0x38, INITIALIZED_SIZE);
    put_u64(&mut attribute, 0x40, 12);
    attribute[0x48..0x48 + runlist.len()].copy_from_slice(&runlist);

    attribute
}

fn compressed_stream() -> Vec<u8> {
    let mut stream = Vec::new();
    let mut chunk = vec![0x03, 0xB0, 0x02, b'A', 0xFC, 0x0F];
    stream.append(&mut chunk);
    let mut chunk = vec![0x03, 0xB0, 0x02, b'A', 0xFC, 0x0F];
    stream.append(&mut chunk);
    stream
}

fn image() -> Vec<u8> {
    let mut data = vec![0u8; TOTAL_SECTORS * SECTOR_SIZE];

    let mft_record = build_record(0, &[non_resident_mft()]);
    let file_record = build_record(RECORD_NUMBER as u32, &[compressed_data()]);

    let mft_offset = MFT_LCN as usize * CLUSTER_SIZE;
    data[mft_offset..mft_offset + RECORD_SIZE].copy_from_slice(&mft_record);

    let file_offset = mft_offset + RECORD_NUMBER as usize * RECORD_SIZE;
    data[file_offset..file_offset + RECORD_SIZE].copy_from_slice(&file_record);

    let compressed = compressed_stream();
    let compressed_offset = COMPRESSED_LCN as usize * CLUSTER_SIZE;
    data[compressed_offset..compressed_offset + compressed.len()].copy_from_slice(&compressed);

    let raw_offset = RAW_LCN as usize * CLUSTER_SIZE;
    data[raw_offset..raw_offset + 16 * CLUSTER_SIZE].fill(0xBB);

    data
}

#[test]
fn reads_compressed_and_raw_units() {
    let boot = boot();
    let mut volume = NtfsVolume::open_with_boot(MemoryImage { data: image() }, boot)
        .expect("打开合成压缩卷失败");

    let entry = DirEntry {
        file_reference: FileReference {
            record_number: RECORD_NUMBER,
            sequence_number: SEQUENCE,
        },
        name: "compressed".to_string(),
        namespace: Namespace::Win32,
        file_attributes: 0,
    };

    let mut data = vec![0u8; DATA_SIZE as usize];
    let read = volume
        .read_file_range(&entry, 0, &mut data)
        .expect("读取压缩文件失败");

    assert_eq!(read, DATA_SIZE as usize);
    assert!(data[..8192].iter().all(|byte| *byte == b'A'));
    assert!(data[8192..INITIALIZED_SIZE as usize]
        .iter()
        .all(|byte| *byte == 0xBB));
    assert!(data[INITIALIZED_SIZE as usize..]
        .iter()
        .all(|byte| *byte == 0));

    let mut crossing = [0u8; 32];
    let read = volume
        .read_file_range(&entry, 8184, &mut crossing)
        .expect("读取跨压缩单元范围失败");
    assert_eq!(read, 32);
    assert!(crossing[..8].iter().all(|byte| *byte == b'A'));
    assert!(crossing[8..].iter().all(|byte| *byte == 0xBB));

    let mut boundary = [0u8; 32];
    let read = volume
        .read_file_range(&entry, INITIALIZED_SIZE - 8, &mut boundary)
        .expect("读取 initialized_size 边界失败");
    assert_eq!(read, 32);
    assert!(boundary[..8].iter().all(|byte| *byte == 0xBB));
    assert!(boundary[8..].iter().all(|byte| *byte == 0));
}

#[test]
fn reusable_stream_reads_repeated_ranges() {
    let boot = boot();
    let mut volume = NtfsVolume::open_with_boot(MemoryImage { data: image() }, boot)
        .expect("打开合成压缩卷失败");

    let entry = DirEntry {
        file_reference: FileReference {
            record_number: RECORD_NUMBER,
            sequence_number: SEQUENCE,
        },
        name: "compressed".to_string(),
        namespace: Namespace::Win32,
        file_attributes: 0,
    };

    let stream = volume
        .open_data_stream_at(entry.file_reference)
        .expect("打开数据流失败");
    assert_eq!(stream.size(), DATA_SIZE);

    let mut first = [0u8; 32];
    let read = stream
        .read(&mut volume, 8184, &mut first)
        .expect("首次读取失败");
    assert_eq!(read, 32);
    assert!(first[..8].iter().all(|byte| *byte == b'A'));
    assert!(first[8..].iter().all(|byte| *byte == 0xBB));

    let mut second = [0u8; 32];
    let read = stream
        .read(&mut volume, 8184, &mut second)
        .expect("重复读取失败");
    assert_eq!(read, 32);
    assert_eq!(first, second);

    let mut start = [0u8; 16];
    let read = stream
        .read(&mut volume, 0, &mut start)
        .expect("读取流开头失败");
    assert_eq!(read, 16);
    assert!(start.iter().all(|byte| *byte == b'A'));
}
