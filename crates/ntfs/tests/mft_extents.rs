//! 合成镜像验证分段 `$MFT::$DATA` 的引导流程。

use ntfs::{Error, NtfsVolume, ReadAt};
use ntfs_core::{
    BootSector, FileReference, MftRecord, ATTRIBUTE_ATTRIBUTE_LIST, ATTRIBUTE_DATA,
    ATTRIBUTE_LIST_HEADER_SIZE,
};

const SECTOR_SIZE: usize = 512;
const CLUSTER_SIZE: usize = 512;
const RECORD_SIZE: usize = 1024;
const TOTAL_SECTORS: usize = 4096;
const MFT_LCN: u64 = 4;
const BASE_CLUSTERS: u8 = 8;
const EXT_LCN: u8 = 200;
const EXT_CLUSTERS: u8 = 8;
const EXT_RECORD: u64 = 2;
const TEST_RECORD: u64 = 4;
const SEQUENCE: u16 = 1;
const MFT_DATA_SIZE: u64 = 16 * CLUSTER_SIZE as u64;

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

fn boot_bytes() -> [u8; SECTOR_SIZE] {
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

    bytes
}

fn boot() -> BootSector {
    BootSector::parse(&boot_bytes()).expect("测试引导扇区应能解析")
}

fn non_resident_data(
    attribute_id: u16,
    lowest_vcn: u64,
    highest_vcn: u64,
    clusters: u8,
    lcn: u8,
) -> Vec<u8> {
    let runlist = [0x21, clusters, lcn, 0x00, 0x00];
    let length = (0x40 + runlist.len()).next_multiple_of(8);
    let mut attribute = vec![0u8; length];

    put_u32(&mut attribute, 0x00, ATTRIBUTE_DATA);
    put_u32(&mut attribute, 0x04, length as u32);
    attribute[0x08] = 1;
    put_u16(&mut attribute, 0x0E, attribute_id);
    put_u64(&mut attribute, 0x10, lowest_vcn);
    put_u64(&mut attribute, 0x18, highest_vcn);
    put_u16(&mut attribute, 0x20, 0x40);
    put_u64(&mut attribute, 0x28, MFT_DATA_SIZE);
    put_u64(&mut attribute, 0x30, MFT_DATA_SIZE);
    put_u64(&mut attribute, 0x38, MFT_DATA_SIZE);
    put_u64(&mut attribute, 0x40, 0);
    attribute[0x40..0x40 + runlist.len()].copy_from_slice(&runlist);

    attribute
}

fn resident_attribute(
    type_code: u32,
    value: &[u8],
    attribute_id: u16,
) -> Vec<u8> {
    let length = (0x18 + value.len()).next_multiple_of(8);
    let mut attribute = vec![0u8; length];

    put_u32(&mut attribute, 0x00, type_code);
    put_u32(&mut attribute, 0x04, length as u32);
    put_u16(&mut attribute, 0x0E, attribute_id);
    put_u32(&mut attribute, 0x10, value.len() as u32);
    put_u16(&mut attribute, 0x14, 0x18);
    attribute[0x18..0x18 + value.len()].copy_from_slice(value);

    attribute
}

fn list_entry(lowest_vcn: u64, record_number: u64, attribute_id: u16) -> Vec<u8> {
    let length = ATTRIBUTE_LIST_HEADER_SIZE.next_multiple_of(8);
    let mut entry = vec![0u8; length];

    put_u32(&mut entry, 0x00, ATTRIBUTE_DATA);
    put_u16(&mut entry, 0x04, length as u16);
    put_u64(&mut entry, 0x08, lowest_vcn);
    put_u64(
        &mut entry,
        0x10,
        FileReference {
            record_number,
            sequence_number: SEQUENCE,
        }
        .to_raw(),
    );
    put_u16(&mut entry, 0x18, attribute_id);

    entry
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

fn install_base_record(image: &mut [u8], record: &[u8], index: u64) {
    let offset = MFT_LCN as usize * CLUSTER_SIZE + index as usize * RECORD_SIZE;
    image[offset..offset + RECORD_SIZE].copy_from_slice(record);
}

fn image() -> Vec<u8> {
    let mut data = vec![0u8; TOTAL_SECTORS * SECTOR_SIZE];
    data[..SECTOR_SIZE].copy_from_slice(&boot_bytes());

    let list_value = [
        list_entry(0, 0, 1),
        list_entry(8, EXT_RECORD, 2),
    ]
    .concat();
    let list_attribute = resident_attribute(ATTRIBUTE_ATTRIBUTE_LIST, &list_value, 10);
    let base_data = non_resident_data(1, 0, 7, BASE_CLUSTERS, MFT_LCN as u8);
    let record0 = build_record(0, &[list_attribute, base_data]);

    let ext_data = non_resident_data(2, 8, 15, EXT_CLUSTERS, EXT_LCN);
    let record2 = build_record(EXT_RECORD as u32, &[ext_data]);

    let record4 = build_record(TEST_RECORD as u32, &[]);

    install_base_record(&mut data, &record0, 0);
    install_base_record(&mut data, &record2, EXT_RECORD);

    let ext_offset = EXT_LCN as usize * CLUSTER_SIZE;
    data[ext_offset..ext_offset + RECORD_SIZE].copy_from_slice(&record4);

    data
}

fn image_with_mirror() -> Vec<u8> {
    let mut data = image();
    let primary = MFT_LCN as usize * CLUSTER_SIZE;
    let mirror = 300usize * CLUSTER_SIZE;
    let record0 = data[primary..primary + RECORD_SIZE].to_vec();

    data[primary..primary + 4].copy_from_slice(b"BAD!");
    data[mirror..mirror + RECORD_SIZE].copy_from_slice(&record0);

    data
}

#[test]
fn bootstraps_segmented_mft() {
    let boot = boot();
    let mut volume = NtfsVolume::open_with_boot(MemoryImage { data: image() }, boot)
        .expect("分段 $MFT 应能引导");

    let runs = volume.mft_runs().runs();
    assert_eq!(runs.len(), 2);
    assert_eq!(runs[0].vcn, 0);
    assert_eq!(runs[0].lcn, Some(MFT_LCN));
    assert_eq!(runs[1].vcn, 8);
    assert_eq!(runs[1].lcn, Some(EXT_LCN as u64));

    assert_eq!(volume.mft_data_size(), MFT_DATA_SIZE);
    assert_eq!(
        volume.mft_record_count(),
        MFT_DATA_SIZE / RECORD_SIZE as u64
    );

    let mut records = volume.iter_mft_range(0, 1);
    let first = records
        .next()
        .expect("MFT 迭代器为空")
        .expect("读取 MFT 记录 0 失败");
    assert_eq!(first.index(), 0);
    assert_eq!(
        first
            .parse()
            .expect("解析 MFT 记录 0 失败")
            .header()
            .record_number,
        0
    );

    let record_bytes = volume
        .read_mft_record(TEST_RECORD)
        .expect("读取扩展 MFT 记录失败");
    let record = MftRecord::parse(&record_bytes).expect("解析扩展 MFT 记录失败");

    assert_eq!(record.header().record_number, TEST_RECORD as u32);
}

#[test]
fn opens_boot_from_reader() {
    let volume = NtfsVolume::open_reader(MemoryImage { data: image() })
        .expect("从读取器打开合成卷失败");

    assert_eq!(
        volume.mft_record_count(),
        MFT_DATA_SIZE / RECORD_SIZE as u64
    );
}

#[test]
fn falls_back_to_mft_mirror() {
    let volume = NtfsVolume::open_with_boot(
        MemoryImage {
            data: image_with_mirror(),
        },
        boot(),
    )
    .expect("记录 0 损坏时应回退到 $MFTMirr");

    assert_eq!(
        volume.mft_record_count(),
        MFT_DATA_SIZE / RECORD_SIZE as u64
    );
}
