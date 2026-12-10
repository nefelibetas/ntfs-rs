//! 合成镜像验证相对符号链接的路径跟随。

use ntfs::{Error, LogPageKind, NtfsVolume, ReadAt, UsnEvent};
use ntfs_recovery::RecoveryExt;
use ntfs_core::{
    BootSector, FileId, FileReference, ATTRIBUTE_DATA, ATTRIBUTE_FILE_NAME, ATTRIBUTE_INDEX_ROOT,
    ATTRIBUTE_REPARSE_POINT,
};

const SECTOR_SIZE: usize = 512;
const CLUSTER_SIZE: usize = 512;
const RECORD_SIZE: usize = 1024;
const TOTAL_SECTORS: usize = 4096;
const MFT_LCN: u64 = 4;
const MFT_CLUSTERS: u8 = 64;
const MFT_DATA_SIZE: u64 = MFT_CLUSTERS as u64 * CLUSTER_SIZE as u64;
const SEQUENCE: u16 = 1;
const ROOT_RECORD: u64 = 5;
const LINK_RECORD: u64 = 20;
const REAL_RECORD: u64 = 21;
const DELETED_RECORD: u64 = 22;
const DELETED_NONRESIDENT_RECORD: u64 = 23;
const BITMAP_RECORD: u64 = 6;
const DELETED_DATA_LCN: u64 = 150;
const DELETED_DATA_CLUSTERS: u8 = 1;
const DELETED_DATA_SIZE: u64 = CLUSTER_SIZE as u64;
const INDX_LCN: u64 = 200;
const INDX_RECORD: u64 = 24;
const LOG_LCN: u64 = 210;
const LOG_CLUSTERS: u8 = 16;
const LOG_DATA_SIZE: u64 = LOG_CLUSTERS as u64 * CLUSTER_SIZE as u64;
const LOG_PAGE_SIZE: usize = 4096;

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

fn utf16(value: &str) -> Vec<u8> {
    value
        .encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect()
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

fn mft_data_attribute() -> Vec<u8> {
    let runlist = [0x21, MFT_CLUSTERS, MFT_LCN as u8, 0x00, 0x00];
    let length = (0x40 + runlist.len()).next_multiple_of(8);
    let mut attribute = vec![0u8; length];

    put_u32(&mut attribute, 0x00, ATTRIBUTE_DATA);
    put_u32(&mut attribute, 0x04, length as u32);
    attribute[0x08] = 1;
    put_u16(&mut attribute, 0x0E, 1);
    put_u64(&mut attribute, 0x10, 0);
    put_u64(&mut attribute, 0x18, (MFT_CLUSTERS - 1) as u64);
    put_u16(&mut attribute, 0x20, 0x40);
    put_u64(&mut attribute, 0x28, MFT_DATA_SIZE);
    put_u64(&mut attribute, 0x30, MFT_DATA_SIZE);
    put_u64(&mut attribute, 0x38, MFT_DATA_SIZE);
    put_u64(&mut attribute, 0x40, 0);
    attribute[0x40..0x40 + runlist.len()].copy_from_slice(&runlist);

    attribute
}

fn deleted_nonresident_data() -> Vec<u8> {
    let runlist = [0x21, DELETED_DATA_CLUSTERS, DELETED_DATA_LCN as u8, 0x00, 0x00];
    let length = (0x40 + runlist.len()).next_multiple_of(8);
    let mut attribute = vec![0u8; length];

    put_u32(&mut attribute, 0x00, ATTRIBUTE_DATA);
    put_u32(&mut attribute, 0x04, length as u32);
    attribute[0x08] = 1;
    put_u16(&mut attribute, 0x0E, 2);
    put_u64(&mut attribute, 0x10, 0);
    put_u64(&mut attribute, 0x18, (DELETED_DATA_CLUSTERS - 1) as u64);
    put_u16(&mut attribute, 0x20, 0x40);
    put_u64(&mut attribute, 0x28, DELETED_DATA_SIZE);
    put_u64(&mut attribute, 0x30, DELETED_DATA_SIZE);
    put_u64(&mut attribute, 0x38, DELETED_DATA_SIZE);
    put_u64(&mut attribute, 0x40, 0);
    attribute[0x40..0x40 + runlist.len()].copy_from_slice(&runlist);

    attribute
}

fn resident_attribute(type_code: u32, value: &[u8], attribute_id: u16) -> Vec<u8> {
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

fn file_name_value(name: &str, flags: u32) -> Vec<u8> {
    let mut value = vec![0u8; 0x42];

    put_u64(
        &mut value,
        0x00,
        FileReference {
            record_number: ROOT_RECORD,
            sequence_number: SEQUENCE,
        }
        .to_raw(),
    );
    put_u32(&mut value, 0x38, flags);
    value[0x40] = name.encode_utf16().count() as u8;
    value[0x41] = 1;
    value.extend_from_slice(&utf16(name));

    value
}

fn index_entry(reference: FileReference, key: &[u8], flags: u16) -> Vec<u8> {
    let length = (0x10 + key.len()).next_multiple_of(8);
    let mut entry = vec![0u8; length];

    put_u64(&mut entry, 0x00, reference.to_raw());
    put_u16(&mut entry, 0x08, length as u16);
    put_u16(&mut entry, 0x0A, key.len() as u16);
    put_u16(&mut entry, 0x0C, flags);
    entry[0x10..0x10 + key.len()].copy_from_slice(key);

    entry
}

fn index_root_value() -> Vec<u8> {
    let link_key = file_name_value("link", 0x0000_0400);
    let real_key = file_name_value("real", 0);
    let entries = [
        index_entry(
            FileReference {
                record_number: LINK_RECORD,
                sequence_number: SEQUENCE,
            },
            &link_key,
            0,
        ),
        index_entry(
            FileReference {
                record_number: REAL_RECORD,
                sequence_number: SEQUENCE,
            },
            &real_key,
            0,
        ),
        index_entry(FileReference::default(), &[], 0x0002),
    ]
    .concat();

    let entries_offset = 0x10usize;
    let index_length = 0x10 + entries.len();
    let mut value = vec![0u8; 0x10 + index_length];

    put_u32(&mut value, 0x00, 0x30);
    put_u32(&mut value, 0x04, 1);
    put_u32(&mut value, 0x08, 4096);
    value[0x0C] = 8;
    put_u32(&mut value, 0x10, entries_offset as u32);
    put_u32(&mut value, 0x14, index_length as u32);
    let value_len = value.len() as u32;
    put_u32(&mut value, 0x18, value_len);
    put_u32(&mut value, 0x1C, 0);
    value[0x20..].copy_from_slice(&entries);

    value
}

fn reparse_value(substitute_name: &str, flags: u32) -> Vec<u8> {
    let substitute = utf16(substitute_name);
    let print = utf16(substitute_name);
    let mut data = vec![0u8; 12 + substitute.len() + print.len()];

    put_u16(&mut data, 0x00, 0);
    put_u16(&mut data, 0x02, substitute.len() as u16);
    put_u16(&mut data, 0x04, substitute.len() as u16);
    put_u16(&mut data, 0x06, print.len() as u16);
    put_u32(&mut data, 0x08, flags);
    data[12..12 + substitute.len()].copy_from_slice(&substitute);
    data[12 + substitute.len()..].copy_from_slice(&print);

    let mut value = vec![0u8; 8 + data.len()];
    put_u32(&mut value, 0x00, 0xA000_000C);
    put_u16(&mut value, 0x04, data.len() as u16);
    value[8..].copy_from_slice(&data);

    value
}

fn build_record(record_number: u32, flags: u16, attributes: &[Vec<u8>]) -> Vec<u8> {
    let mut record = vec![0u8; RECORD_SIZE];

    record[..4].copy_from_slice(b"FILE");
    put_u16(&mut record, 0x04, 0x30);
    put_u16(&mut record, 0x06, 3);
    put_u16(&mut record, 0x10, SEQUENCE);
    put_u16(&mut record, 0x12, 1);
    put_u16(&mut record, 0x14, 0x38);
    put_u16(&mut record, 0x16, flags);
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

fn install_record(image: &mut [u8], record_number: u64, record: &[u8]) {
    let offset = MFT_LCN as usize * CLUSTER_SIZE + record_number as usize * RECORD_SIZE;
    image[offset..offset + RECORD_SIZE].copy_from_slice(record);
}

fn log_file_data() -> Vec<u8> {
    let runlist = [0x21, LOG_CLUSTERS, LOG_LCN as u8, 0x00, 0x00];
    let length = (0x40 + runlist.len()).next_multiple_of(8);
    let mut attribute = vec![0u8; length];

    put_u32(&mut attribute, 0x00, ATTRIBUTE_DATA);
    put_u32(&mut attribute, 0x04, length as u32);
    attribute[0x08] = 1;
    put_u16(&mut attribute, 0x0E, 1);
    put_u64(&mut attribute, 0x10, 0);
    put_u64(&mut attribute, 0x18, (LOG_CLUSTERS - 1) as u64);
    put_u16(&mut attribute, 0x20, 0x40);
    put_u64(&mut attribute, 0x28, LOG_DATA_SIZE);
    put_u64(&mut attribute, 0x30, LOG_DATA_SIZE);
    put_u64(&mut attribute, 0x38, LOG_DATA_SIZE);
    put_u64(&mut attribute, 0x40, 0);
    attribute[0x40..0x40 + runlist.len()].copy_from_slice(&runlist);

    attribute
}

fn build_indx_block() -> Vec<u8> {
    let key = file_name_value("indx-test", 0);
    let entries = [
        index_entry(
            FileReference {
                record_number: INDX_RECORD,
                sequence_number: SEQUENCE,
            },
            &key,
            0,
        ),
        index_entry(FileReference::default(), &[], 0x0002),
    ]
    .concat();
    let mut block = vec![0u8; 4096];

    block[..4].copy_from_slice(b"INDX");
    put_u16(&mut block, 0x04, 0x28);
    put_u16(&mut block, 0x06, 9);
    put_u64(&mut block, 0x10, 0);

    let entries_offset = 0x28usize;
    let index_length = entries_offset + entries.len();
    put_u32(&mut block, 0x18, entries_offset as u32);
    put_u32(&mut block, 0x1C, index_length as u32);
    put_u32(&mut block, 0x20, (4096 - 0x18) as u32);
    put_u32(&mut block, 0x24, 0);

    put_u16(&mut block, 0x28, 0xAAAA);
    for index in 0..8 {
        put_u16(&mut block, 0x2A + index * 2, 0x1111);
    }
    for sector in 0..8 {
        put_u16(&mut block, (sector + 1) * SECTOR_SIZE - 2, 0xAAAA);
    }

    let entries_start = 0x18 + entries_offset;
    block[entries_start..entries_start + entries.len()].copy_from_slice(&entries);

    block
}

fn image_with_reparse(substitute: &str, flags: u32) -> Vec<u8> {
    let mut data = vec![0u8; TOTAL_SECTORS * SECTOR_SIZE];

    install_record(&mut data, 0, &build_record(0, 1, &[mft_data_attribute()]));
    install_record(
        &mut data,
        2,
        &build_record(2, 1, &[log_file_data()]),
    );
    install_record(
        &mut data,
        BITMAP_RECORD,
        &build_record(
            BITMAP_RECORD as u32,
            1,
            &[resident_attribute(ATTRIBUTE_DATA, &[0u8; 20], 1)],
        ),
    );
    install_record(
        &mut data,
        ROOT_RECORD,
        &build_record(
            ROOT_RECORD as u32,
            3,
            &[resident_attribute(
                ATTRIBUTE_INDEX_ROOT,
                &index_root_value(),
                1,
            )],
        ),
    );
    install_record(
        &mut data,
        LINK_RECORD,
        &build_record(
            LINK_RECORD as u32,
            1,
            &[resident_attribute(
                ATTRIBUTE_REPARSE_POINT,
                &reparse_value(substitute, flags),
                1,
            )],
        ),
    );
    install_record(
        &mut data,
        REAL_RECORD,
        &build_record(REAL_RECORD as u32, 1, &[]),
    );
    install_record(
        &mut data,
        DELETED_RECORD,
        &build_record(
            DELETED_RECORD as u32,
            0,
            &[
                resident_attribute(
                    ATTRIBUTE_FILE_NAME,
                    &file_name_value("deleted.bin", 0),
                    1,
                ),
                resident_attribute(ATTRIBUTE_DATA, b"deleted data", 2),
            ],
        ),
    );
    install_record(
        &mut data,
        DELETED_NONRESIDENT_RECORD,
        &build_record(
            DELETED_NONRESIDENT_RECORD as u32,
            0,
            &[
                resident_attribute(
                    ATTRIBUTE_FILE_NAME,
                    &file_name_value("deleted-nr.bin", 0),
                    1,
                ),
                deleted_nonresident_data(),
            ],
        ),
    );

    let deleted_data_offset = DELETED_DATA_LCN as usize * CLUSTER_SIZE;
    data[deleted_data_offset..deleted_data_offset + DELETED_DATA_SIZE as usize].fill(0xAB);

    let indx_offset = INDX_LCN as usize * CLUSTER_SIZE;
    data[indx_offset..indx_offset + 4096].copy_from_slice(&build_indx_block());

    let log_offset = LOG_LCN as usize * CLUSTER_SIZE;
    data[log_offset..log_offset + 4].copy_from_slice(b"RSTR");
    data[log_offset + LOG_PAGE_SIZE..log_offset + LOG_PAGE_SIZE + 4].copy_from_slice(b"RCRD");

    data
}

fn image() -> Vec<u8> {
    image_with_reparse("real", 1)
}

#[test]
fn rejects_absolute_symlink() {
    let boot = boot();
    let mut volume = NtfsVolume::open_with_boot(
        MemoryImage {
            data: image_with_reparse("\\??\\C:\\real", 0),
        },
        boot,
    )
    .expect("打开合成卷失败");

    assert!(matches!(
        volume.lookup_following("link", 1),
        Err(Error::Unsupported {
            feature: "绝对重解析目标"
        })
    ));
}

#[test]
fn follows_relative_symlink() {
    let boot = boot();
    let mut volume = NtfsVolume::open_with_boot(MemoryImage { data: image() }, boot)
        .expect("打开合成卷失败");

    let link = volume.lookup("link").expect("查找 link 失败");
    assert_eq!(link.name, "link");
    assert_eq!(link.file_attributes & 0x0000_0400, 0x0000_0400);

    let target = volume
        .lookup_following("link", 1)
        .expect("跟随相对符号链接失败");
    assert_eq!(target.name, "real");
    assert_eq!(target.file_reference.record_number, REAL_RECORD);

    assert!(matches!(
        volume.lookup_following("link", 0),
        Err(Error::Unsupported { .. })
    ));
}

#[test]
fn scans_deleted_record_and_reads_data() {
    let boot = boot();
    let mut volume = NtfsVolume::open_with_boot(MemoryImage { data: image() }, boot)
        .expect("打开合成卷失败");

    let deleted = volume.scan_deleted();
    let entry = deleted
        .iter()
        .find(|entry| entry.reference.record_number == DELETED_RECORD)
        .expect("没有找到删除记录");

    assert_eq!(entry.info.names[0].name, "deleted.bin");
    assert_eq!(entry.primary_name(), Some("deleted.bin"));
    assert_eq!(entry.info.data_size, b"deleted data".len() as u64);

    let status = volume
        .recovery_status(entry.reference)
        .expect("计算删除记录簇占用失败");
    assert!(status.resident);
    assert_eq!(status.allocated_clusters, 0);
    assert!(status.likely_intact());

    let candidates = volume.scan_deleted_with_status();
    let candidate = candidates
        .iter()
        .find(|candidate| candidate.entry.reference.record_number == DELETED_RECORD)
        .expect("带状态扫描没有找到删除记录");
    assert!(candidate.status.resident);
    assert!(candidate.likely_intact());

    let intact = volume.scan_deleted_intact();
    assert!(intact
        .iter()
        .any(|candidate| candidate.entry.reference.record_number == DELETED_RECORD));

    let recovered = volume
        .read_recovery(entry)
        .expect("读取删除记录数据失败");

    assert_eq!(recovered, b"deleted data");
}

#[test]
fn maps_usn_event_to_file_info() {
    let boot = boot();
    let mut volume = NtfsVolume::open_with_boot(MemoryImage { data: image() }, boot)
        .expect("打开合成卷失败");

    let reference = FileReference {
        record_number: DELETED_RECORD,
        sequence_number: SEQUENCE,
    };
    let parent = FileReference {
        record_number: ROOT_RECORD,
        sequence_number: SEQUENCE,
    };
    let event = UsnEvent {
        usn: 0,
        timestamp: 0,
        reason: 0,
        file_id: FileId::from_u64(reference.to_raw()),
        parent_file_id: FileId::from_u64(parent.to_raw()),
        name: "deleted.bin".to_string(),
        file_attributes: 0,
    };

    let info = volume
        .usn_event_info(&event)
        .expect("USN 事件映射文件信息失败");
    assert_eq!(info.data_size, b"deleted data".len() as u64);

    let status = volume
        .usn_event_recovery_status(&event)
        .expect("USN 事件映射恢复状态失败");
    assert!(status.resident);
}

#[test]
fn recovers_nonresident_deleted_data() {
    let boot = boot();
    let mut volume = NtfsVolume::open_with_boot(MemoryImage { data: image() }, boot)
        .expect("打开合成卷失败");

    let deleted = volume.scan_deleted();
    let entry = deleted
        .iter()
        .find(|entry| entry.reference.record_number == DELETED_NONRESIDENT_RECORD)
        .expect("没有找到非驻留删除记录");

    assert_eq!(entry.info.names[0].name, "deleted-nr.bin");
    assert_eq!(entry.primary_name(), Some("deleted-nr.bin"));
    assert_eq!(entry.info.data_size, DELETED_DATA_SIZE);

    let stream = volume
        .open_recovery_stream(entry)
        .expect("打开非驻留删除记录流失败");
    assert_eq!(stream.size(), DELETED_DATA_SIZE);

    let status = volume
        .recovery_status(entry.reference)
        .expect("计算非驻留删除记录簇占用失败");
    assert!(!status.resident);
    assert_eq!(status.allocated_clusters, 1);
    assert_eq!(status.free_clusters, 1);
    assert_eq!(status.used_clusters, 0);
    assert!(status.likely_intact());

    let recovered = volume
        .read_recovery(entry)
        .expect("读取非驻留删除记录失败");
    assert_eq!(recovered.len(), DELETED_DATA_SIZE as usize);
    assert!(recovered.iter().all(|byte| *byte == 0xAB));
}

#[test]
fn scans_log_pages() {
    let boot = boot();
    let mut volume = NtfsVolume::open_with_boot(MemoryImage { data: image() }, boot)
        .expect("打开合成卷失败");
    let mut pages = Vec::new();

    volume
        .scan_log_pages(|_volume, offset, kind, _bytes| {
            pages.push((offset, kind));
            Ok(())
        })
        .expect("扫描 $LogFile 页面失败");

    assert!(pages.contains(&(0, LogPageKind::Restart)));
    assert!(pages.contains(&(LOG_PAGE_SIZE as u64, LogPageKind::Record)));
}

#[test]
fn scans_raw_magic() {
    let boot = boot();
    let mut volume = NtfsVolume::open_with_boot(MemoryImage { data: image() }, boot)
        .expect("打开合成卷失败");
    let mut hits = Vec::new();

    volume
        .scan_raw_magic(
            0,
            (TOTAL_SECTORS * SECTOR_SIZE) as u64,
            b"FILE",
            |_volume, offset| {
                hits.push(offset);
                Ok(())
            },
        )
        .expect("原始签名扫描失败");

    let mft_offset = MFT_LCN * CLUSTER_SIZE as u64;
    assert!(hits.contains(&mft_offset));
    assert!(hits.contains(&(mft_offset + LINK_RECORD * RECORD_SIZE as u64)));

    let mut records = Vec::new();
    volume
        .scan_raw_file_records(
            0,
            (TOTAL_SECTORS * SECTOR_SIZE) as u64,
            |_volume, offset, bytes| {
                assert_eq!(&bytes[..4], b"FILE");
                records.push(offset);
                Ok(())
            },
        )
        .expect("原始 FILE 雕刻失败");

    assert!(records.contains(&mft_offset));
    assert!(records.contains(&(mft_offset + LINK_RECORD * RECORD_SIZE as u64)));

    let mut index_blocks = Vec::new();
    volume
        .scan_raw_index_blocks(
            0,
            (TOTAL_SECTORS * SECTOR_SIZE) as u64,
            |_volume, offset, bytes| {
                assert_eq!(&bytes[..4], b"INDX");
                index_blocks.push(offset);
                Ok(())
            },
        )
        .expect("原始 INDX 雕刻失败");

    assert!(index_blocks.contains(&(INDX_LCN * CLUSTER_SIZE as u64)));

    let carved = volume
        .carve_file_records(0, (TOTAL_SECTORS * SECTOR_SIZE) as u64)
        .expect("雕刻 FILE 记录失败");
    let record0 = carved
        .iter()
        .find(|record| record.record_number == 0)
        .expect("没有雕刻出 MFT 记录 0");
    assert!(record0.is_in_use);
    assert!(record0.parse().is_ok());

    let deleted = carved
        .iter()
        .find(|record| record.record_number == DELETED_RECORD)
        .expect("没有雕刻出删除记录");
    assert!(!deleted.is_in_use);

    let info = deleted
        .file_info(&mut volume)
        .expect("解析雕刻删除记录信息失败");
    assert_eq!(info.data_size, b"deleted data".len() as u64);

    let data = deleted
        .read_data(&mut volume)
        .expect("读取雕刻删除记录失败");
    assert_eq!(data, b"deleted data");

    let nonresident = carved
        .iter()
        .find(|record| record.record_number == DELETED_NONRESIDENT_RECORD)
        .expect("没有雕刻出非驻留删除记录");
    let data = nonresident
        .read_data(&mut volume)
        .expect("读取雕刻非驻留删除记录失败");
    assert_eq!(data.len(), DELETED_DATA_SIZE as usize);
    assert!(data.iter().all(|byte| *byte == 0xAB));
}

#[test]
fn scans_mft_in_batches() {
    let mut volume = NtfsVolume::open_with_boot(MemoryImage { data: image() }, boot())
        .expect("打开合成卷失败");
    let end = volume.mft_record_count();

    let mut expected = Vec::new();
    volume
        .scan_mft_range(0, end, |_volume, index, bytes| {
            assert_eq!(bytes.len(), _volume.record_size());
            expected.push(index);
            Ok(())
        })
        .expect("逐条扫描 MFT 失败");

    let mut actual = Vec::new();
    volume
        .scan_mft_batched(0, end, volume.record_size() * 2, |_volume, index, bytes| {
            assert_eq!(bytes.len(), _volume.record_size());
            actual.push(index);
            Ok(())
        })
        .expect("批量扫描 MFT 失败");

    assert_eq!(actual, expected);
}
