//! 使用内存镜像验证 `$ATTRIBUTE_LIST` 跨扩展记录的读取路径。

use ntfs::{DirEntry, Error, NtfsVolume, ReadAt};
use ntfs_core::{
    BootSector, FileReference, Namespace, ATTRIBUTE_ATTRIBUTE_LIST, ATTRIBUTE_DATA,
    ATTRIBUTE_LIST_HEADER_SIZE, ATTRIBUTE_REPARSE_POINT,
};

const SECTOR_SIZE: usize = 512;
const CLUSTER_SIZE: usize = 512;
const RECORD_SIZE: usize = 1024;
const TOTAL_SECTORS: u64 = 2048;
const MFT_LCN: u64 = 4;
const MFT_CLUSTERS: u64 = 128;
const BASE_RECORD: u64 = 20;
const EXT_RECORD: u64 = 30;
const BASE_LCN: u64 = 100;
const EXT_LCN: u64 = 101;
const SEQUENCE: u16 = 1;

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
    put_u64(&mut bytes, 0x28, TOTAL_SECTORS);
    put_u64(&mut bytes, 0x30, MFT_LCN);
    put_u64(&mut bytes, 0x38, 8);
    bytes[0x40] = (RECORD_SIZE / CLUSTER_SIZE) as u8;
    bytes[0x41] = 8;
    put_u64(&mut bytes, 0x48, 0x1122_3344_5566_7788);

    BootSector::parse(&bytes).expect("测试引导扇区应能解析")
}

fn non_resident_data(
    attribute_id: u16,
    lowest_vcn: u64,
    highest_vcn: u64,
    clusters: u8,
    lcn: u8,
    data_size: u64,
    initialized_size: u64,
) -> Vec<u8> {
    let runlist = [0x11, clusters, lcn, 0x00];
    let length = (0x40 + runlist.len()).next_multiple_of(8);
    let mut attribute = vec![0u8; length];

    put_u32(&mut attribute, 0x00, ATTRIBUTE_DATA);
    put_u32(&mut attribute, 0x04, length as u32);
    attribute[0x08] = 1;
    put_u16(&mut attribute, 0x0E, attribute_id);
    put_u64(&mut attribute, 0x10, lowest_vcn);
    put_u64(&mut attribute, 0x18, highest_vcn);
    put_u16(&mut attribute, 0x20, 0x40);
    put_u64(&mut attribute, 0x28, data_size);
    put_u64(&mut attribute, 0x30, data_size);
    put_u64(&mut attribute, 0x38, initialized_size);
    put_u64(&mut attribute, 0x40, 0);
    attribute[0x40..0x40 + runlist.len()].copy_from_slice(&runlist);

    attribute
}

fn resident_attribute(
    type_code: u32,
    name: &[u8],
    value: &[u8],
    attribute_id: u16,
) -> Vec<u8> {
    let name_offset = if name.is_empty() { 0 } else { 0x18 };
    let value_offset = if name.is_empty() {
        0x18
    } else {
        (0x18 + name.len()).next_multiple_of(8)
    };
    let length = (value_offset + value.len()).next_multiple_of(8);
    let mut attribute = vec![0u8; length];

    put_u32(&mut attribute, 0x00, type_code);
    put_u32(&mut attribute, 0x04, length as u32);
    attribute[0x09] = (name.len() / 2) as u8;
    put_u16(&mut attribute, 0x0A, name_offset as u16);
    put_u16(&mut attribute, 0x0E, attribute_id);
    put_u32(&mut attribute, 0x10, value.len() as u32);
    put_u16(&mut attribute, 0x14, value_offset as u16);

    if !name.is_empty() {
        attribute[0x18..0x18 + name.len()].copy_from_slice(name);
    }

    attribute[value_offset..value_offset + value.len()].copy_from_slice(value);
    attribute
}

fn list_entry(
    type_code: u32,
    lowest_vcn: u64,
    record_number: u64,
    attribute_id: u16,
) -> Vec<u8> {
    list_entry_named(type_code, &[], lowest_vcn, record_number, attribute_id)
}

fn list_entry_named(
    type_code: u32,
    name: &[u8],
    lowest_vcn: u64,
    record_number: u64,
    attribute_id: u16,
) -> Vec<u8> {
    let length = (ATTRIBUTE_LIST_HEADER_SIZE + name.len()).next_multiple_of(8);
    let mut entry = vec![0u8; length];

    put_u32(&mut entry, 0x00, type_code);
    put_u16(&mut entry, 0x04, length as u16);
    entry[0x06] = (name.len() / 2) as u8;
    entry[0x07] = if name.is_empty() {
        0
    } else {
        ATTRIBUTE_LIST_HEADER_SIZE as u8
    };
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

    if !name.is_empty() {
        entry[ATTRIBUTE_LIST_HEADER_SIZE..ATTRIBUTE_LIST_HEADER_SIZE + name.len()]
            .copy_from_slice(name);
    }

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

fn install_record(image: &mut [u8], record: &[u8], index: u64) {
    let offset = MFT_LCN as usize * CLUSTER_SIZE + index as usize * RECORD_SIZE;
    image[offset..offset + RECORD_SIZE].copy_from_slice(record);
}

fn image() -> Vec<u8> {
    let mut data = vec![0u8; TOTAL_SECTORS as usize * SECTOR_SIZE];

    data[BASE_LCN as usize * CLUSTER_SIZE..][..CLUSTER_SIZE].fill(0xAA);
    data[EXT_LCN as usize * CLUSTER_SIZE..][..CLUSTER_SIZE].fill(0xBB);

    let mft_size = MFT_CLUSTERS * CLUSTER_SIZE as u64;
    let mft_record = build_record(
        0,
        &[non_resident_data(
            1,
            0,
            MFT_CLUSTERS - 1,
            MFT_CLUSTERS as u8,
            MFT_LCN as u8,
            mft_size,
            mft_size,
        )],
    );

    let alt_name: Vec<u8> = "alt"
        .encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect();
    let list_value = [
        list_entry(ATTRIBUTE_DATA, 0, BASE_RECORD, 1),
        list_entry(ATTRIBUTE_DATA, 1, EXT_RECORD, 2),
        list_entry_named(ATTRIBUTE_DATA, &alt_name, 0, BASE_RECORD, 3),
    ]
    .concat();
    let list_attribute = resident_attribute(ATTRIBUTE_ATTRIBUTE_LIST, &[], &list_value, 10);
    let base_data = non_resident_data(1, 0, 0, 1, BASE_LCN as u8, 1024, 1024);
    let alt_data = resident_attribute(ATTRIBUTE_DATA, &alt_name, b"ADS!", 3);
    let substitute = "sub"
        .encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect::<Vec<u8>>();
    let print = "print"
        .encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect::<Vec<u8>>();
    let mut reparse_data = vec![0u8; 12 + substitute.len() + print.len()];
    put_u16(&mut reparse_data, 0, 0);
    put_u16(&mut reparse_data, 2, substitute.len() as u16);
    put_u16(&mut reparse_data, 4, substitute.len() as u16);
    put_u16(&mut reparse_data, 6, print.len() as u16);
    put_u32(&mut reparse_data, 8, 1);
    reparse_data[12..12 + substitute.len()].copy_from_slice(&substitute);
    reparse_data[12 + substitute.len()..].copy_from_slice(&print);

    let mut reparse_value = vec![0u8; 8 + reparse_data.len()];
    put_u32(&mut reparse_value, 0, 0xA000_000C);
    put_u16(&mut reparse_value, 4, reparse_data.len() as u16);
    reparse_value[8..].copy_from_slice(&reparse_data);

    let reparse_attribute =
        resident_attribute(ATTRIBUTE_REPARSE_POINT, &[], &reparse_value, 4);
    let base_record = build_record(
        BASE_RECORD as u32,
        &[list_attribute, base_data, alt_data, reparse_attribute],
    );

    let extension_data = non_resident_data(2, 1, 1, 1, EXT_LCN as u8, 1024, 1024);
    let extension_record = build_record(EXT_RECORD as u32, &[extension_data]);

    install_record(&mut data, &mft_record, 0);
    install_record(&mut data, &base_record, BASE_RECORD);
    install_record(&mut data, &extension_record, EXT_RECORD);

    data
}

#[test]
fn reads_stream_across_attribute_list_extents() {
    let boot = boot();
    let image = MemoryImage { data: image() };
    let mut volume = NtfsVolume::open_with_boot(image, boot).expect("打开合成卷失败");

    let entry = DirEntry {
        file_reference: FileReference {
            record_number: BASE_RECORD,
            sequence_number: SEQUENCE,
        },
        name: "file".to_string(),
        namespace: Namespace::Win32,
        file_attributes: 0,
    };

    let mut data = vec![0u8; 1024];
    let read = volume
        .read_file_range(&entry, 0, &mut data)
        .expect("跨扩展记录读取失败");

    assert_eq!(read, 1024);
    assert!(data[..512].iter().all(|byte| *byte == 0xAA));
    assert!(data[512..].iter().all(|byte| *byte == 0xBB));

    let mut beyond = [0u8; 16];
    let read = volume
        .read_file_range(&entry, 1024, &mut beyond)
        .expect("读取 EOF 失败");
    assert_eq!(read, 0);

    let streams = volume
        .list_data_streams(&entry)
        .expect("列出数据流失败");
    assert_eq!(streams.len(), 2);
    assert_eq!(streams[0].name, "");
    assert_eq!(streams[0].size, 1024);
    assert_eq!(streams[1].name, "alt");
    assert_eq!(streams[1].size, 4);

    let mut alt = [0u8; 4];
    let read = volume
        .read_named_stream_range(&entry, "alt", 0, &mut alt)
        .expect("读取命名数据流失败");
    assert_eq!(read, 4);
    assert_eq!(&alt, b"ADS!");

    let info = volume.file_info(&entry).expect("读取文件信息失败");
    let reparse = info.reparse.expect("应有重解析点");
    assert_eq!(reparse.tag, 0xA000_000C);

    let target = reparse.target.expect("应有符号链接目标");
    assert_eq!(target.substitute_name, "sub");
    assert_eq!(target.print_name, "print");
    assert_eq!(target.symlink_flags, Some(1));
}
