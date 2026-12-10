use ntfs_core::{
    apply_fixup, AttributeData, Error, MftRecord, ATTRIBUTE_DATA, ATTRIBUTE_STANDARD_INFORMATION,
};

fn put_u16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn record_with_attributes() -> Vec<u8> {
    let mut record = vec![0u8; 1024];

    record[..4].copy_from_slice(b"FILE");
    put_u16(&mut record, 0x04, 0x30);
    put_u16(&mut record, 0x06, 3);
    put_u16(&mut record, 0x10, 1);
    put_u16(&mut record, 0x12, 1);
    put_u16(&mut record, 0x14, 0x38);
    put_u16(&mut record, 0x16, 0x01);
    put_u32(&mut record, 0x1C, 1024);
    put_u16(&mut record, 0x28, 3);
    put_u32(&mut record, 0x2C, 0);

    put_u16(&mut record, 0x30, 0xAAAA);
    put_u16(&mut record, 0x32, 0x1111);
    put_u16(&mut record, 0x34, 0x2222);
    put_u16(&mut record, 510, 0xAAAA);
    put_u16(&mut record, 1022, 0xAAAA);

    let standard = 0x38;
    put_u32(&mut record, standard, ATTRIBUTE_STANDARD_INFORMATION);
    put_u32(&mut record, standard + 4, 0x40);
    put_u16(&mut record, standard + 0x0E, 1);
    put_u32(&mut record, standard + 0x10, 0x24);
    put_u16(&mut record, standard + 0x14, 0x18);
    put_u64(&mut record, standard + 0x18, 1);
    put_u64(&mut record, standard + 0x20, 2);
    put_u64(&mut record, standard + 0x28, 3);
    put_u64(&mut record, standard + 0x30, 4);
    put_u32(&mut record, standard + 0x38, 0x10);

    let data = 0x78;
    put_u32(&mut record, data, ATTRIBUTE_DATA);
    put_u32(&mut record, data + 4, 0x48);
    record[data + 8] = 1;
    put_u16(&mut record, data + 0x0E, 2);
    put_u16(&mut record, data + 0x20, 0x40);
    put_u64(&mut record, data + 0x28, 4096);
    put_u64(&mut record, data + 0x30, 4096);
    put_u64(&mut record, data + 0x38, 4096);
    record[data + 0x40] = 0x11;
    record[data + 0x41] = 0x01;
    record[data + 0x42] = 0x04;
    record[data + 0x43] = 0x00;

    put_u32(&mut record, 0xC0, 0xFFFF_FFFF);
    put_u32(&mut record, 0x18, 0xC4);

    record
}

#[test]
fn parses_file_record_and_attributes() {
    let mut bytes = record_with_attributes();
    apply_fixup(&mut bytes, 512).expect("fixup 应成功");

    let record = MftRecord::parse(&bytes).expect("FILE 记录应能解析");
    assert_eq!(record.header().record_number, 0);
    assert_eq!(record.header().sequence_number, 1);
    assert!(record.header().is_in_use());
    assert!(!record.header().is_directory());

    let mut attributes = record.attributes();
    let standard = attributes
        .next()
        .expect("应有第一个属性")
        .expect("第一个属性应能解析");
    assert_eq!(standard.header().type_code, ATTRIBUTE_STANDARD_INFORMATION);
    assert_eq!(
        standard.header().data,
        AttributeData::Resident {
            value_length: 0x24,
            value_offset: 0x18,
            indexed: false,
        }
    );

    let info = standard
        .as_standard_information()
        .expect("STANDARD_INFORMATION 应能解析");
    assert_eq!(info.create_time, 1);
    assert_eq!(info.modify_time, 2);
    assert_eq!(info.file_attributes, 0x10);

    let data = attributes
        .next()
        .expect("应有第二个属性")
        .expect("第二个属性应能解析");
    assert_eq!(data.header().type_code, ATTRIBUTE_DATA);
    assert!(data.is_unnamed());

    let runs = data
        .runlist()
        .expect("runlist 应能解析")
        .expect("$DATA 应为非驻留属性");
    assert_eq!(runs.runs().len(), 1);
    assert_eq!(runs.runs()[0].lcn, Some(4));
    assert_eq!(runs.runs()[0].clusters, 1);

    assert!(attributes.next().is_none(), "遇到结束标记后不应再有属性");
}

#[test]
fn rejects_truncated_file_record() {
    let bytes = record_with_attributes();

    assert!(matches!(
        MftRecord::parse(&bytes[..0x20]),
        Err(Error::Truncated { .. })
    ));
}

#[test]
fn rejects_attribute_overrunning_record() {
    let mut bytes = record_with_attributes();
    apply_fixup(&mut bytes, 512).expect("fixup 应成功");
    put_u32(&mut bytes, 0x38 + 4, 0x1000);

    let record = MftRecord::parse(&bytes).expect("记录头应能解析");
    let error = record
        .attributes()
        .next()
        .expect("应有属性")
        .expect_err("属性长度越界应报错");

    assert!(matches!(error, Error::Truncated { .. }));
}
