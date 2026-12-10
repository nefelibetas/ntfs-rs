//! 原始卷读取、NTFS 几何信息和 USN 查询的集成测试。
//!
//! 原始卷句柄通常需要管理员权限。没有权限时测试会打印跳过原因并返回，
//! 这样普通 CI 环境不会因为权限问题直接失败；在管理员环境下会真正执行。

use ntfs_win32::{volumes, Error, UsnCursor, UsnReadOptions};

fn system_volume() -> ntfs_win32::Volume {
    let system_letter = std::env::var("SystemDrive")
        .ok()
        .and_then(|value| value.chars().next())
        .unwrap_or('C');

    volumes()
        .expect("枚举卷失败")
        .into_iter()
        .find(|volume| volume.drive_letter() == Some(system_letter))
        .expect("没有找到系统盘")
}

#[test]
fn reads_mft_record_zero_and_usn_journal() {
    let volume = system_volume();

    let mut raw = match volume.open_raw() {
        Ok(raw) => raw,
        Err(Error::AccessDenied { .. }) => {
            eprintln!("跳过原始卷测试：当前进程没有管理员权限");
            return;
        }
        Err(error) => panic!("打开原始卷失败: {error}"),
    };

    let geometry = raw.ntfs_volume_data().expect("读取 NTFS 几何信息失败");

    assert!(geometry.bytes_per_sector.is_power_of_two());
    assert!(geometry.bytes_per_cluster >= geometry.bytes_per_sector);
    assert!(geometry.bytes_per_file_record.is_power_of_two());
    assert!(geometry.mft_valid_data_length > 0);
    assert!(geometry.mft_start_lcn > 0);
    assert!(geometry.mft_start_lcn < geometry.total_clusters);

    // 引导扇区 OEM ID 固定为 "NTFS    "，同时用来验证非扇区对齐读取。
    let mut boot = [0u8; 11];
    raw.read_exact_at(0, &mut boot)
        .expect("读取引导扇区失败");
    assert_eq!(&boot[3..11], b"NTFS    ", "引导扇区 OEM ID 不是 NTFS");

    let mut aligned = vec![0u8; 8 + 2048];
    raw.read_exact_at(0, &mut aligned)
        .expect("对齐读取失败");

    let mut unaligned = vec![0u8; 2048];
    raw.read_exact_at(8, &mut unaligned)
        .expect("非对齐读取失败");
    assert_eq!(
        unaligned.as_slice(),
        &aligned[8..],
        "非对齐读取与对齐读取结果不一致"
    );

    // MFT 记录 0 位于 mft_start_lcn 指向的簇，固定以 "FILE" 开头。
    let offset = geometry.mft_start_lcn * geometry.bytes_per_cluster as u64;
    let mut record = vec![0u8; geometry.bytes_per_file_record as usize];

    raw.read_exact_at(offset, &mut record)
        .expect("读取 MFT 记录 0 失败");

    assert_eq!(&record[..4], b"FILE", "MFT 记录 0 签名不是 FILE");

    let journal = match raw.usn_query() {
        Ok(journal) => journal,
        Err(Error::JournalNotActive) => {
            eprintln!("跳过 USN 测试：系统盘没有启用的 USN 日志");
            return;
        }
        Err(error) => panic!("查询 USN 日志失败: {error}"),
    };

    assert!(journal.next_usn >= journal.first_usn);

    let cursor = UsnCursor {
        journal_id: journal.journal_id,
        next_usn: journal.first_usn,
    };

    // 64 KiB 通常足够读取一批记录；如果不够，调用方可以扩大缓冲后重试。
    let mut buffer = vec![0u8; 64 * 1024];
    let read = raw
        .usn_read(&cursor, UsnReadOptions::default(), &mut buffer)
        .expect("读取 USN 日志失败");

    assert!(
        read.next_usn >= cursor.next_usn,
        "USN 游标不应该倒退"
    );
    assert!(
        read.records.len() <= buffer.len() - 8,
        "USN 记录长度超出输出缓冲区"
    );
}
