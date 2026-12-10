//! 真实卷上的 MFT 读取集成测试。
//!
//! 打开原始卷需要管理员权限；没有权限时打印跳过原因并返回。

use std::path::Path;

use ntfs::{DirEntry, NtfsVolume};
use ntfs_core::{Bitmap, FileReference, MftRecord, Namespace, ATTRIBUTE_DATA};
use ntfs_win32::{volumes, Error as Win32Error, UsnReadOptions};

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
fn opens_system_volume_and_reads_mft() {
    let volume = system_volume();

    let mut ntfs = match NtfsVolume::open_volume(&volume) {
        Ok(ntfs) => ntfs,
        Err(ntfs::Error::Win32(Win32Error::AccessDenied { .. })) => {
            eprintln!("跳过 MFT 集成测试：当前进程没有管理员权限");
            return;
        }
        Err(error) => panic!("打开 NTFS 卷失败: {error}"),
    };

    let volume_info = ntfs.volume_info().expect("读取卷信息失败");
    assert!(volume_info.major_version >= 3);
    assert!(volume_info.minor_version >= 1);

    assert!(ntfs.boot().bytes_per_file_record >= 512);
    assert!(!ntfs.mft_runs().runs().is_empty(), "$MFT 运行列表不应为空");

    let record0_bytes = ntfs.read_mft_record(0).expect("读取 MFT 记录 0 失败");
    let record0 = MftRecord::parse(&record0_bytes).expect("解析 MFT 记录 0 失败");

    assert_eq!(record0.header().record_number, 0);
    assert!(record0.header().is_in_use(), "$MFT 记录应处于使用状态");

    let mut has_data = false;

    for attribute in record0.attributes() {
        let attribute = attribute.expect("解析 $MFT 属性失败");

        if attribute.header().type_code == ATTRIBUTE_DATA && attribute.is_unnamed() {
            has_data = true;

            let runs = attribute
                .runlist()
                .expect("解析 $MFT 数据运行列表失败")
                .expect("$MFT 无名 $DATA 应为非驻留属性");

            assert!(!runs.runs().is_empty(), "$MFT 运行列表不应为空");
        }
    }

    assert!(has_data, "$MFT 没有无名 $DATA 属性");

    let root_bytes = ntfs.read_mft_record(5).expect("读取根目录记录失败");
    let root = MftRecord::parse(&root_bytes).expect("解析根目录记录失败");

    assert_eq!(root.header().record_number, 5);
    assert!(root.header().is_directory(), "记录 5 应为目录");

    assert!(ntfs.mft_record_count() > 16, "MFT 记录数异常");
    assert_eq!(
        ntfs.mft_data_size() / ntfs.record_size() as u64,
        ntfs.mft_record_count()
    );

    let raw_record = ntfs
        .read_mft_record_raw(0)
        .expect("读取原始 MFT 记录 0 失败");
    assert_eq!(raw_record.len(), ntfs.record_size());

    let bitmap_bytes = ntfs.read_cluster_bitmap().expect("读取 $Bitmap 失败");
    let bitmap = Bitmap::parse(&bitmap_bytes);
    assert!(bitmap.len_bits() >= ntfs.boot().total_clusters);

    let mut scanned = 0usize;
    ntfs.scan_mft_range(0, 4, |volume, index, bytes| {
        assert_eq!(bytes.len(), volume.record_size());
        volume.read_mft_record_raw(index)?;
        scanned += 1;
        Ok(())
    })
    .expect("扫描 MFT 前四条记录失败");
    assert!(scanned >= 2, "MFT 扫描回调执行次数异常");

    let mut raw_scanned = 0usize;
    ntfs.scan_mft_raw_range(0, 4, |volume, _index, bytes| {
        assert_eq!(bytes.len(), volume.record_size());
        raw_scanned += 1;
        Ok(())
    })
    .expect("扫描原始 MFT 前四条记录失败");
    assert!(raw_scanned >= 2, "原始 MFT 扫描回调执行次数异常");

    let log_file = ntfs.open_log_file().expect("打开 $LogFile 失败");
    assert!(log_file.size() > 0);

    let mut raw_signature = [0u8; 8];
    ntfs.read_raw_at(3, &mut raw_signature)
        .expect("读取原始卷引导签名失败");
    assert_eq!(&raw_signature, b"NTFS    ");

    let mut records = ntfs.iter_mft_range(0, 2);
    assert_eq!(records.len(), 2);

    let first = records
        .next()
        .expect("MFT 迭代器为空")
        .expect("读取 MFT 记录 0 失败");
    assert_eq!(first.index(), 0);
    assert!(!first.bytes().is_empty());
    let first_record = first.parse().expect("解析 MFT 记录 0 失败");
    assert_eq!(first_record.header().record_number, 0);


    let entries = ntfs.list_directory(5).expect("枚举根目录失败");
    assert!(!entries.is_empty(), "根目录不应为空");

    let root_reference = FileReference {
        record_number: 5,
        sequence_number: root.header().sequence_number,
    };
    let entries_at = ntfs
        .list_directory_at(root_reference)
        .expect("按引用枚举根目录失败");
    assert_eq!(entries_at.len(), entries.len());
    assert!(
        entries.iter().all(|entry| !entry.name.is_empty()),
        "目录项名称不应为空"
    );
    assert!(
        entries.iter().any(DirEntry::is_directory),
        "根目录下应至少有一个子目录"
    );

    let boot_entry = ntfs.lookup("$Boot").expect("查找 $Boot 失败");
    assert!(!boot_entry.is_directory());

    let followed = ntfs
        .lookup_following("$Boot", 0)
        .expect("无重解析点时跟随查找失败");
    assert_eq!(followed.file_reference, boot_entry.file_reference);

    let mut signature = [0u8; 8];
    let read = ntfs
        .read_file_range(&boot_entry, 3, &mut signature)
        .expect("读取 $Boot 区间失败");
    assert_eq!(read, 8);
    assert_eq!(&signature, b"NTFS    ");

    let boot = ntfs.read_file("$Boot").expect("读取 $Boot 全文件失败");
    assert!(boot.len() >= 512);
    assert_eq!(&boot[3..11], b"NTFS    ");

    let boot_by_path = ntfs
        .read_named_stream("$Boot", "")
        .expect("按路径读取 $Boot 数据流失败");
    assert_eq!(boot_by_path, boot);

    let boot_following = ntfs
        .read_file_following("$Boot", 0)
        .expect("按跟随语义读取 $Boot 失败");
    assert_eq!(boot_following, boot);

    let boot_stream_by_path = ntfs
        .open_named_data_stream_path("$Boot", "")
        .expect("按路径打开 $Boot 数据流失败");
    assert_eq!(boot_stream_by_path.size(), 8192);

    let boot_status = ntfs
        .recovery_status(boot_entry.file_reference)
        .expect("计算 $Boot 簇占用失败");
    assert!(!boot_status.resident);
    assert!(boot_status.allocated_clusters > 0);
    assert!(boot_status.used_clusters > 0);
    assert!(!boot_status.likely_intact());

    let info = ntfs.file_info(&boot_entry).expect("读取 $Boot 元数据失败");
    assert!(!info.is_directory);
    assert!(info.standard.is_some());
    assert_eq!(info.data_size, 8192);
    assert!(info.names.iter().any(|name| name.name == "$Boot"));
    assert!(info.reparse.is_none());

    let streams = ntfs
        .list_data_streams(&boot_entry)
        .expect("列出 $Boot 数据流失败");
    assert!(streams
        .iter()
        .any(|stream| stream.name.is_empty() && stream.size == 8192));

    let streams_by_reference = ntfs
        .list_data_streams_at(boot_entry.file_reference)
        .expect("按引用列出 $Boot 数据流失败");
    assert!(streams_by_reference
        .iter()
        .any(|stream| stream.name.is_empty() && stream.size == 8192));

    let info_by_reference = ntfs
        .file_info_at(boot_entry.file_reference)
        .expect("按引用读取 $Boot 元数据失败");
    assert_eq!(info_by_reference.data_size, 8192);

    let boot_stream = ntfs
        .open_data_stream_at(boot_entry.file_reference)
        .expect("按引用打开 $Boot 数据流失败");
    assert_eq!(boot_stream.size(), 8192);
    let mut stream_signature = [0u8; 8];
    let read = boot_stream
        .read(&mut ntfs, 3, &mut stream_signature)
        .expect("按引用读取 $Boot 区间失败");
    assert_eq!(read, 8);
    assert_eq!(&stream_signature, b"NTFS    ");

    assert_eq!(
        ntfs.resolve_path(boot_entry.file_reference)
            .expect("解析 $Boot 路径失败"),
        "$Boot"
    );

    let mut named = [0u8; 8];
    let read = ntfs
        .read_named_stream_range(&boot_entry, "", 3, &mut named)
        .expect("读取无名数据流失败");
    assert_eq!(read, 8);
    assert_eq!(&named, b"NTFS    ");

    let windows = ntfs.lookup("windows").expect("大小写不敏感查找失败");
    assert!(windows.is_directory());
    assert_eq!(
        ntfs.resolve_path(windows.file_reference)
            .expect("解析 Windows 目录路径失败")
            .to_ascii_lowercase(),
        "windows"
    );

    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let system_drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
    let root_prefix = format!("{system_drive}\\");

    if let Ok(relative) = manifest_dir.strip_prefix(&root_prefix) {
        let query = relative.to_string_lossy().replace('/', "\\");
        let entry = ntfs.lookup(&query).expect("多级目录查找失败");
        assert!(entry.is_directory(), "crate 目录应为目录");

        let listed = ntfs
            .list_directory_path(&query)
            .expect("按路径枚举 crate 目录失败");
        assert!(!listed.is_empty(), "crate 目录不应为空");

        let resolved = ntfs
            .resolve_path(entry.file_reference)
            .expect("按引用解析多级目录失败");
        assert!(
            resolved.eq_ignore_ascii_case(&query),
            "解析路径 {resolved} 与查询 {query} 不一致"
        );
    } else {
        eprintln!("跳过多级目录查找：仓库不在系统盘根路径下");
    }

    let upcase_bytes = ntfs.read_mft_record(10).expect("读取 $UpCase 记录失败");
    let upcase_record = MftRecord::parse(&upcase_bytes).expect("解析 $UpCase 记录失败");
    let upcase_entry = DirEntry {
        file_reference: FileReference {
            record_number: 10,
            sequence_number: upcase_record.header().sequence_number,
        },
        name: "$UpCase".to_string(),
        namespace: Namespace::Win32,
        file_attributes: 0,
    };

    let mut table_bytes = vec![0u8; 128 * 1024];
    let read = ntfs
        .read_file_range(&upcase_entry, 0, &mut table_bytes)
        .expect("读取 $UpCase 表失败");
    assert_eq!(read, 128 * 1024);

    let table: Vec<u16> = table_bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .collect();
    assert_eq!(table.len(), 65536);
    assert_eq!(table['a' as usize], 'A' as u16);
    assert_eq!(table['s' as usize], 'S' as u16);

    match ntfs.usn_journal() {
        Ok(journal) => {
            let mut buffer = vec![0u8; 64 * 1024];
            let batch = ntfs
                .scan_usn(
                    Some(journal.first_usn),
                    UsnReadOptions::default(),
                    &mut buffer,
                )
                .expect("扫描 USN 失败");

            assert_eq!(batch.journal_id, journal.journal_id);
            assert!(batch.next_usn >= journal.first_usn);

            for event in &batch.events {
                assert!(!event.name.is_empty(), "USN 事件名称不应为空");
            }

            let mut resolved = 0;

            for event in batch.events.iter().take(16) {
                if let Ok(path) = ntfs.resolve_usn_path(event) {
                    assert!(
                        path.ends_with(&event.name),
                        "USN 路径与名称不一致: {path} / {}",
                        event.name
                    );
                    resolved += 1;
                }
            }

            if !batch.events.is_empty() {
                assert!(resolved > 0, "至少应能解析一个 USN 事件路径");
            }

            let collected = ntfs
                .scan_usn_collect(Some(journal.next_usn), UsnReadOptions::default())
                .expect("USN 自动收集失败");
            assert_eq!(collected.journal_id, journal.journal_id);
            assert!(collected.events.is_empty());
            assert_eq!(collected.next_usn, journal.next_usn);
        }
        Err(ntfs::Error::Win32(Win32Error::JournalNotActive)) => {
            eprintln!("跳过 USN 测试：系统盘没有启用的 USN 日志");
        }
        Err(error) => panic!("查询 USN 日志失败: {error}"),
    }

    assert!(matches!(
        ntfs.lookup("$Boot\\x"),
        Err(ntfs::Error::NotDirectory { .. })
    ));
    assert!(matches!(
        ntfs.lookup("no-such-entry"),
        Err(ntfs::Error::PathNotFound { .. })
    ));
}
