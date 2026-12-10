# ntfs-rs

Windows 上的只读 NTFS 库，分为四层：

| crate | 职责 |
|---|---|
| `ntfs-win32` | Win32 FFI：卷枚举、原始卷读取、USN 日志查询 |
| `ntfs-core` | 纯字节解析：引导扇区、MFT、属性、索引、运行列表、压缩、USN、`$LogFile` 页面 |
| `ntfs` | 通用只读访问：打开卷、路径查找、目录枚举、文件/流读取、MFT 扫描、原始卷读取 |
| `ntfs-recovery` | 恢复策略：删除记录扫描、簇占用判断、原始雕刻 |

## 快速开始

```rust
use ntfs::NtfsVolume;
use ntfs_win32::volumes;

let volume = volumes()?
    .into_iter()
    .find(|volume| volume.drive_letter() == Some('C'))
    .expect("找不到 C 盘");

let mut ntfs = NtfsVolume::open_volume(&volume)?;

let entry = ntfs.lookup("Windows\\System32\\drivers\\etc\\hosts")?;
let info = ntfs.file_info(&entry)?;
let data = ntfs.read_file("Windows\\System32\\drivers\\etc\\hosts")?;
```

打开原始卷通常需要管理员权限；没有权限时返回 `AccessDenied`。

## 镜像

实现 `ntfs::ReadAt` 后可以直接打开磁盘镜像：

```rust
use ntfs::{NtfsVolume, ReadAt};

struct Image(Vec<u8>);

impl ReadAt for Image {
    fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> ntfs::Result<()> {
        let start = offset as usize;
        let end = start + buf.len();
        buf.copy_from_slice(&self.0[start..end]);
        Ok(())
    }
}

let mut ntfs = NtfsVolume::open_reader(image)?;
```

## 目录与数据流

```rust
let entries = ntfs.list_directory_path("Windows")?;
let info = ntfs.file_info_at(entry.file_reference)?;
let streams = ntfs.list_data_streams_at(entry.file_reference)?;

let mut stream = ntfs.open_data_stream_at(entry.file_reference)?;
let mut header = [0u8; 16];
stream.read(&mut ntfs, 0, &mut header)?;

let ads = ntfs.read_named_stream("file.txt", "stream")?;
```

路径查找使用 `$I30` B-tree 定向查找；`lookup_following(path, max_depth)` 支持相对符号链接和同卷绝对目标。

## MFT 扫描与恢复

```rust
assert!(ntfs.mft_record_count() > 0);

for buffer in ntfs.iter_mft_range(0, 16) {
    let buffer = buffer?;
    let record = buffer.parse()?;
    println!("{} in_use={}", buffer.index(), record.header().is_in_use());
}

// 批量扫描复用读取缓冲，适合构建全卷索引。
ntfs.scan_mft_batched(0, ntfs.mft_record_count(), 1024 * 1024, |_volume, index, bytes| {
    if let Ok(record) = ntfs_core::MftRecord::parse(bytes) {
        println!("{index} in_use={}", record.header().is_in_use());
    }
    Ok(())
})?;
```

恢复能力在单独的 `ntfs-recovery` crate：

```rust
use ntfs_recovery::RecoveryExt;

for candidate in ntfs.scan_deleted_intact() {
    let name = candidate.entry.primary_name().unwrap_or("<unknown>");
    let status = candidate.status;
    let data = ntfs.read_recovery(&candidate.entry)?;
    println!("{name}: {:?}, {} bytes", status, data.len());
}
```

`ntfs-recovery` 提供：

- `scan_deleted` / `scan_deleted_with_status` / `scan_deleted_intact`
- `recovery_status`：用 `$Bitmap` 判断数据簇是否已被重新占用
- `read_recovery` / `open_recovery_stream`
- `carve_file_records`：从原始卷雕刻 `FILE` 记录
- `CarvedMftRecord::file_info` / `open_data_stream` / `read_data`

`ntfs` 保留通用原始读取原语：

- `read_mft_record_raw` / `scan_mft_raw`
- `read_raw_at` / `scan_raw_magic`
- `scan_raw_file_records` / `scan_raw_index_blocks`

`$MFT` 记录 0 解析失败时会回退到 `$MFTMirr`。

## USN

```rust
use ntfs_win32::UsnReadOptions;

let journal = ntfs.usn_journal()?;
let batch = ntfs.scan_usn_collect(Some(journal.first_usn), UsnReadOptions::default())?;

for event in batch.events {
    if let Ok(path) = ntfs.resolve_usn_path(&event) {
        println!("{path}");
    }
}
```

事件可以通过 `usn_event_info` 映射到当前 MFT 记录；恢复状态由 `ntfs-recovery` 的 `usn_event_recovery_status` 提供。

## `$LogFile`

`scan_log_pages` 读取 4 KiB 页面并识别 `RSTR`/`RCRD`；`ntfs-core` 提供：

```rust
use ntfs_core::{parse_page_records, RecordPage, RestartPage};

let restart = RestartPage::parse(restart_page)?;
let record_page = RecordPage::parse(record_page)?;
let records = parse_page_records(record_page_bytes, &record_page, &restart.area)?;
```

目前只解析页面头、重启区、记录页和日志记录头，不做 redo/undo 重放。

## 应用层边界

这个仓库只提供只读访问原语，不提供完整搜索产品需要的应用层能力。

| 需求 | 归属 |
|---|---|
| 全卷文件名索引、子串/前缀搜索、排序和权重 | 应用层 |
| 索引持久化、冷启动、USN checkpoint | 应用层 |
| 长期运行的文件监听服务 | 应用层 |
| QuickLauncher 热键、窗口和启动逻辑 | 应用层 |
| 文件管理器 UI、图标、缩略图、拖放 | 应用层 |
| 复制、移动、删除、回收站、右键菜单 | Windows Shell API |
| NTFS 解析、MFT 批量扫描、USN 读取、文件流读取 | 本仓库 |

`ntfs` 不缓存 MFT 记录或索引块，也不维护全卷索引；索引和缓存应由应用层持有。

## 设计约束

- 只读：没有创建、删除、重命名、写数据或日志重放。
- 不缓存 MFT 记录或索引块；每次查询读取卷的当前状态。需要缓存时在调用方的 `ReadAt` 实现或应用层处理。
- `$UpCase` 表是唯一懒加载的不可变数据。
- 不支持 EFS 解密、WOF/去重/云文件重解析点、跨卷重解析目标。
- 原始卷访问通常需要管理员权限；恢复时应避免向目标卷写入。

## 验证

```text
cargo check --workspace --all-targets
cargo test --workspace
cargo clippy -p ntfs-core -p ntfs -p ntfs-win32 -p ntfs-recovery --all-targets -- -D warnings
```

真实卷集成测试使用系统盘，没有管理员权限时会跳过。

批量 MFT 扫描建议在真实卷上单独验证吞吐和内存占用；`scan_mft_batched` 复用批次缓冲，但批次大小需要按目标机器和索引内存预算调整。
