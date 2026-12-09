//! 卷枚举的集成测试。
//!
//! 这些测试只依赖普通用户权限，不需要管理员。

use std::path::Path;

use ntfs_win32::volumes;

/// 从 `SystemDrive` 环境变量取系统盘符；取不到时退回 `C`。
fn system_drive_letter() -> char {
    std::env::var("SystemDrive")
        .ok()
        .and_then(|value| value.chars().next())
        .unwrap_or('C')
}

#[test]
fn enumerates_all_accessible_volumes() {
    let volumes = volumes().expect("枚举卷失败");
    assert!(!volumes.is_empty(), "Windows 至少应该有一个卷");

    let system_letter = system_drive_letter();
    assert!(
        volumes
            .iter()
            .any(|volume| volume.drive_letter() == Some(system_letter)),
        "没有找到系统盘 {system_letter}:"
    );

    let mut seen_volume_names = std::collections::HashSet::new();

    for volume in &volumes {
        // 每个卷至少要有一个可用于探测的路径。
        assert!(
            volume.primary_path().is_some(),
            "卷没有挂载点也没有卷 GUID: {volume:?}"
        );

        // 挂载点应当是带尾部反斜杠的根路径。
        for mount_point in &volume.mount_points {
            let text = mount_point.to_string_lossy();
            assert!(
                text.ends_with('\\'),
                "挂载点不是根路径形式: {mount_point:?}"
            );
        }

        // 本地卷 GUID 路径格式固定；网络盘没有 GUID，允许为 None。
        if let Some(volume_name) = &volume.volume_name {
            let text = volume_name.to_string_lossy();
            assert!(
                text.starts_with(r"\\?\Volume{"),
                "卷 GUID 路径格式不正确: {volume_name:?}"
            );
            assert!(
                seen_volume_names.insert(volume_name.clone()),
                "同一个卷被重复枚举: {volume_name:?}"
            );
        }
    }
}

#[test]
fn probes_system_volume() {
    let volumes = volumes().expect("枚举卷失败");
    let system_letter = system_drive_letter();

    let volume = volumes
        .iter()
        .find(|volume| volume.drive_letter() == Some(system_letter))
        .expect("没有找到系统盘");

    let details = volume.probe().expect("探测系统盘失败");

    assert!(
        !details.file_system.is_empty(),
        "系统盘应该能返回文件系统名"
    );
    assert!(
        Path::new(&format!("{system_letter}:\\")).exists(),
        "系统盘根路径不存在"
    );

    // 容量查询允许失败（例如某些特殊设备），成功时总容量必须大于 0。
    if let Some(capacity) = details.capacity {
        assert!(capacity.total_bytes > 0, "系统盘总容量不应为 0");
        assert!(
            capacity.available_bytes <= capacity.total_bytes,
            "可用空间不应超过总容量"
        );
    }
}
