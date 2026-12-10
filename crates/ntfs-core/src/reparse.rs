use crate::error::{Error, Result};
use crate::util::{slice, u16_at, u32_at, utf16_lossy};

pub const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
pub const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;

/// `$REPARSE_POINT` 属性值。
///
/// 只解析 tag 和数据长度；具体数据布局由 tag 决定，调用方按需解释。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReparsePoint<'a> {
    pub tag: u32,
    pub data: &'a [u8],
}

/// 挂载点或符号链接的目标。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReparseTarget {
    pub substitute_name: String,
    pub print_name: String,
    /// 仅符号链接有；挂载点为 `None`。
    pub symlink_flags: Option<u32>,
}

impl<'a> ReparsePoint<'a> {
    pub fn parse(value: &'a [u8]) -> Result<Self> {
        if value.len() < 8 {
            return Err(Error::Truncated {
                context: "REPARSE_POINT",
                offset: 0,
                needed: 8,
            });
        }

        let tag = u32_at(value, 0, "REPARSE_POINT")?;
        let data_length = u16_at(value, 4, "REPARSE_POINT")? as usize;
        let data = slice(value, 8, data_length, "REPARSE_POINT data")?;

        Ok(Self { tag, data })
    }

    pub fn is_mount_point(&self) -> bool {
        self.tag == IO_REPARSE_TAG_MOUNT_POINT
    }

    pub fn is_symlink(&self) -> bool {
        self.tag == IO_REPARSE_TAG_SYMLINK
    }

    /// 解析挂载点/符号链接目标；其他 tag 返回 `None`。
    pub fn target(&self) -> Result<Option<ReparseTarget>> {
        match self.tag {
            IO_REPARSE_TAG_MOUNT_POINT => parse_target(self.data, false).map(Some),
            IO_REPARSE_TAG_SYMLINK => parse_target(self.data, true).map(Some),
            _ => Ok(None),
        }
    }
}

fn parse_target(data: &[u8], symlink: bool) -> Result<ReparseTarget> {
    let header_size = if symlink { 12 } else { 8 };

    if data.len() < header_size {
        return Err(Error::Truncated {
            context: "reparse target",
            offset: 0,
            needed: header_size,
        });
    }

    let substitute_offset = u16_at(data, 0x00, "reparse target")? as usize;
    let substitute_length = u16_at(data, 0x02, "reparse target")? as usize;
    let print_offset = u16_at(data, 0x04, "reparse target")? as usize;
    let print_length = u16_at(data, 0x06, "reparse target")? as usize;
    let symlink_flags = if symlink {
        Some(u32_at(data, 0x08, "reparse target")?)
    } else {
        None
    };

    let path = &data[header_size..];
    let substitute_name = target_name(path, substitute_offset, substitute_length)?;
    let print_name = target_name(path, print_offset, print_length)?;

    Ok(ReparseTarget {
        substitute_name,
        print_name,
        symlink_flags,
    })
}

fn target_name(path: &[u8], offset: usize, length: usize) -> Result<String> {
    if !length.is_multiple_of(2) {
        return Err(Error::InvalidField {
            context: "reparse target name length",
            offset,
        });
    }

    let bytes = slice(path, offset, length, "reparse target name")?;
    Ok(utf16_lossy(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put_u16(bytes: &mut [u8], offset: usize, value: u16) {
        bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn utf16(value: &str) -> Vec<u8> {
        value
            .encode_utf16()
            .flat_map(|unit| unit.to_le_bytes())
            .collect()
    }

    #[test]
    fn parses_reparse_point() {
        let mut value = vec![0u8; 12];
        put_u32(&mut value, 0, IO_REPARSE_TAG_SYMLINK);
        put_u16(&mut value, 4, 4);
        value[8..12].copy_from_slice(&[1, 2, 3, 4]);

        let reparse = ReparsePoint::parse(&value).expect("重解析点应能解析");

        assert_eq!(reparse.tag, IO_REPARSE_TAG_SYMLINK);
        assert!(reparse.is_symlink());
        assert!(!reparse.is_mount_point());
        assert_eq!(reparse.data, &[1, 2, 3, 4]);
    }

    #[test]
    fn rejects_truncated_reparse_point() {
        let value = [0u8; 4];

        assert!(matches!(
            ReparsePoint::parse(&value),
            Err(Error::Truncated { .. })
        ));
    }

    #[test]
    fn parses_symlink_target() {
        let substitute = utf16("sub");
        let print = utf16("print");
        let mut data = vec![0u8; 12 + substitute.len() + print.len()];

        put_u16(&mut data, 0x00, 0);
        put_u16(&mut data, 0x02, substitute.len() as u16);
        put_u16(&mut data, 0x04, substitute.len() as u16);
        put_u16(&mut data, 0x06, print.len() as u16);
        put_u32(&mut data, 0x08, 1);
        data[12..12 + substitute.len()].copy_from_slice(&substitute);
        data[12 + substitute.len()..].copy_from_slice(&print);

        let mut value = vec![0u8; 8 + data.len()];
        put_u32(&mut value, 0, IO_REPARSE_TAG_SYMLINK);
        put_u16(&mut value, 4, data.len() as u16);
        value[8..].copy_from_slice(&data);

        let reparse = ReparsePoint::parse(&value).expect("重解析点应能解析");
        let target = reparse
            .target()
            .expect("目标应能解析")
            .expect("符号链接应有目标");

        assert_eq!(target.substitute_name, "sub");
        assert_eq!(target.print_name, "print");
        assert_eq!(target.symlink_flags, Some(1));
    }

    #[test]
    fn parses_mount_point_target() {
        let substitute = utf16("volume");
        let print = utf16("mnt");
        let mut data = vec![0u8; 8 + substitute.len() + print.len()];

        put_u16(&mut data, 0x00, 0);
        put_u16(&mut data, 0x02, substitute.len() as u16);
        put_u16(&mut data, 0x04, substitute.len() as u16);
        put_u16(&mut data, 0x06, print.len() as u16);
        data[8..8 + substitute.len()].copy_from_slice(&substitute);
        data[8 + substitute.len()..].copy_from_slice(&print);

        let mut value = vec![0u8; 8 + data.len()];
        put_u32(&mut value, 0, IO_REPARSE_TAG_MOUNT_POINT);
        put_u16(&mut value, 4, data.len() as u16);
        value[8..].copy_from_slice(&data);

        let reparse = ReparsePoint::parse(&value).expect("重解析点应能解析");
        let target = reparse
            .target()
            .expect("目标应能解析")
            .expect("挂载点应有目标");

        assert_eq!(target.substitute_name, "volume");
        assert_eq!(target.print_name, "mnt");
        assert_eq!(target.symlink_flags, None);
    }

    #[test]
    fn unknown_tag_has_no_target() {
        let mut value = vec![0u8; 8];
        put_u32(&mut value, 0, 0x8000_0001);

        let reparse = ReparsePoint::parse(&value).expect("重解析点应能解析");
        assert!(reparse.target().expect("未知 tag 不应报错").is_none());
    }
}
