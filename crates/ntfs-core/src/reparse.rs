use crate::error::{Error, Result};
use crate::util::{slice, u16_at, u32_at};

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
}
