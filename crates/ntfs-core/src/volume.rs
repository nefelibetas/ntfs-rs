use crate::error::{Error, Result};
use crate::util::{u16_at, u8_at};

pub const VOLUME_IS_DIRTY: u16 = 0x0001;
pub const VOLUME_RESIZE_LOG_FILE: u16 = 0x0002;
pub const VOLUME_UPGRADE_ON_MOUNT: u16 = 0x0004;
pub const VOLUME_MOUNTED_ON_NT4: u16 = 0x0008;

/// `$VOLUME_INFORMATION` 属性值。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VolumeInformation {
    pub major_version: u8,
    pub minor_version: u8,
    pub flags: u16,
}

impl VolumeInformation {
    pub fn parse(value: &[u8]) -> Result<Self> {
        if value.len() < 0x0C {
            return Err(Error::Truncated {
                context: "VOLUME_INFORMATION",
                offset: 0,
                needed: 0x0C,
            });
        }

        Ok(Self {
            major_version: u8_at(value, 0x08, "VOLUME_INFORMATION")?,
            minor_version: u8_at(value, 0x09, "VOLUME_INFORMATION")?,
            flags: u16_at(value, 0x0A, "VOLUME_INFORMATION")?,
        })
    }

    pub fn is_dirty(&self) -> bool {
        self.flags & VOLUME_IS_DIRTY != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_volume_information() {
        let mut value = [0u8; 0x0C];
        value[0x08] = 3;
        value[0x09] = 1;
        value[0x0A..0x0C].copy_from_slice(&VOLUME_IS_DIRTY.to_le_bytes());

        let info = VolumeInformation::parse(&value).expect("VOLUME_INFORMATION 应能解析");

        assert_eq!(info.major_version, 3);
        assert_eq!(info.minor_version, 1);
        assert_eq!(info.flags, VOLUME_IS_DIRTY);
        assert!(info.is_dirty());
    }

    #[test]
    fn rejects_truncated_volume_information() {
        assert!(matches!(
            VolumeInformation::parse(&[0u8; 4]),
            Err(Error::Truncated { .. })
        ));
    }
}
