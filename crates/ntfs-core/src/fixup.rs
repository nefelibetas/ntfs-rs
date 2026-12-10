use crate::error::{Error, Result};
use crate::util::u16_at;

/// 应用 NTFS 的 Update Sequence Array（USA）fixup。
///
/// FILE 记录和 INDX 块在落盘时会把每个扇区末尾的两个字节替换成更新序列号，
/// 原始字节保存在记录头部的 USA 数组里。解析前必须先还原。
///
/// `record` 必须是一条完整的记录缓冲区；`sector_size` 来自引导扇区。
pub fn apply_fixup(record: &mut [u8], sector_size: usize) -> Result<()> {
    if sector_size == 0 || !sector_size.is_power_of_two() {
        return Err(Error::InvalidField {
            context: "fixup sector size",
            offset: 0,
        });
    }

    let usa_offset = u16_at(record, 4, "fixup")? as usize;
    let usa_count = u16_at(record, 6, "fixup")? as usize;

    let expected_count = record.len() / sector_size + 1;
    if usa_count != expected_count {
        return Err(Error::InvalidField {
            context: "fixup array count",
            offset: 6,
        });
    }

    let usa_end = usa_offset
        .checked_add(
            usa_count
                .checked_mul(2)
                .ok_or(Error::Overflow { context: "fixup" })?,
        )
        .ok_or(Error::Overflow { context: "fixup" })?;

    // USA 位于第一个扇区内，不能覆盖被修复的扇区尾部。
    if usa_end > record.len().min(sector_size) {
        return Err(Error::Truncated {
            context: "fixup array",
            offset: usa_offset,
            needed: usa_count * 2,
        });
    }

    let sequence_number = u16_at(record, usa_offset, "fixup")?;

    for index in 1..usa_count {
        let sector_end = index
            .checked_mul(sector_size)
            .and_then(|value| value.checked_sub(2))
            .ok_or(Error::Overflow { context: "fixup" })?;

        let current = u16_at(record, sector_end, "fixup")?;
        if current != sequence_number {
            return Err(Error::InvalidField {
                context: "fixup sequence",
                offset: sector_end,
            });
        }

        let replacement_offset = usa_offset
            .checked_add(
                index
                    .checked_mul(2)
                    .ok_or(Error::Overflow { context: "fixup" })?,
            )
            .ok_or(Error::Overflow { context: "fixup" })?;
        let replacement = u16_at(record, replacement_offset, "fixup")?;

        record[sector_end..sector_end + 2].copy_from_slice(&replacement.to_le_bytes());
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record_with_fixups() -> [u8; 1024] {
        let mut record = [0u8; 1024];
        record[0x04..0x06].copy_from_slice(&0x30u16.to_le_bytes());
        record[0x06..0x08].copy_from_slice(&3u16.to_le_bytes());
        record[0x30..0x32].copy_from_slice(&0xAAAAu16.to_le_bytes());
        record[0x32..0x34].copy_from_slice(&0x1111u16.to_le_bytes());
        record[0x34..0x36].copy_from_slice(&0x2222u16.to_le_bytes());
        record[510..512].copy_from_slice(&0xAAAAu16.to_le_bytes());
        record[1022..1024].copy_from_slice(&0xAAAAu16.to_le_bytes());
        record
    }

    #[test]
    fn restores_sector_tails() {
        let mut record = record_with_fixups();

        apply_fixup(&mut record, 512).expect("fixup 应成功");

        assert_eq!(&record[510..512], &0x1111u16.to_le_bytes());
        assert_eq!(&record[1022..1024], &0x2222u16.to_le_bytes());
    }

    #[test]
    fn rejects_wrong_sequence_number() {
        let mut record = record_with_fixups();
        record[510..512].copy_from_slice(&0xBBBBu16.to_le_bytes());

        assert!(matches!(
            apply_fixup(&mut record, 512),
            Err(Error::InvalidField { .. })
        ));
    }
}
