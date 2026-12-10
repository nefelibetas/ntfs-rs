//! NTFS `$Bitmap` 解析。
//!
//! 位图按簇索引，低位在字节的低 bit。第 0 位对应 LCN 0。

/// 对 `$Bitmap` 属性值的只读视图。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bitmap<'a> {
    bytes: &'a [u8],
}

impl<'a> Bitmap<'a> {
    /// 包装一段原始位图数据。
    pub fn parse(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    /// 位图覆盖的簇数量。
    pub fn len_bits(&self) -> u64 {
        self.bytes.len() as u64 * 8
    }

    /// 查询指定簇位；越界返回 `None`。
    pub fn bit(&self, index: u64) -> Option<bool> {
        let byte = usize::try_from(index / 8).ok()?;
        let bit = (index % 8) as u8;
        let value = self.bytes.get(byte)?;

        Some(value & (1 << bit) != 0)
    }

    /// 指定簇是否已分配；越界视为未分配。
    pub fn is_used(&self, index: u64) -> bool {
        self.bit(index).unwrap_or(false)
    }

    /// 指定簇是否空闲；越界返回 `false`。
    pub fn is_free(&self, index: u64) -> bool {
        matches!(self.bit(index), Some(false))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_low_bit_first() {
        let bytes = [0b0000_0101, 0b1000_0000];
        let bitmap = Bitmap::parse(&bytes);

        assert_eq!(bitmap.len_bits(), 16);
        assert!(bitmap.is_used(0));
        assert!(bitmap.is_free(1));
        assert!(bitmap.is_used(2));
        assert!(bitmap.is_free(7));
        assert!(bitmap.is_used(15));
        assert_eq!(bitmap.bit(16), None);
        assert!(!bitmap.is_used(16));
        assert!(!bitmap.is_free(16));
    }
}
