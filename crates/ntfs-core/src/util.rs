use crate::error::{Error, Result};

/// 取出从 `offset` 开始、长度为 `len` 的切片，并带上解析上下文。
pub(crate) fn slice<'a>(
    bytes: &'a [u8],
    offset: usize,
    len: usize,
    context: &'static str,
) -> Result<&'a [u8]> {
    let end = offset
        .checked_add(len)
        .ok_or(Error::Overflow { context })?;

    bytes
        .get(offset..end)
        .ok_or(Error::Truncated {
            context,
            offset,
            needed: len,
        })
}

pub(crate) fn u8_at(bytes: &[u8], offset: usize, context: &'static str) -> Result<u8> {
    bytes.get(offset).copied().ok_or(Error::Truncated {
        context,
        offset,
        needed: 1,
    })
}

pub(crate) fn u16_at(bytes: &[u8], offset: usize, context: &'static str) -> Result<u16> {
    let raw = slice(bytes, offset, 2, context)?;
    Ok(u16::from_le_bytes([raw[0], raw[1]]))
}

pub(crate) fn u32_at(bytes: &[u8], offset: usize, context: &'static str) -> Result<u32> {
    let raw = slice(bytes, offset, 4, context)?;
    Ok(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
}

pub(crate) fn u64_at(bytes: &[u8], offset: usize, context: &'static str) -> Result<u64> {
    let raw = slice(bytes, offset, 8, context)?;
    Ok(u64::from_le_bytes([
        raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
    ]))
}

pub(crate) fn i64_at(bytes: &[u8], offset: usize, context: &'static str) -> Result<i64> {
    Ok(u64_at(bytes, offset, context)? as i64)
}

/// 把 UTF-16LE 字节解码成字符串；非法代理对用替换字符表示。
pub(crate) fn utf16_lossy(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .collect();

    String::from_utf16_lossy(&units)
}
