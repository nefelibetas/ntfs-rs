use crate::error::{Error, Result};

/// 解压一段 LZNT1 数据到指定长度。
///
/// LZNT1 按 4 KiB 输出块组织；每个块前有 2 字节头：
/// - bit 15 表示是否压缩；
/// - bit 14..12 必须是签名 3；
/// - bit 11..0 是块总长度减 3（总长度包含 2 字节头）。
///
/// flag 字节的 bit 为 1 表示 2 字节压缩字，为 0 表示 literal。
pub fn lznt1_decompress(input: &[u8], output_len: usize) -> Result<Vec<u8>> {
    let mut output = Vec::with_capacity(output_len);
    let mut input_offset = 0usize;

    while output.len() < output_len {
        let header = read_u16(input, input_offset)?;
        input_offset += 2;

        if header == 0 {
            break;
        }

        if (header >> 12) & 0x7 != 3 {
            return Err(Error::InvalidField {
                context: "LZNT1 chunk signature",
                offset: input_offset - 2,
            });
        }

        let chunk_size = (header & 0x0FFF) as usize + 1;
        let compressed = header & 0x8000 != 0;
        let chunk_end = input_offset
            .checked_add(chunk_size)
            .ok_or(Error::Overflow {
                context: "LZNT1 chunk",
            })?;

        if chunk_end > input.len() {
            return Err(Error::Truncated {
                context: "LZNT1 chunk",
                offset: input_offset,
                needed: chunk_size,
            });
        }

        if !compressed {
            let copy_len = chunk_size.min(output_len - output.len());
            output.extend_from_slice(&input[input_offset..input_offset + copy_len]);
            input_offset = chunk_end;
            continue;
        }

        let mut flags = 0u8;
        let mut flag_bits = 0u8;

        while input_offset < chunk_end && output.len() < output_len {
            if flag_bits == 0 {
                if input_offset >= chunk_end {
                    return Err(Error::Truncated {
                        context: "LZNT1 flags",
                        offset: input_offset,
                        needed: 1,
                    });
                }

                flags = input[input_offset];
                input_offset += 1;
                flag_bits = 8;
            }

            if flags & 1 == 0 {
                if input_offset >= chunk_end {
                    return Err(Error::Truncated {
                        context: "LZNT1 literal",
                        offset: input_offset,
                        needed: 1,
                    });
                }

                output.push(input[input_offset]);
                input_offset += 1;
            } else {
                if input_offset + 2 > chunk_end {
                    return Err(Error::Truncated {
                        context: "LZNT1 back-reference",
                        offset: input_offset,
                        needed: 2,
                    });
                }

                let phrase = u16::from_le_bytes([input[input_offset], input[input_offset + 1]]);
                input_offset += 2;

                let length = (phrase & 0x0FFF) as usize + 3;
                let distance = (phrase >> 12) as usize + 1;

                if distance > output.len() {
                    return Err(Error::InvalidField {
                        context: "LZNT1 back-reference distance",
                        offset: input_offset - 2,
                    });
                }

                let start = output.len() - distance;

                for index in 0..length {
                    if output.len() >= output_len {
                        break;
                    }

                    let byte = output[start + index];
                    output.push(byte);
                }
            }

            flags >>= 1;
            flag_bits -= 1;
        }

        input_offset = chunk_end;
    }

    if output.len() < output_len {
        return Err(Error::Truncated {
            context: "LZNT1 output",
            offset: input_offset,
            needed: output_len - output.len(),
        });
    }

    Ok(output)
}

fn read_u16(input: &[u8], offset: usize) -> Result<u16> {
    let end = offset.checked_add(2).ok_or(Error::Overflow {
        context: "LZNT1",
    })?;

    if end > input.len() {
        return Err(Error::Truncated {
            context: "LZNT1 chunk header",
            offset,
            needed: 2,
        });
    }

    Ok(u16::from_le_bytes([input[offset], input[offset + 1]]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn compressed_chunk(data: &[u8]) -> Vec<u8> {
        let mut chunk = Vec::with_capacity(2 + data.len());
        let header = 0xB000 | (data.len() as u16 - 1);
        chunk.extend_from_slice(&header.to_le_bytes());
        chunk.extend_from_slice(data);
        chunk
    }

    #[test]
    fn copies_uncompressed_chunk() {
        let mut input = Vec::new();
        input.extend_from_slice(&0x3003u16.to_le_bytes());
        input.extend_from_slice(b"ABCD");

        let output = lznt1_decompress(&input, 4).expect("未压缩块应能解压");
        assert_eq!(output, b"ABCD");
    }

    #[test]
    fn decompresses_literals() {
        let mut data = vec![0x00];
        data.extend_from_slice(b"ABCD");
        let input = compressed_chunk(&data);

        let output = lznt1_decompress(&input, 4).expect("literal 块应能解压");
        assert_eq!(output, b"ABCD");
    }

    #[test]
    fn decompresses_back_reference() {
        let mut data = vec![0x08];
        data.extend_from_slice(b"ABC");
        data.extend_from_slice(&0x2000u16.to_le_bytes());
        let input = compressed_chunk(&data);

        let output = lznt1_decompress(&input, 6).expect("back-reference 应能解压");
        assert_eq!(output, b"ABCABC");
    }

    #[test]
    fn decompresses_overlapping_back_reference() {
        let mut data = vec![0x02, b'A'];
        data.extend_from_slice(&0u16.to_le_bytes());
        let input = compressed_chunk(&data);

        let output = lznt1_decompress(&input, 4).expect("重叠复制应能解压");
        assert_eq!(output, b"AAAA");
    }

    #[test]
    fn decompresses_real_ntfs_pattern() {
        let data = [0x04, 0x41, 0x0A, 0xFB, 0x1F];
        let input = compressed_chunk(&data);

        let output = lznt1_decompress(&input, 4096).expect("真实 NTFS 块应能解压");
        assert_eq!(output.len(), 4096);
        assert_eq!(&output[..8], b"A\nA\nA\nA\n");
    }

    #[test]
    fn decompresses_multiple_chunks() {
        let mut input = Vec::new();
        let mut first = vec![0x00];
        first.extend_from_slice(b"ABCD");
        input.extend(compressed_chunk(&first));

        let mut second = vec![0x00];
        second.extend_from_slice(b"EFGH");
        input.extend(compressed_chunk(&second));

        let output = lznt1_decompress(&input, 8).expect("多块应能解压");
        assert_eq!(output, b"ABCDEFGH");
    }

    #[test]
    fn rejects_truncated_header() {
        assert!(matches!(
            lznt1_decompress(&[0x00], 4),
            Err(Error::Truncated { .. })
        ));
    }

    #[test]
    fn rejects_truncated_chunk() {
        let mut input = Vec::new();
        input.extend_from_slice(&0x3003u16.to_le_bytes());
        input.extend_from_slice(b"AB");

        assert!(matches!(
            lznt1_decompress(&input, 4),
            Err(Error::Truncated { .. })
        ));
    }

    #[test]
    fn rejects_bad_signature() {
        let mut input = Vec::new();
        input.extend_from_slice(&0x8003u16.to_le_bytes());

        assert!(matches!(
            lznt1_decompress(&input, 4),
            Err(Error::InvalidField { .. })
        ));
    }

    #[test]
    fn rejects_bad_back_reference() {
        let mut data = vec![0x01];
        data.extend_from_slice(&0x0000u16.to_le_bytes());
        let input = compressed_chunk(&data);

        assert!(matches!(
            lznt1_decompress(&input, 4),
            Err(Error::InvalidField { .. })
        ));
    }
}
