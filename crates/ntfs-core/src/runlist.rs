use crate::error::{Error, Result};
use crate::util::slice;

/// 数据运行列表中的一段。
///
/// `vcn` 是这段在属性流中的起始虚拟簇号；`lcn` 为 `None` 表示稀疏段，
/// 读取时应返回零。`clusters` 是这段覆盖的簇数。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DataRun {
    pub vcn: u64,
    pub lcn: Option<u64>,
    pub clusters: u64,
}

/// 解析后的数据运行列表。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Runlist {
    runs: Vec<DataRun>,
}

impl Runlist {
    /// 解析属性里的 runlist 字节。
    ///
    /// `first_vcn` 来自非驻留属性的 `lowest_vcn`。普通文件从 0 开始；
    /// 属性列表中的扩展记录可能从更大的 VCN 开始。
    pub fn parse(bytes: &[u8], first_vcn: u64) -> Result<Self> {
        let mut runs = Vec::new();
        let mut offset = 0;
        let mut vcn = first_vcn;
        let mut lcn = 0i64;

        loop {
            let header = *bytes.get(offset).ok_or(Error::Truncated {
                context: "runlist",
                offset,
                needed: 1,
            })?;
            offset += 1;

            if header == 0 {
                break;
            }

            let length_size = (header & 0x0F) as usize;
            let offset_size = (header >> 4) as usize;

            if length_size == 0 || length_size > 8 || offset_size > 8 {
                return Err(Error::InvalidRunlist { offset: offset - 1 });
            }

            let length_bytes = slice(bytes, offset, length_size, "runlist")?;
            offset += length_size;

            let mut clusters = 0u64;
            for (index, byte) in length_bytes.iter().enumerate() {
                clusters |= (*byte as u64) << (8 * index);
            }

            if clusters == 0 {
                return Err(Error::InvalidRunlist {
                    offset: offset - length_size - 1,
                });
            }

            let run_lcn = if offset_size == 0 {
                None
            } else {
                let delta_bytes = slice(bytes, offset, offset_size, "runlist")?;
                offset += offset_size;

                let delta = read_signed(delta_bytes);
                lcn = lcn
                    .checked_add(delta)
                    .ok_or(Error::Overflow { context: "runlist lcn" })?;

                if lcn < 0 {
                    return Err(Error::InvalidRunlist {
                        offset: offset - offset_size,
                    });
                }

                Some(lcn as u64)
            };

            runs.push(DataRun {
                vcn,
                lcn: run_lcn,
                clusters,
            });

            vcn = vcn
                .checked_add(clusters)
                .ok_or(Error::Overflow { context: "runlist vcn" })?;
        }

        Ok(Self { runs })
    }

    pub fn runs(&self) -> &[DataRun] {
        &self.runs
    }

    /// 按 VCN 顺序合并多个分片。
    ///
    /// 每个分片来自一个非驻留属性扩展，分片的第一段 VCN 必须与前一分的
    /// 结束 VCN 连续；调用方负责按 `lowest_vcn` 排序。
    pub fn merge(extents: &[Runlist]) -> Result<Self> {
        let mut runs = Vec::new();
        let mut next_vcn = 0u64;

        for extent in extents {
            for run in &extent.runs {
                if run.vcn != next_vcn {
                    return Err(Error::InvalidRunlist { offset: 0 });
                }

                runs.push(*run);
                next_vcn = next_vcn
                    .checked_add(run.clusters)
                    .ok_or(Error::Overflow {
                        context: "runlist merge",
                    })?;
            }
        }

        Ok(Self { runs })
    }

    pub fn is_empty(&self) -> bool {
        self.runs.is_empty()
    }

    /// 查找覆盖指定 VCN 的运行段。
    pub fn find_run(&self, vcn: u64) -> Option<&DataRun> {
        self.runs
            .iter()
            .find(|run| vcn >= run.vcn && vcn - run.vcn < run.clusters)
    }
}

/// 读取带符号的小端整数，并根据字节数做符号扩展。
fn read_signed(bytes: &[u8]) -> i64 {
    let mut value = 0i64;

    for (index, byte) in bytes.iter().enumerate() {
        value |= (*byte as i64) << (8 * index);
    }

    let shift = 64 - bytes.len() * 8;
    (value << shift) >> shift
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_positive_negative_and_sparse_runs() {
        let bytes = [0x11, 0x02, 0x0A, 0x21, 0x03, 0xFE, 0xFF, 0x01, 0x04, 0x00];
        let runs = Runlist::parse(&bytes, 0).expect("runlist 应能解析");

        assert_eq!(
            runs.runs(),
            &[
                DataRun {
                    vcn: 0,
                    lcn: Some(10),
                    clusters: 2
                },
                DataRun {
                    vcn: 2,
                    lcn: Some(8),
                    clusters: 3
                },
                DataRun {
                    vcn: 5,
                    lcn: None,
                    clusters: 4
                },
            ]
        );

        assert_eq!(runs.find_run(1).and_then(|run| run.lcn), Some(10));
        assert_eq!(runs.find_run(4).and_then(|run| run.lcn), Some(8));
        assert_eq!(runs.find_run(5).and_then(|run| run.lcn), None);
        assert!(runs.find_run(9).is_none());
    }

    #[test]
    fn honors_first_vcn() {
        let bytes = [0x11, 0x01, 0x04, 0x00];
        let runs = Runlist::parse(&bytes, 7).expect("runlist 应能解析");

        assert_eq!(runs.runs()[0].vcn, 7);
    }

    #[test]
    fn rejects_zero_length_run() {
        let bytes = [0x11, 0x00, 0x04, 0x00];

        assert!(matches!(
            Runlist::parse(&bytes, 0),
            Err(Error::InvalidRunlist { .. })
        ));
    }

    #[test]
    fn rejects_missing_terminator() {
        let bytes = [0x11, 0x01, 0x04];

        assert!(matches!(
            Runlist::parse(&bytes, 0),
            Err(Error::Truncated { .. })
        ));
    }

    #[test]
    fn merges_contiguous_extents() {
        let first = Runlist::parse(&[0x11, 0x02, 0x0A, 0x00], 0).expect("第一段应能解析");
        let second = Runlist::parse(&[0x11, 0x03, 0x0B, 0x00], 2).expect("第二段应能解析");

        let merged = Runlist::merge(&[first, second]).expect("分段应能合并");

        assert_eq!(merged.runs().len(), 2);
        assert_eq!(merged.runs()[0].vcn, 0);
        assert_eq!(merged.runs()[1].vcn, 2);
        assert_eq!(merged.runs()[1].lcn, Some(11));
    }

    #[test]
    fn rejects_gap_between_extents() {
        let first = Runlist::parse(&[0x11, 0x02, 0x0A, 0x00], 0).expect("第一段应能解析");
        let second = Runlist::parse(&[0x11, 0x03, 0x0B, 0x00], 3).expect("第二段应能解析");

        assert!(matches!(
            Runlist::merge(&[first, second]),
            Err(Error::InvalidRunlist { .. })
        ));
    }
}
