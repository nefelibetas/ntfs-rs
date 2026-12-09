#[derive(Clone, Copy, Debug)]
pub struct NtfsVolumeData {
    pub volume_serial: u64,
    pub bytes_per_sector: u32,
    pub bytes_per_cluster: u32,
    pub bytes_per_file_record: u32,
    pub mft_valid_data_length: u64,
    pub mft_start_lcn: u64,
    pub mft2_start_lcn: u64,
    pub number_sectors: u64,
    pub total_clusters: u64,
    pub free_clusters: u64,
}
