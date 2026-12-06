pub mod acl;
pub mod bos;
pub mod budget;
pub mod bw;
mod checkpoint_codec;
mod checkpoint_delta;
pub mod dedup;
pub mod direct;
pub mod fencing;
pub mod fs;
pub mod gc;
pub mod hot;
pub mod kep;
pub mod model;
mod overlay_keys;
pub mod page_codec;
pub mod paged_inodes;
pub mod storage;
pub mod tree_cow;
pub(crate) mod checkpoint_segments;
use serde::{Deserialize, Serialize};

/// Errno used when a metadata operation hits one or more cold inode pages.
/// Retryable (`EAGAIN`) if observed by a transport layer, while cold-aware
/// callers inspect [`Error::is_page_fault`] and [`Error::fault_pages`].
pub const PAGE_FAULT_ERRNO: i32 = libc::EAGAIN;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Error {
    pub code: i32,
    pub message: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    fault_pages: Vec<(u64, String)>,
}
pub type Result<T> = std::result::Result<T, Error>;
impl Error {
    pub fn new(code: i32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            fault_pages: Vec::new(),
        }
    }

    pub fn page_fault(page_id: u64, digest: String) -> Self {
        Self {
            code: PAGE_FAULT_ERRNO,
            message: format!("cold inode page fault: page {page_id}"),
            fault_pages: vec![(page_id, digest)],
        }
    }

    pub fn page_fault_batch(pages: Vec<(u64, String)>) -> Self {
        debug_assert!(!pages.is_empty());
        let count = pages.len();
        Self {
            code: PAGE_FAULT_ERRNO,
            message: format!("cold inode page fault batch: {count} page(s)"),
            fault_pages: pages,
        }
    }

    pub fn is_page_fault(&self) -> bool {
        !self.fault_pages.is_empty()
    }

    pub fn fault_pages(&self) -> &[(u64, String)] {
        &self.fault_pages
    }
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} (errno {})", self.message, self.code)
    }
}
impl std::error::Error for Error {}
impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Self::new(e.raw_os_error().unwrap_or(libc::EIO), e.to_string())
    }
}
impl From<serde_json::Error> for Error {
    fn from(e: serde_json::Error) -> Self {
        Self::new(libc::EINVAL, e.to_string())
    }
}
pub fn now_ns() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
        .min(u64::MAX as u128) as u64
}
#[cfg(test)]
mod ckpt_bench;
#[cfg(test)]
mod cold_metadata_tests;
#[cfg(test)]
mod tests;
