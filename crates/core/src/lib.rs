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
pub mod storage;
pub mod tree_cow;
pub(crate) mod checkpoint_segments;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Error {
    pub code: i32,
    pub message: String,
}
pub type Result<T> = std::result::Result<T, Error>;
impl Error {
    pub fn new(code: i32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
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
mod tests;
