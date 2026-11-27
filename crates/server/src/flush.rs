//! fsync barrier modes (UC-031 C1).
//!
//! Default `fsync=durable`: the barrier only returns after the checkpoint that
//! covers the requested generation is published. `fsync=memory` is an explicit
//! tmpfs-style option that returns once the server holds the data in memory;
//! it must never become the default.
use super::State;
use dtfs_core::{Error, Result};

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum FsyncMode {
    Durable,
    Memory,
}

impl Default for FsyncMode {
    fn default() -> Self {
        Self::Durable
    }
}

impl FsyncMode {
    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "durable" => Ok(Self::Durable),
            "memory" => Ok(Self::Memory),
            _ => Err(Error::new(
                libc::EINVAL,
                "fsync mode must be \"durable\" or \"memory\"",
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Durable => "durable",
            Self::Memory => "memory",
        }
    }
}

/// Fsync barrier for one generation. Memory mode acknowledges server memory
/// only; the default durable mode waits for the checkpoint publication.
pub fn fsync(state: &State, target: Option<u64>, mode: FsyncMode) -> Result<()> {
    match mode {
        // A05 P1: a durable barrier may wait out a transport-class checkpoint
        // retry gate (bounded) so a thawed backend publishes on this fsync
        // instead of failing on the last freeze-round error.
        FsyncMode::Durable => super::flush_barrier(state, target),
        FsyncMode::Memory => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mode_parsing_is_strict_and_defaults_to_durable() {
        assert_eq!(FsyncMode::default(), FsyncMode::Durable);
        assert_eq!(FsyncMode::parse("durable").unwrap(), FsyncMode::Durable);
        assert_eq!(FsyncMode::parse("memory").unwrap(), FsyncMode::Memory);
        for bad in ["", "Durable", "MEMORY", "none", "0"] {
            assert_eq!(FsyncMode::parse(bad).unwrap_err().code, libc::EINVAL);
        }
        assert_eq!(FsyncMode::Durable.as_str(), "durable");
        assert_eq!(FsyncMode::Memory.as_str(), "memory");
    }
}
