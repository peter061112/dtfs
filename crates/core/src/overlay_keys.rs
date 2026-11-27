//! Tagged page keys share the inode's ordered map with legacy group indexes.
use crate::model::CHUNK;
use std::ops::RangeInclusive;

pub(crate) const PAGE_BYTES: usize = 4096;
pub(crate) const GROUP_BYTES: usize = 4 * PAGE_BYTES;
// The largest representable legacy group index uses fewer than 63 bits.
pub(crate) const PAGE_TAG: u64 = 1 << 63;

pub(crate) const fn is_page(key: u64) -> bool {
    key & PAGE_TAG != 0
}

pub(crate) fn page_key(absolute_offset: u64) -> u64 {
    PAGE_TAG | (absolute_offset / PAGE_BYTES as u64)
}

/// Return tagged pages intersecting a validated nonempty range in one extent.
pub(crate) fn page_range(extent_index: u64, inside: usize, len: usize) -> RangeInclusive<u64> {
    debug_assert!(inside < CHUNK && len > 0 && len <= CHUNK - inside);
    let start = extent_index * CHUNK as u64 + inside as u64;
    page_key(start)..=page_key(start + (len - 1) as u64)
}

/// Decode a page key from recovered metadata, checking the byte offset bound.
pub(crate) fn page_start(key: u64) -> Option<u64> {
    if !is_page(key) {
        return None;
    }
    (key & !PAGE_TAG).checked_mul(PAGE_BYTES as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_keys_are_distinct_from_legacy_groups_and_check_offset_overflow() {
        let last_group = u64::MAX / GROUP_BYTES as u64;
        assert!(!is_page(last_group));
        assert_eq!(page_start(last_group), None);
        assert_eq!(page_key(0), PAGE_TAG);
        assert_eq!(page_key((PAGE_BYTES - 1) as u64), PAGE_TAG);
        assert_eq!(page_start(PAGE_TAG + 1), Some(PAGE_BYTES as u64));
        let last_page = page_key(u64::MAX);
        assert!(is_page(last_page));
        assert_eq!(
            page_start(last_page),
            Some(u64::MAX - (PAGE_BYTES - 1) as u64)
        );
        assert_eq!(page_start(last_page + 1), None);
        assert_eq!(page_start(u64::MAX), None);
    }

    #[test]
    fn extent_ranges_include_only_intersected_pages() {
        let base = (3 * CHUNK) as u64;
        let next = base + PAGE_BYTES as u64;
        assert_eq!(
            page_range(3, PAGE_BYTES - 1, 2),
            page_key(base)..=page_key(next)
        );
        assert_eq!(
            page_range(3, PAGE_BYTES, PAGE_BYTES),
            page_key(next)..=page_key(next)
        );
        let last = page_key(u64::MAX);
        assert_eq!(
            page_range(u64::MAX / CHUNK as u64, CHUNK - 1, 1),
            last..=last
        );
    }
}
