//! Unified server write admission (UC-031 C11/C12, T10; D11-B admission v2).
//!
//! Capacity backpressure is never a data error: every rejection here maps to
//! `EBUSY` on the native channel and `HTTP 503 + Retry-After` on the HTTP
//! channel. Readers bypass this module entirely, so write pressure cannot
//! stall the read path.
//!
//! Admission v2 has three tiers from soft to hard (prd/backpressure-persist-
//! decoupling.md §3.B):
//! 1. the in-flight-persist byte gate (main gate), enforced in the core
//!    `Fs::admit_write` from the pending-bytes accounting;
//! 2. the two-stage dirty-age gate: `dirty_warn_ms` only logs and counts
//!    (never rejects), `dirty_reject_ms` rejects. The effective warn bound
//!    must sit strictly below the effective reject bound whenever the reject
//!    stage is configured (an equal-or-above pair would make the warn stage
//!    unobservable and is refused at startup). `dirty_age_ms` remains a
//!    compatibility alias for the reject stage, so pre-v2 configurations
//!    keep their rejection bound as long as it stays above the warn bound;
//! 3. the existing memory budget admission (`used_bytes <= memory_bytes`),
//!    untouched.
use dtfs_core::{fs::Fs, Error, Result};
use serde::Deserialize;
use std::{
    sync::Mutex,
    time::{Duration, Instant},
};

/// Warn-stage default: the historical core dirty-age gate (30 s) demoted to a
/// log/status-only bound.
pub const DEFAULT_DIRTY_WARN_MS: u64 = 30_000;
/// Reject-stage default: 120 s or four times the warn budget, whichever is
/// larger, capped at [`MAX_DIRTY_AGE_MS`] (the warn budget is the persist
/// budget the operator sized; the cap keeps the derivation inside the same
/// absolute bound the core validates).
pub const DEFAULT_DIRTY_REJECT_MS: u64 = 120_000;
/// Upper bound accepted from configuration; longer lags must be a bug.
pub const MAX_DIRTY_AGE_MS: u64 = 600_000;
pub const DEFAULT_RETRY_AFTER_SECS: u64 = 1;
pub const MAX_RETRY_AFTER_SECS: u64 = 60;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Compatibility alias for `dirty_reject_ms` (pre-v2 configurations).
    /// Setting only this is equivalent to configuring only the reject stage.
    #[serde(default)]
    pub dirty_age_ms: Option<u64>,
    /// Warn stage (default 30 s): logs + status counters only, never rejects.
    /// The effective value must sit strictly below the effective reject stage
    /// whenever the reject stage is configured; equal-or-above pairs are
    /// refused at startup (an unreachable warn stage is a configuration bug).
    #[serde(default)]
    pub dirty_warn_ms: Option<u64>,
    /// Reject stage (default 120 s or 4x the warn budget).
    #[serde(default)]
    pub dirty_reject_ms: Option<u64>,
    /// In-flight persist byte bound; `None` resolves to `memory_bytes / 4`.
    #[serde(default)]
    pub pending_bytes: Option<u64>,
    #[serde(default = "default_retry_after_secs")]
    pub retry_after_secs: u64,
}

fn default_retry_after_secs() -> u64 {
    DEFAULT_RETRY_AFTER_SECS
}

impl Default for Config {
    fn default() -> Self {
        Self {
            dirty_age_ms: None,
            dirty_warn_ms: None,
            dirty_reject_ms: None,
            pending_bytes: None,
            retry_after_secs: DEFAULT_RETRY_AFTER_SECS,
        }
    }
}

/// The admission v2 knobs after defaults and the compatibility alias are
/// resolved. Plumbed into `Limits` for the core gate and kept on the
/// controller for status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Resolved {
    pub dirty_warn_ms: u64,
    pub dirty_reject_ms: u64,
    pub pending_bytes: u64,
}

fn validate_age(name: &str, value: u64) -> Result<()> {
    if !(1..=MAX_DIRTY_AGE_MS).contains(&value) {
        return Err(Error::new(
            libc::EINVAL,
            format!("admission {name} must be 1..={MAX_DIRTY_AGE_MS}"),
        ));
    }
    Ok(())
}

impl Config {
    /// Resolve defaults and the `dirty_age_ms` compatibility alias against the
    /// configured memory budget. This is the only place that decides the
    /// effective admission bounds.
    pub fn resolve(&self, memory_bytes: u64) -> Result<Resolved> {
        if let Some(value) = self.dirty_age_ms {
            validate_age("dirty_age_ms", value)?;
        }
        if let Some(value) = self.dirty_warn_ms {
            validate_age("dirty_warn_ms", value)?;
        }
        if let Some(value) = self.dirty_reject_ms {
            validate_age("dirty_reject_ms", value)?;
        }
        // The alias and the real knob must not disagree; equal values are the
        // documented way to spell both.
        if let (Some(alias), Some(reject)) = (self.dirty_age_ms, self.dirty_reject_ms) {
            if alias != reject {
                return Err(Error::new(
                    libc::EINVAL,
                    "admission dirty_age_ms is a compatibility alias for dirty_reject_ms; set at most one or make them equal",
                ));
            }
        }
        let (dirty_warn_ms, warn_source) = match self.dirty_warn_ms {
            Some(value) => (value, "configured dirty_warn_ms"),
            None => (DEFAULT_DIRTY_WARN_MS, "default"),
        };
        // The derived reject default must respect the same absolute bound as
        // the explicitly configured knobs: `Limits::validate` enforces
        // 1..=MAX_DIRTY_AGE_MS on the resolved `admission_dirty_age_ms`, so a
        // documented warn value above MAX/4 (150 s) would otherwise derive a
        // reject stage outside the accepted range and abort startup with an
        // error naming a field the operator never set. Capping (instead of
        // refusing) keeps the whole documented warn range usable without an
        // explicit reject stage; 4x the warn budget simply never exceeds the
        // absolute lag bound.
        let derived_reject_ms = DEFAULT_DIRTY_REJECT_MS
            .max(dirty_warn_ms.saturating_mul(4))
            .min(MAX_DIRTY_AGE_MS);
        let (dirty_reject_ms, reject_source) = match (self.dirty_reject_ms, self.dirty_age_ms) {
            (Some(value), _) => (value, "configured dirty_reject_ms"),
            (None, Some(value)) => (value, "configured via the dirty_age_ms alias"),
            (None, None) => (
                derived_reject_ms,
                "derived default (4x warn, capped at MAX_DIRTY_AGE_MS)",
            ),
        };
        // Warn-stage observability: the warn tier only exists while it sits
        // strictly below the reject tier — at or above it the reject tier
        // fires first and every warn crossing is invisible. Whenever the
        // reject stage is pinned by configuration (including the historical
        // `dirty_age_ms` alias), refuse an effective warn bound that is not
        // strictly below it at startup instead of silently admitting an
        // unobservable warn stage; the error names both effective values and
        // where each came from. The derived default is self-consistent by
        // construction (>= warn, equality only at the documented 600 s cap)
        // and stays usable without an explicit reject stage.
        if (self.dirty_reject_ms.is_some() || self.dirty_age_ms.is_some())
            && dirty_warn_ms >= dirty_reject_ms
        {
            return Err(Error::new(
                libc::EINVAL,
                format!(
                    "admission effective dirty_warn_ms={dirty_warn_ms} ({warn_source}) must be \
                     strictly below effective dirty_reject_ms={dirty_reject_ms} ({reject_source}): \
                     the warn stage would never be observable; lower dirty_warn_ms or raise the \
                     reject stage"
                ),
            ));
        }
        let pending_bytes = match self.pending_bytes {
            Some(0) => {
                return Err(Error::new(
                    libc::EINVAL,
                    "admission pending_bytes must be positive (omit it for memory_bytes/4)",
                ));
            }
            Some(value) if value > memory_bytes => {
                return Err(Error::new(
                    libc::EINVAL,
                    "admission pending_bytes must fit the memory budget",
                ));
            }
            Some(value) => value,
            None => memory_bytes / 4,
        };
        if !(1..=MAX_RETRY_AFTER_SECS).contains(&self.retry_after_secs) {
            return Err(Error::new(
                libc::EINVAL,
                format!("admission retry_after_secs must be 1..={MAX_RETRY_AFTER_SECS}"),
            ));
        }
        Ok(Resolved {
            dirty_warn_ms,
            dirty_reject_ms,
            pending_bytes,
        })
    }
}

/// Admission verdict. `Busy` is transient backpressure, never a data error.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Admission {
    Admitted,
    Busy,
}

/// Dirty-age reject gate plus the core backstop, shared by every write entry
/// point. The warn stage is counted inside `Fs::admit_write` so raw and batch
/// write paths observe it too; the controller only rejects.
pub struct Controller {
    resolved: Resolved,
    retry_after_secs: u64,
    /// `(generation where the current dirty period began, instant)`.
    dirty: Mutex<Option<(u64, Instant)>>,
}

impl Controller {
    pub fn new(config: &Config, memory_bytes: u64) -> Result<Self> {
        let resolved = config.resolve(memory_bytes)?;
        Ok(Self {
            resolved,
            retry_after_secs: config.retry_after_secs,
            dirty: Mutex::new(None),
        })
    }

    pub fn resolved(&self) -> Resolved {
        self.resolved
    }

    pub fn retry_after_secs(&self) -> u64 {
        self.retry_after_secs
    }

    pub fn busy_error(&self) -> Error {
        Error::new(
            libc::EBUSY,
            "durability lag exceeded; new writes backpressured",
        )
    }

    /// Fold the core's dirty-age backstop (EAGAIN, historically 30 s) into the
    /// unified Busy verdict so native clients only ever observe EBUSY.
    pub fn check(&self, fs: &Fs) -> Admission {
        if fs.admit_write().is_err() {
            return Admission::Busy;
        }
        self.observe(
            fs.tree().generation,
            fs.durable_generation(),
            Instant::now(),
        )
    }

    /// Track the oldest generation that has not become durable yet.
    ///
    /// If the previously tracked dirtiness became durable, a new dirty period
    /// starts now; continuous un-checkpointed writes keep the original start.
    /// Only the reject stage rejects here — the warn stage is observational.
    pub fn observe(&self, generation: u64, durable: u64, now: Instant) -> Admission {
        let mut dirty = self
            .dirty
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if generation <= durable {
            *dirty = None;
            return Admission::Admitted;
        }
        let since = match *dirty {
            Some((start, since)) if start > durable => since,
            _ => {
                *dirty = Some((generation, now));
                now
            }
        };
        if now.saturating_duration_since(since) > Duration::from_millis(self.resolved.dirty_reject_ms)
        {
            Admission::Busy
        } else {
            Admission::Admitted
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIB: u64 = 1 << 30;

    fn controller(dirty_reject_ms: u64) -> Controller {
        Controller::new(
            &Config {
                dirty_age_ms: None,
                // The warn stage must stay strictly below the reject stage
                // (admission v2 validation); these tests only exercise the
                // reject bound.
                dirty_warn_ms: Some(100),
                dirty_reject_ms: Some(dirty_reject_ms),
                pending_bytes: None,
                retry_after_secs: 1,
            },
            GIB,
        )
        .unwrap()
    }

    #[test]
    fn config_defaults_resolve_the_admission_v2_bounds() {
        let config = Config::default();
        let resolved = config.resolve(8 * GIB).unwrap();
        assert_eq!(resolved.dirty_warn_ms, DEFAULT_DIRTY_WARN_MS);
        assert_eq!(resolved.dirty_reject_ms, DEFAULT_DIRTY_REJECT_MS);
        assert_eq!(resolved.pending_bytes, 2 * GIB);
        assert_eq!(config.retry_after_secs, DEFAULT_RETRY_AFTER_SECS);
        // The alias keeps pre-v2 configurations at their rejection bound as
        // long as that bound stays above the (default) warn stage.
        let legacy: Config = serde_json::from_value(
            serde_json::json!({"dirty_age_ms": 40_000, "retry_after_secs": 2}),
        )
        .unwrap();
        let resolved = legacy.resolve(8 * GIB).unwrap();
        assert_eq!(resolved.dirty_reject_ms, 40_000);
        assert_eq!(resolved.dirty_warn_ms, DEFAULT_DIRTY_WARN_MS);
        assert_eq!(legacy.retry_after_secs, 2);
        // An alias below the default warn bound would leave the warn stage
        // unobservable (the reject tier fires first); it is refused at
        // startup with both effective values and their sources named.
        let unobservable: Config =
            serde_json::from_value(serde_json::json!({"dirty_age_ms": 10_000})).unwrap();
        let error = unobservable.resolve(8 * GIB).unwrap_err();
        assert_eq!(error.code, libc::EINVAL);
        assert!(
            error.message.contains("dirty_warn_ms=30000 (default)"),
            "{}",
            error.message
        );
        assert!(
            error
                .message
                .contains("dirty_reject_ms=10000 (configured via the dirty_age_ms alias)"),
            "{}",
            error.message
        );
        // Defaults parse from an empty object and unknown fields are refused.
        let parsed: Config = serde_json::from_value(serde_json::json!({})).unwrap();
        assert_eq!(parsed.resolve(GIB).unwrap().dirty_reject_ms, DEFAULT_DIRTY_REJECT_MS);
        assert!(
            serde_json::from_value::<Config>(serde_json::json!({"dirty_age_ms": 1, "x": 2}))
                .is_err()
        );
    }

    #[test]
    fn config_ranges_alias_conflicts_and_pending_bounds_are_enforced() {
        for (field, value) in [
            ("dirty_age_ms", 0),
            ("dirty_age_ms", MAX_DIRTY_AGE_MS + 1),
            ("dirty_warn_ms", 0),
            ("dirty_warn_ms", MAX_DIRTY_AGE_MS + 1),
            ("dirty_reject_ms", 0),
            ("dirty_reject_ms", MAX_DIRTY_AGE_MS + 1),
        ] {
            let mut value_json = serde_json::json!({});
            value_json[field] = serde_json::json!(value);
            let config: Config = serde_json::from_value(value_json).unwrap();
            assert_eq!(
                config.resolve(GIB).unwrap_err().code,
                libc::EINVAL,
                "{field}={value}"
            );
        }
        for retry_after_secs in [0, MAX_RETRY_AFTER_SECS + 1] {
            let config = Config {
                dirty_age_ms: None,
                dirty_warn_ms: None,
                // A valid stage pair so the only rejection is retry_after.
                dirty_reject_ms: Some(40_000),
                pending_bytes: None,
                retry_after_secs,
            };
            assert_eq!(config.resolve(GIB).unwrap_err().code, libc::EINVAL);
        }
        // Alias and real knob must not disagree; equal values are fine.
        let conflicting: Config = serde_json::from_value(
            serde_json::json!({"dirty_age_ms": 10_000, "dirty_reject_ms": 20_000}),
        )
        .unwrap();
        assert_eq!(conflicting.resolve(GIB).unwrap_err().code, libc::EINVAL);
        let equal: Config = serde_json::from_value(
            serde_json::json!({"dirty_age_ms": 40_000, "dirty_reject_ms": 40_000}),
        )
        .unwrap();
        assert_eq!(equal.resolve(GIB).unwrap().dirty_reject_ms, 40_000);
        // Equal alias and reject values below the default warn bound are
        // refused as well: the pair itself is consistent, but the effective
        // warn stage could never be observed.
        let alias_below_warn: Config = serde_json::from_value(
            serde_json::json!({"dirty_age_ms": 20_000, "dirty_reject_ms": 20_000}),
        )
        .unwrap();
        assert_eq!(
            alias_below_warn.resolve(GIB).unwrap_err().code,
            libc::EINVAL
        );
        // An explicit warn stage above the reject stage is refused.
        let warn_above: Config = serde_json::from_value(
            serde_json::json!({"dirty_warn_ms": 60_000, "dirty_reject_ms": 30_000}),
        )
        .unwrap();
        assert_eq!(warn_above.resolve(GIB).unwrap_err().code, libc::EINVAL);
        // warn == reject is equally unobservable and refused.
        let warn_equal: Config = serde_json::from_value(
            serde_json::json!({"dirty_warn_ms": 60_000, "dirty_reject_ms": 60_000}),
        )
        .unwrap();
        assert_eq!(warn_equal.resolve(GIB).unwrap_err().code, libc::EINVAL);
        // A configured reject stage below the default warn bound is refused
        // even though dirty_warn_ms was never set: the warn tier would never
        // fire before the reject tier.
        let reject_below_default_warn: Config =
            serde_json::from_value(serde_json::json!({"dirty_reject_ms": 10_000})).unwrap();
        let error = reject_below_default_warn.resolve(GIB).unwrap_err();
        assert_eq!(error.code, libc::EINVAL);
        assert!(
            error.message.contains("dirty_warn_ms=30000 (default)"),
            "{}",
            error.message
        );
        assert!(
            error
                .message
                .contains("dirty_reject_ms=10000 (configured dirty_reject_ms)"),
            "{}",
            error.message
        );
        // Explicit knobs win; a missing reject follows 4x the warn budget.
        let explicit: Config = serde_json::from_value(
            serde_json::json!({"dirty_warn_ms": 40_000, "pending_bytes": 1024}),
        )
        .unwrap();
        let resolved = explicit.resolve(GIB).unwrap();
        assert_eq!(resolved.dirty_warn_ms, 40_000);
        assert_eq!(resolved.dirty_reject_ms, 160_000);
        assert_eq!(resolved.pending_bytes, 1024);
        // The tier-1 bound cannot exceed the memory budget, and an explicit
        // zero is a configuration error rather than "auto".
        for value in [0, GIB + 1] {
            let config: Config =
                serde_json::from_value(serde_json::json!({"pending_bytes": value})).unwrap();
            assert_eq!(config.resolve(GIB).unwrap_err().code, libc::EINVAL);
        }
    }

    #[test]
    fn derived_reject_default_caps_at_max_dirty_age_instead_of_failing_startup() {
        // `dirty_warn_ms` is documented as accepted 1..=600000. The pre-fix
        // derivation max(120000, 4x warn) exceeded the 600000 absolute bound
        // for warn above 150000, and `main.rs` then plumbed that value into
        // `Limits::admission_dirty_age_ms`, where `Limits::validate` aborts
        // startup with an error naming a field the operator never set.
        for (warn_ms, expected_reject_ms) in [
            (DEFAULT_DIRTY_WARN_MS, DEFAULT_DIRTY_REJECT_MS),
            (50_000, 200_000),
            (MAX_DIRTY_AGE_MS / 4, MAX_DIRTY_AGE_MS),
            (MAX_DIRTY_AGE_MS / 4 + 1, MAX_DIRTY_AGE_MS),
            (200_000, MAX_DIRTY_AGE_MS),
            (MAX_DIRTY_AGE_MS, MAX_DIRTY_AGE_MS),
        ] {
            let config: Config = serde_json::from_value(serde_json::json!({
                "dirty_warn_ms": warn_ms,
            }))
            .unwrap();
            let resolved = config
                .resolve(GIB)
                .unwrap_or_else(|err| panic!("dirty_warn_ms={warn_ms} must resolve: {err:?}"));
            assert_eq!(resolved.dirty_warn_ms, warn_ms);
            assert_eq!(
                resolved.dirty_reject_ms, expected_reject_ms,
                "dirty_warn_ms={warn_ms}"
            );
            assert!(resolved.dirty_warn_ms <= resolved.dirty_reject_ms);
            // Exactly what `main.rs` plumbs into the core limits must pass
            // the startup validation.
            let mut limits = dtfs_core::model::Limits::default();
            limits.admission_dirty_warn_ms = resolved.dirty_warn_ms;
            limits.admission_dirty_age_ms = resolved.dirty_reject_ms;
            limits.validate().unwrap_or_else(|err| {
                panic!("dirty_warn_ms={warn_ms} resolved into limits refused at startup: {err:?}")
            });
        }
        // An explicit reject stage above the warn stage still wins over the
        // derived (and capped) default.
        let explicit: Config = serde_json::from_value(serde_json::json!({
            "dirty_warn_ms": 200_000,
            "dirty_reject_ms": 500_000,
        }))
        .unwrap();
        assert_eq!(explicit.resolve(GIB).unwrap().dirty_reject_ms, 500_000);
        // With both stages pinned by configuration, warn == reject is refused
        // (unobservable warn stage). The derived-cap equality above only
        // survives because the reject stage was derived, not configured.
        let warn_equal: Config = serde_json::from_value(serde_json::json!({
            "dirty_warn_ms": MAX_DIRTY_AGE_MS,
            "dirty_reject_ms": MAX_DIRTY_AGE_MS,
        }))
        .unwrap();
        assert_eq!(warn_equal.resolve(GIB).unwrap_err().code, libc::EINVAL);
        let warn_above: Config = serde_json::from_value(serde_json::json!({
            "dirty_warn_ms": MAX_DIRTY_AGE_MS,
            "dirty_reject_ms": MAX_DIRTY_AGE_MS - 1,
        }))
        .unwrap();
        assert_eq!(warn_above.resolve(GIB).unwrap_err().code, libc::EINVAL);
    }

    #[test]
    fn clean_generation_never_busies_and_resets_the_window() {
        let controller = controller(1_000);
        let start = Instant::now();
        assert_eq!(controller.observe(4, 4, start), Admission::Admitted);
        assert_eq!(
            controller.observe(4, 4, start + Duration::from_secs(60)),
            Admission::Admitted
        );
    }

    #[test]
    fn dirty_age_reject_stage_triggers_busy_and_recovers_after_durable() {
        let controller = controller(1_000);
        let start = Instant::now();
        assert_eq!(controller.observe(5, 4, start), Admission::Admitted);
        // Continuous writes keep the original dirty window.
        assert_eq!(
            controller.observe(6, 4, start + Duration::from_millis(500)),
            Admission::Admitted
        );
        // Exactly at the bound is not yet a rejection (strictly greater).
        assert_eq!(
            controller.observe(7, 4, start + Duration::from_millis(1_000)),
            Admission::Admitted
        );
        assert_eq!(
            controller.observe(7, 4, start + Duration::from_millis(1_001)),
            Admission::Busy
        );
        // A checkpoint covering the tracked generation opens a fresh window.
        assert_eq!(
            controller.observe(8, 7, start + Duration::from_millis(1_002)),
            Admission::Admitted
        );
        assert_eq!(
            controller.observe(9, 7, start + Duration::from_millis(1_500)),
            Admission::Admitted
        );
        assert_eq!(
            controller.observe(10, 7, start + Duration::from_millis(2_003)),
            Admission::Busy
        );
    }

    #[test]
    fn busy_maps_to_ebusy_and_admitted_to_ok() {
        let controller = controller(1_000);
        assert_ne!(Admission::Admitted, Admission::Busy);
        let error = controller.busy_error();
        assert_eq!(error.code, libc::EBUSY);
        assert_eq!(controller.retry_after_secs(), 1);
        assert_eq!(controller.resolved().pending_bytes, GIB / 4);
    }
}
