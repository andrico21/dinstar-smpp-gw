//! Retention sweep helpers (§R8.7).
//!
//! Part of [dinstar-smpp-gw](https://github.com/andrico21/dinstar-smpp-gw).

use crate::store::SweepPolicy;

/// The default sweep policy (§R8.7).
#[must_use]
pub const fn default_sweep_policy() -> SweepPolicy {
    SweepPolicy {
        unknown_body_ttl_secs: 604_800_u64,
        metadata_ttl_secs: 604_800_u64,
        conversation_ttl_secs: 2_592_000_u64,
        dedup_ttl_secs: 600_u64,
        pending_dlr_ttl_secs: 3600_u64,
        quarantine_ttl_secs: 604_800_u64,
        rate_counter_ttl_days: 2_u32,
        history: Vec::new(),
    }
}
