//! Encrypted redb store: AEAD envelopes, blind indexes, typed repositories,
//! retention primitives and the single-writer actor (§R8).
//!
//! Part of [dinstar-smpp-gw](https://github.com/andrico21/dinstar-smpp-gw).

#![cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        reason = "public API: unused inside the unit-test harness"
    )
)]
#![expect(clippy::pub_use, reason = "public facade")]
#![expect(
    clippy::multiple_crate_versions,
    reason = "postcard's optional embedded-io 0.4/0.6 pair is forced by the §R2 dependency set (OR-27)"
)]
#![expect(
    clippy::missing_inline_in_public_items,
    reason = "the store is I/O-bound; inlining public items adds nothing"
)]
#![expect(
    clippy::absolute_paths,
    reason = "qualified paths keep the crate-root module layout readable"
)]
#![expect(
    clippy::missing_errors_doc,
    reason = "private helpers propagate StoreError with ?; the section adds nothing"
)]
#![expect(
    clippy::unreachable,
    reason = "infallible conversions (fixed-size arrays, known lengths) panic-free by construction"
)]
#![expect(
    clippy::exhaustive_structs,
    reason = "persisted records are closed sets: a new field changes the postcard layout"
)]
#![expect(
    clippy::unused_self,
    reason = "writer commands keep &self for a uniform actor surface"
)]
#![expect(
    clippy::exhaustive_enums,
    reason = "persisted enums are closed sets: a new variant changes the postcard layout"
)]
#![expect(
    clippy::arithmetic_side_effects,
    reason = "length arithmetic on bounded inputs; saturating forms used where it matters"
)]
#![expect(
    clippy::shadow_reuse,
    reason = "re-reads of a table row reuse the previous binding name"
)]
#![expect(
    clippy::shadow_unrelated,
    reason = "per-table locals reuse short names inside one transaction"
)]
#![expect(
    clippy::missing_const_for_fn,
    reason = "const promotion is not required for the public surface"
)]
#![expect(
    clippy::map_unwrap_or,
    reason = "map-unwrap-or reads clearer than map_or for guard extraction"
)]
#![expect(
    clippy::let_underscore_untyped,
    reason = "typed discards on non-Result calls are the established style"
)]
#![expect(
    clippy::doc_markdown,
    reason = "prose mentions of table names stay unbackticked"
)]
#![expect(
    clippy::significant_drop_tightening,
    reason = "table guards are dropped at the end of the transaction block"
)]
#![expect(
    clippy::redundant_closure_for_method_calls,
    reason = "closures keep the poison-recovery shape uniform"
)]
#![expect(
    clippy::too_many_lines,
    reason = "the retention sweep is one linear pass per class"
)]
#![expect(
    clippy::too_many_arguments,
    reason = "writer commands carry their full parameter set"
)]
#![expect(
    clippy::struct_field_names,
    reason = "the sweep report counts one class per field"
)]
#![expect(
    clippy::needless_pass_by_value,
    reason = "owned command payloads move into the transaction"
)]
#![expect(
    clippy::needless_borrow,
    reason = "explicit borrows document the slice conversion"
)]
#![expect(
    clippy::map_err_ignore,
    reason = "the lock error is replaced by the into_inner recovery"
)]
#![expect(
    clippy::indexing_slicing,
    reason = "fixed-layout slicing with checked bounds"
)]

extern crate alloc;

mod envelope;
mod error;
mod facade;
mod keyring;
mod pdu_decode;
mod records;
mod store;
mod sweep;
mod tables;
mod writer;

pub use facade::*;
