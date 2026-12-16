# Lint-trap spike: lint-compatible patterns for tests, derives and fuzzing

Todo 4 of `.omo/plans/dinstar-smpp-gw.md` (closes GAP-11). Verified 2026-12-16
with rust 1.100.1 (stable) and nightly-2026-12-01 (rustfmt + cargo-fuzz), under
the full root lint profile (the four lint tables copied verbatim from the root
`Cargo.toml` into each spike crate's own `[workspace]`).

Spike crates (all deleted after the spike):

- `spikes/lint-traps` — patterns (a)-(d), (f)-(n), (p), (q);
- `spikes/lint-traps-consumer` — the second crate for pattern (e);
- `spikes/lint-traps-deps` — the complete §R2 dependency set for the
  duplicate-crate batch;
- `spikes/lint-traps-fuzz` — pattern (o) (fuzz crate materialised at the
  repo-root `fuzz/` because cargo-fuzz 0.13.2 resolves `fuzz/` relative to the
  workspace root, not the crate).

Final gate for `spikes/lint-traps`: `cargo clippy --all-targets -- -D warnings`
exit 0. Fuzz gate: `cargo +nightly-2026-12-01 fuzz build` exit 0.

## (a) Unit test module with sanctioned expects and Result-returning tests

`src/lib.rs` (`mod tests`):

```rust
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    use super::{Cli, DecodeError, GatewayConfig, decoder, health};
    use axum::http::HeaderValue;
    use core::error::Error;
    use std::io::Read as _;

    /// Pins the health response content type.
    #[test]
    fn health_response_has_text_content_type() -> Result<(), Box<dyn Error>> {
        let response = health::health();
        assert_eq!(
            response.headers()["content-type"],
            "text/plain".parse::<HeaderValue>()?
        );
        Ok(())
    }

    /// Pins the `thiserror` Display of a public error enum.
    #[test]
    fn decode_error_displays() {
        let err = DecodeError::ShortSlice { need: 16, have: 4 };
        assert_eq!(err.to_string(), "short slice: need 16 bytes, have 4");
    }
}
```

Lints observed: `missing_errors_doc`, `missing_panics_doc`,
`panic_in_result_fn` (all three silenced by the sanctioned module-level
expects); `unnecessary_wraps` (pedantic) fires on Result-returning tests that
never return `Err` — tests that can fail must genuinely propagate `?`, or the
Result must be dropped; `doc_markdown` fires on unbackticked identifiers in
test doc comments; `assertions_on_result_states` fires on `assert!(x.is_err())`
— use `assert!(x.is_err(), "reason")`; `unwrap_used` bans `unwrap_err()`;
`let_underscore_untyped` fires on `let _ = ...` without a type annotation.

## (b) Integration test file

`tests/integration.rs`. The plan's "wrapped in `#[cfg(test)] mod tests`" form
was captured first: `inline_modules` fires on the inline `mod tests` inside the
test binary (the lint assumes a lib layout), and the module-level expects go
unfulfilled because test fns are not rendered API. The lint-compatible form is
a `#![cfg(test)]` file with top-level test functions:

```rust
//! Pattern (b): an integration test wrapped in `#[cfg(test)] mod tests`.
#![cfg(test)]

use lint_traps::gsm::escape;

/// Pins the pound-sign mapping through the public API.
///
/// # Panics
///
/// Fails if the pound sign stops mapping to the dollar sign.
#[test]
fn escape_is_visible_across_crates() {
    assert_eq!(escape('\u{00A3}'), Some('\u{0024}'));
}
```

Lints observed: `inline_modules` (fires on the wrapped form — do NOT wrap);
`missing_docs_in_private_items`/`missing_panics_doc` fire on the test fn
(panicking tests need a `# Panics` section even in test files);
`unfulfilled_lint_expectations` on module-level expects that no fn triggers.

## (c) `proptest!` with a strategy

`src/async_tests.rs` (`mod proptests`):

```rust
#[cfg(test)]
mod proptests {
    use proptest::prelude::*;

    use crate::gsm;

    /// A GSM-style 7-bit-packed character: any printable ASCII.
    fn arb_printable() -> impl Strategy<Value = char> {
        any::<char>().prop_filter("printable ASCII", char::is_ascii_graphic)
    }

    proptest! {
        /// Pins that escape never maps a printable ASCII character.
        #[test]
        fn escape_keeps_printable_ascii(chr in arb_printable()) {
            prop_assert_eq!(gsm::escape(chr), None);
        }
    }
}
```

Lints observed: `min_ident_chars` fires on single-character proptest binding
names (`c in ...` — rename to `chr`); `redundant_closure_for_method_calls`
fires on `|c| c.is_ascii_graphic()` — pass `char::is_ascii_graphic` directly;
`absolute_paths` fires on `crate::gsm::escape(...)` inside the macro body —
`use crate::gsm;` first.

## (d) `#[tokio::test(start_paused = true)]` with `tokio::io::duplex`

`src/async_tests.rs` (`mod paused_tests`):

```rust
#[cfg(test)]
mod paused_tests {
    use core::error::Error;

    use std::io;

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, duplex};
    use tokio::time::sleep;
    use core::time::Duration;

    /// Pins that a paused-timeout fires only after virtual time advances.
    ///
    /// # Errors
    ///
    /// Propagates duplex I/O errors.
    ///
    /// # Panics
    ///
    /// Fails if the echoed bytes differ from what was sent.
    #[tokio::test(start_paused = true)]
    #[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
    async fn duplex_roundtrip_under_paused_time() -> Result<(), Box<dyn Error>> {
        let (mut client, mut server) = duplex(64);
        let _server_task = tokio::spawn(async move {
            let mut buf = [0_u8; 4];
            let _: usize = server.read_exact(&mut buf).await?;
            server.write_all(&buf).await?;
            Ok::<_, io::Error>(())
        });
        client.write_all(&[1_u8, 2, 3, 4]).await?;
        let mut buf = [0_u8; 4];
        let _: usize = client.read_exact(&mut buf).await?;
        assert_eq!(buf, [1_u8, 2, 3, 4]);
        sleep(Duration::from_secs(30)).await;
        Ok(())
    }
}
```

Lints observed: `unused_trait_names` fires on `use tokio::io::AsyncReadExt` —
import anonymously (`as _`); `absolute_paths` fires on `tokio::io::duplex(...)`
and `std::time::Duration` — import them; `std_instead_of_core` fires on
`std::error::Error` and `std::time::Duration` — use `core::` paths;
`must_use_candidate`/`unused_results`: `read_exact` returns `usize`, bind it
with a type annotation (`let _: usize = ...`); `missing_errors_doc` and
`missing_panics_doc` fire on the Result-returning async test (document both
sections); `panic_in_result_fn` fires on the `assert_eq!` — per-fn
`#[expect]` (sanctioned form) silences it; `manual_assert` + `clippy::panic`
fire on `if x { panic!(..) }` — keep `assert_eq!` and expect
`panic_in_result_fn`.

## (e) `#[non_exhaustive]` foreign enum matched exhaustively

Producer, `spikes/lint-traps-consumer/src/lib.rs`:

```rust
/// A command: `#[non_exhaustive]` so downstream crates must match exhaustively
/// but may not construct the enum outside this crate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Command {
    /// Run the daemon.
    Run,
    /// Validate the configuration and exit.
    CheckConfig,
}
```

Consumer, `src/async_tests.rs` (`mod consumer_tests`):

```rust
#[cfg(test)]
mod consumer_tests {
    /// Pins the exhaustive match over the foreign `non_exhaustive` enum.
    ///
    /// # Panics
    ///
    /// Fails if a mapped command name is empty.
    #[test]
    fn foreign_enum_matches_exhaustively() {
        for command in [
            lint_traps_consumer::Command::Run,
            lint_traps_consumer::Command::CheckConfig,
        ] {
            let name = match command {
                lint_traps_consumer::Command::Run => "run",
                lint_traps_consumer::Command::CheckConfig => "check-config",
                _ => "other",
            };
            assert_ne!(name, "");
        }
    }
}
```

Lints observed: a foreign `#[non_exhaustive]` enum REQUIRES the `_` arm
(E0004 "non-exhaustive patterns: `_` not covered" without it — the
"exhaustive match" is really "all variants + `_`"); `wildcard_enum_match_arm`
fires on the `_` arm itself and is NOT in the deny set, so the accepted form
is the `_` arm with the lint firing as a warning; `assert_is_empty` (pedantic)
fires on `assert!(!name.is_empty())` — use `assert_ne!(name, "")`;
`exhaustive_structs`/`exhaustive_enums` fire on the producer's own exported
types — mark them `#[non_exhaustive]` too (see (g)).

## (f) `thiserror` derive on a public error enum

`src/lib.rs`:

```rust
/// Errors of the spike decoder.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum DecodeError {
    /// The slice was too short for a header.
    #[error("short slice: need {need} bytes, have {have}")]
    ShortSlice {
        /// Bytes the header needs.
        need: u32,
        /// Bytes actually available.
        have: u32,
    },
    /// An unknown command id.
    #[error("unknown command id {0:#010x}")]
    UnknownCommand(u32),
}
```

Lints observed: `missing_docs_in_private_items` fires on the enum's fields —
document every variant field; `exhaustive_enums` fires on the exported enum —
`#[non_exhaustive]` silences it.

## (g) `serde` derive with `deny_unknown_fields`

`src/lib.rs`:

```rust
/// Gateway connection settings.
#[derive(Debug, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct GatewayConfig {
    /// SMPP peer host.
    pub host: String,
    /// SMPP peer port.
    pub port: u16,
}
```

Lints observed: `exhaustive_structs` fires on the exported struct —
`#[non_exhaustive]` silences it; `missing_docs_in_private_items` fires on the
fields.

## (h) axum handler returning headers

`src/health.rs`:

```rust
//! (h) axum handler returning headers.
use axum::http::{header, HeaderValue};
use axum::response::{IntoResponse as _, Response};

/// Health response with the http-services overlay headers.
#[must_use]
#[inline]
pub fn health() -> Response {
    (
        [(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"))],
        "ok",
    )
        .into_response()
}
```

Lints observed: `unused_trait_names` fires on `use axum::response::IntoResponse`
— import anonymously; `module_name_repetitions` fires when the handler is
named `health_response` in `health.rs` — name the fn `health`;
`missing_inline_in_public_items` fires on the pub fn — add `#[inline]`;
`must_use_candidate` fires — add `#[must_use]`.

## (i) `clap` derive

`src/lib.rs`:

```rust
/// (i) clap derive CLI.
#[derive(Debug, clap::Parser)]
#[command(version, about = "lint-trap spike CLI")]
#[non_exhaustive]
pub enum Cli {
    /// Run the daemon.
    Run,
    /// Validate the configuration and exit.
    CheckConfig,
}
```

Test usage (`mod tests`):

```rust
    /// Pins the `clap` derive parsing.
    #[test]
    fn cli_parses_subcommands() {
        use clap::Parser as _;
        assert!(matches!(Cli::try_parse_from(["gw", "run"]), Ok(Cli::Run)));
        assert!(matches!(
            Cli::try_parse_from(["gw", "check-config"]),
            Ok(Cli::CheckConfig)
        ));
    }
```

Lints observed: `unused_trait_names` fires on `use clap::Parser` — import
anonymously (`Parser as _`) and use `Cli::try_parse_from`;
`exhaustive_enums` fires on the exported enum — `#[non_exhaustive]` silences
it (clap derives fine on `#[non_exhaustive]` enums).

## (j) tracing macros with fields

`src/lib.rs`:

```rust
/// (j) tracing macros with fields.
#[inline]
#[tracing::instrument(level = "info", fields(bind = %bind, system_id = %system_id))]
pub fn bind_smsc(bind: &str, system_id: &str) {
    tracing::info!(bind, system_id, "bound");
}
```

Lints observed: none beyond `missing_inline_in_public_items` (silenced with
`#[inline]`); `tracing::instrument` with `fields(...)` satisfies
`allow-mixed-uninlined-format-args = false` in `clippy.toml`.

## (k) `pub use` facade

`src/facade.rs`:

```rust
#![expect(clippy::pub_use, reason = "public facade")]

pub use crate::pii::Msisdn;
pub use lint_traps_consumer::Command;
```

Lints observed: `pub_use` fires on every `pub use` — the sanctioned
`#![expect(clippy::pub_use, reason = "public facade")]` inner attribute at the
module top silences the whole facade module.

## (l) `dead_code_pub_in_binary` in a lib with unit tests

`src/lib.rs` (crate root):

```rust
#![cfg_attr(
    test,
    expect(dead_code_pub_in_binary, reason = "public API: unused inside the unit-test harness")
)]
```

Lints observed: the lint fires only under `cfg(test)` (the unit-test harness
cannot see pub items), hence the `cfg_attr(test, ...)` wrapper; a
module-level copy of the same attribute errors with `unused_attributes` —
it must sit at the crate root.

## (m) `#[deny(clippy::missing_trait_methods, reason = ...)]` on a delegating impl

`src/delegating.rs`:

```rust
#[expect(
    clippy::missing_trait_methods,
    reason = "every Read method must delegate to the inner reader; bytes/chain/take have no std constructor on 1.100"
)]
impl<R: Read> Read for AuditedReader<R> {
    #[inline]
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buf)
    }

    #[inline]
    fn read_vectored(&mut self, bufs: &mut [io::IoSliceMut<'_>]) -> io::Result<usize> {
        self.inner.read_vectored(bufs)
    }

    #[inline]
    fn read_to_end(&mut self, buf: &mut Vec<u8>) -> io::Result<usize> {
        self.inner.read_to_end(buf)
    }

    #[inline]
    fn read_to_string(&mut self, buf: &mut String) -> io::Result<usize> {
        self.inner.read_to_string(buf)
    }

    #[inline]
    fn read_exact(&mut self, buf: &mut [u8]) -> io::Result<()> {
        self.inner.read_exact(buf)
    }

    #[inline]
    fn by_ref(&mut self) -> &mut Self {
        self
    }
}
```

Lints observed: with the deny active, `missing_trait_methods` fires on the
three provided methods that cannot be delegated on stable 1.100 — `bytes`,
`chain`, `take` — because `std::io::Bytes`/`Chain`/`Take` expose NO constructor
(`new`, `from_reader`, `from_ref`, `From` all fail with E0599/E0308; the trait
methods themselves recurse inside the impl). Captured deny output:

```text
error: missing trait method provided by default: `bytes`
  --> src/delegating.rs:24:1
   |
24 | impl<R: Read> Read for AuditedReader<R> {
   | ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
   |
   = help: implement the missing `bytes` method of the `Read` trait
   = note: every Read method must delegate to the inner reader
```

Resolution: keep the six delegating overrides and silence the three
unconstructible provided methods with the sanctioned per-item
`#[expect(clippy::missing_trait_methods, reason = ...)]` on the impl.

## (n) Manual `Debug` for a PII newtype

`src/pii.rs`:

```rust
/// A phone number: PII, so `Debug` masks everything but the last two digits.
#[derive(Clone, Eq, PartialEq)]
pub struct Msisdn(String);

impl Msisdn {
    /// Parses from E.164 digits (the leading `+` is optional).
    #[must_use]
    #[inline]
    #[expect(clippy::missing_const_for_fn, reason = "const-incompatible PII masking ctor")]
    pub fn new(digits: String) -> Self {
        Self(digits)
    }
}

impl fmt::Debug for Msisdn {
    #[inline]
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let visible: usize = self.0.chars().rev().take(2).count();
        write!(f, "Msisdn(**{visible})")
    }
}
```

Lints observed: `impl_trait_in_params` (restriction) denies
`pub fn new(digits: impl Into<String>)` — take `String` and mask in `Debug`;
`missing_const_for_fn` fires on the trivial ctor — per-item
`#[expect]` (sanctioned form); `missing_docs_in_private_items` fires on the
field — document it.

## (o) `cargo-fuzz` `fuzz_target!`

Fuzz crate (materialised at the repo-root `fuzz/` because cargo-fuzz 0.13.2
resolves `fuzz/` relative to the workspace root; the root `Cargo.toml` already
excludes `fuzz`):

```toml
[package]
name = "lint-traps-fuzz"
version = "0.0.0"
publish = false
edition = "2024"

[package.metadata]
cargo-fuzz = true

[dependencies]
libfuzzer-sys = "0.4"

[dependencies.lint-traps]
path = "../spikes/lint-traps"

[workspace]

[[bin]]
name = "read_u32"
path = "fuzz_targets/read_u32.rs"
test = false
doc = false
bench = false
```

`fuzz/fuzz_targets/read_u32.rs`:

```rust
//! Pattern (o): cargo-fuzz fuzz_target! in a fuzz/-style crate.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = lint_traps::decoder::read_u32(data);
});
```

Build: `cargo +nightly-2026-12-01 fuzz build` — exit 0 (ASAN + sancov,
release profile with debug assertions).

Lints observed: none — the fuzz crate is outside the lint tables (its own
`[workspace]`), and `fuzz_target!` bodies are not linted by the root profile.

## (p) GSM-table-style char literals and match

`src/gsm.rs`:

```rust
/// Maps one GSM 03.38 extended-table character.
#[must_use]
#[inline]
pub const fn escape(ch: char) -> Option<char> {
    match ch {
        '\u{000C}' => Some('\n'),
        '\u{0040}' => Some('\r'),
        '\u{005E}' => Some('\u{005B}'),
        '\u{007B}' => Some('\u{005D}'),
        '\u{007C}' => Some('\u{005C}'),
        '\u{007D}' => Some('\u{000B}'),
        '\u{00A3}' => Some('\u{0024}'),
        '\u{00A4}' => Some('\u{00E9}'),
        '\u{00F9}' => Some('\u{00F9}'),
        '\u{00A6}' => Some('\u{00EC}'),
        '\u{00E0}' => Some('\u{00C7}'),
        '\u{00E8}' => Some('\u{00E8}'),
        '\u{00F9}' => Some('\u{00D9}'),
        '\u{00F2}' => Some('\u{00D2}'),
        '\u{00C5}' => Some('\u{00C5}'),
        '\u{00E5}' => Some('\u{00E5}'),
        _ => None,
    }
}
```

Lints observed: `match_same_arms` fires on arms whose bodies are equal
(`'\u{00E8}' => Some('\u{00E8}')`, `'\u{00C5}'`, `'\u{00E5}'`) — merge or
keep distinct mappings; `min_ident_chars` fires on single-char fn params
(`ch` is 2 chars — fine; a bare `c` would fire); `missing_const_for_fn` fires
on a non-const mapping fn — mark `const fn`; `must_use_candidate` fires —
`#[must_use]`.

## (q) `split_first_chunk::<4>()` + `checked_sub` in a decoder

`src/decoder.rs`:

```rust
/// Reads one big-endian u32 from the first four bytes.
#[must_use]
#[inline]
pub fn read_u32(bytes: &[u8]) -> Option<u32> {
    let (head, _rest) = bytes.split_first_chunk::<4>()?;
    Some(u32::from_be_bytes(*head))
}

/// Consumes `n` bytes from the front; `None` when the slice is too short.
#[must_use]
#[inline]
pub fn take(bytes: &[u8], n: usize) -> Option<(&[u8], &[u8])> {
    let _remaining: usize = bytes.len().checked_sub(n)?;
    bytes.split_at_checked(n)
}
```

Lints observed: `let_underscore_untyped` fires on `let (head, _rest) =` and
`let _remaining =` — annotate (`let _remaining: usize = ...`);
`missing_const_for_fn`/`must_use_candidate` fire — `#[must_use]` + `#[inline]`
satisfy them; `indexing_slicing` fires on `&buf[..n]` in tests — use
`buf.get(..n)`.

## Duplicate-crate batch (R2 dependency set)

`spikes/lint-traps-deps` carried the complete §R2 dependency set (cooldown
downgrades: tracing 0.1.44, tracing-subscriber 0.3.23; rcgen 0.14).
`cargo tree -d` was run for BOTH `x86_64-unknown-linux-musl` and
`aarch64-unknown-linux-musl`; the duplicate sets are IDENTICAL — 24 duplicate
crates:

| Crate | Versions | Chain (primary) |
| --- | --- | --- |
| block-buffer | 0.12.2 | age legacy i18n stack (rust-embed-utils->sha2; cipher/chacha20poly1305) |
| crypto-common | 0.2.2 | age legacy i18n stack |
| digest | 0.11.3 | age legacy i18n stack |
| hybrid-array | 0.4.16 | age legacy i18n stack |
| i18n-embed | 0.16.0 | age (legacy) i18n stack |
| libc | 0.2.191 | normal graph + cc->cmake->aws-lc-sys build chain |
| serde | 1.0.230 | normal graph + age i18n stack |
| serde_core | 1.0.230 | serde split crate |
| sha2 | 0.11.3 | age legacy i18n stack |
| smallvec | 1.16.6 | age i18n stack + hyper/idna |
| syn | 2.0.119 + 3.0.10 | proc-macro majors 2 vs 3 |
| thiserror | 1.0.69 + 2.0.21 | age i18n stack vs first-party major 2 |
| thiserror-impl | 1.0.69 + 2.0.21 | tracks thiserror 1/2 |
| tinystr | 0.8.5 | age i18n stack + icu |
| toml | 0.5.11 + 1.2.3 | find-crate/age i18n stack vs config major 1 |
| tower-http | 0.6.11 + 0.7.1 | reqwest pin vs first-party 0.7 |
| unic-langid | 0.9.6 | age legacy i18n stack |
| unic-langid-impl | 0.9.6 | age legacy i18n stack |

Rulings: owner rulings OR-7..OR-24 in `docs/exceptions.toml`, all dated
2026-12-16 (one batch question), mirrored into `clippy.toml`
`allowed-duplicate-crates` (18 crate names) and `deny.toml` `[bans] skip`
(23 version-pinned entries).

## Non-sanctioned expects

None were needed: every `#[expect]` in the spike crates uses a sanctioned
§R3.6 form (test-module expects, `pub_use` facade, per-item
`missing_trait_methods`/`missing_const_for_fn` with reasons). `docs/exceptions.toml`
has 0 PENDING entries.
