# TLS/PQ and age spike: Telegram PQ handshakes, reqwest preconfigured TLS, age pq

Todo 6 of `.omo/plans/dinstar-smpp-gw.md` (closes GAP-6). Verified 2026-12-16
on x86_64 (WSL2), toolchain rust 1.100.1, in the temporary crate
`spikes/tls-age` (own `[workspace]`, root `exclude = ["spikes"]`; deleted at
the end of the task). Certificate verification was ON in every experiment
(no `danger_accept_invalid_certs`, no custom verifier).

## Outcomes (required lines)

pq-telegram: yes (50/50 handshakes per mode; negotiated group X25519MLKEM768
for `prefer` and `require`, X25519 for `off`; see §(a))
reqwest-preconfigured: yes
age-pq-roundtrip: yes
kx-trait-methods: matches

## (a) tokio-rustls handshakes to api.telegram.org:443

N=50 handshakes per `pq_mode`, fresh `TcpStream` + `TlsConnector` each time,
TLS 1.3 only, webpki-roots, kx groups exactly per §R9.2 set on
`CryptoProvider.kx_groups` before `builder_with_provider`. Negotiated group
read via `ClientConnection::negotiated_key_exchange_group()` (returns
`Option<&dyn SupportedKxGroup>`; `.name()` -> `NamedGroup`, `Debug` only).

| pq_mode | ok | negotiated group | errors |
| --- | --- | --- | --- |
| prefer | 50/50 | X25519MLKEM768 (50) | none |
| off | 50/50 | X25519 (50) | none |
| require | 50/50 | X25519MLKEM768 (50) | none |

Reruns of the same binary across the task showed occasional single-attempt
failures in any mode (`connect:` = TCP connect failure, `handshake:` =
TLS error; e.g. one run: prefer 48/50 with 1 connect + 1 handshake error,
require 49/50 with 1 handshake error). They are transient network noise,
not mode-dependent: the tdlib/telegram-bot-api#896 "17% RST" hypothesis is
**not** reproduced at this scale — every failure was a one-off in a mode,
never a systematic reset pattern, and `require` (PQ-only) completed 50/50
in the recorded run. The §R9.6 default (`prefer`) is kept; the fallback
classifier stays useful for the owner's network, measured by
`probe telegram-tls`.

## (b) reqwest 0.13 with a preconfigured rustls::ClientConfig

`reqwest 0.13.5`, `default-features = false`,
`features = ["rustls-no-provider", "json", "socks"]`.
`ClientBuilder::tls_backend_preconfigured(config)` accepts our
`rustls::ClientConfig` — **yes**, with two API facts settled:

- The argument is `impl Any` and reqwest downcasts
  `Option<rustls::ClientConfig>` from `Some(tls)`. Pass the **bare**
  `rustls::ClientConfig` (not `Arc<ClientConfig>`, not a pre-wrapped
  `Option`): `tls_backend_preconfigured(cfg)` works; `Some(cfg)` or
  `Arc<cfg>` fall through to `TlsBackend::UnknownPreconfigured` and fail at
  `build()` with `"Unknown TLS backend passed to use_preconfigured_tls"`.
- One rustls copy: `cargo tree -d` shows no `rustls` duplicate;
  `cargo tree -i rustls` resolves every path (reqwest, hyper-rustls,
  tokio-rustls, rustls-platform-verifier, first-party) to the single
  `rustls v0.23.49`.

Loopback fake Bot API (axum on `127.0.0.1:0`, any request answered with
`{"ok":true,"result":{...}}`): `getMe` returned
`{"ok":true,"result":{"id":1,"is_bot":true,"username":"spike_bot"}}` —
`reqwest-preconfigured: yes`. The same preconfigured client also completed a
real HTTPS request to `https://api.telegram.org/` (status 200 OK), proving
the preconfigured backend (webpki-roots, verification on) works over TLS,
not just loopback.

## (c) age 0.13 pq round-trip

`age 0.13.0`, `default-features = false`, `features = ["legacy"]`.

- `age::pq::Identity::generate()` works; identity string
  `AGE-SECRET-KEY-PQ-1...`.
- Recipient: the identity string is **not** the recipient string
  (`PqRecipient::from_str` on `AGE-SECRET-KEY-PQ-1...` fails with
  "incorrect HRP"). Use `Identity::to_public()` -> `age::pq::Recipient`,
  which prints as `age1pq...` (tag `mlkem768x25519`); the recipient string
  round-trips through `FromStr`.
- `Encryptor::with_recipients(iter)` -> `wrap_output(&mut Vec<u8>)` ->
  `write_all` 1 MiB -> `finish()`: 1,048,576 bytes encrypted to 1,050,577
  bytes. `Decryptor::new` + `decrypt(iter::once(&pq_id))` + `read_to_end`
  reproduced the payload byte-for-byte — `age-pq-roundtrip: yes`.
- X25519 fallback path also proven (legacy feature on):
  `age::x25519::Identity::generate()` works (deprecated by age, which is
  expected — it is the fallback).
- `age --version`: **not installed** on this host -> "CLI interop not
  tested".

Since (c) passed, `export_recipients` keeps the §R8.8 plan: parse
`age::pq::Recipient` (`age1pq...`) **or** `age::x25519::Recipient`
(`age1...`); no X25519-only narrowing needed.

## (d) kx trait method list vs §R9.5

Resolved rustls: **0.23.49** (the plan's minimum; the 3-day cooldown kept
newer patches out at spike time). Method lists confirmed by calling every
method through `dyn SupportedKxGroup` / `dyn ActiveKeyExchange`:

- `SupportedKxGroup::{start, start_and_complete, name, usable_for_version}`
  — all present, all callable. **Matches §R9.5.**
- `ActiveKeyExchange::{complete, complete_for_tls_version,
  hybrid_component, complete_hybrid_component, pub_key, group}` — all
  present, all callable. **Matches §R9.5.**

Two API facts for todo 15 (`dsgw-tls`):

- `complete_for_tls_version` takes `&SupportedProtocolVersion`
  (`rustls::version::TLS13`), not `&rustls::Version`; `usable_for_version`
  takes `ProtocolVersion` by value.
- `complete_hybrid_component` is `unreachable!` unless `hybrid_component()`
  returned `Some` (only the ML-KEM hybrids implement it); an
  `ObservedKxGroup` delegating it must delegate the panic behaviour as-is
  (plain delegation does).
- Extra provided methods not in §R9.5's list: `SupportedKxGroup::ffdhe_group`
  and `ActiveKeyExchange::ffdhe_group` (both provided, default impls).
  §R9.5 says delegate **every** method, so `ObservedKxGroup` must delegate
  these too.

## QA failure: ring ban

With `rustls` features `["std", "tls12", "aws-lc-rs", "ring", "logging"]`
(aws-lc default **and** ring) in the spike, `cargo deny check bans` with the
root `deny.toml` fails:

```
error[banned]: crate 'ring = 0.17.14' is explicitly banned
   ┌─ deny.toml:55
55 │     { name = "ring", reason = "single crypto provider: aws-lc-rs only (plan §R2)" },
```

`ring` enters via `rustls` -> `rustls-webpki` (and drags a second
`getrandom 0.2.17` alongside `getrandom 0.4.4`). Removing the `ring`
feature makes `cargo deny check bans` exit 0 again (the remaining
`unnecessary-skip` warnings are the OR-7..OR-24 skips not matching the
spike's smaller graph; they match the full workspace graph).

## Resolved versions (3-day cooldown respected)

| Crate | Resolved | Notes |
| --- | --- | --- |
| rustls | 0.23.49 | `std`, `tls12`, `aws-lc-rs`, `logging` |
| tokio-rustls | 0.26.6 | `aws-lc-rs` |
| webpki-roots | 1.0.12 | |
| rustls-pki-types | 1.16.0 | `std` |
| reqwest | 0.13.5 | `rustls-no-provider`, `json`, `socks` |
| age | 0.13.0 | `legacy`, `default-features = false` |
| axum | 0.8.9 | `tokio`, `http1` (loopback fake) |
| tokio | 1.54.2 | `rt-multi-thread`, `net`, `io-util`, `time`, `macros` |
| serde_json | 1.0.157 | |

## Decisions for downstream todos

- Todo 15 (`dsgw-tls`): §R9.5 method list confirmed; add `ffdhe_group`
  delegation to `ObservedKxGroup`; `complete_for_tls_version` signature is
  `(&[u8], &SupportedProtocolVersion)`.
- Todo 20 (`dsgw-telegram`): reqwest preconfigured backend takes the bare
  `rustls::ClientConfig` via `tls_backend_preconfigured(config)`; keep
  `default-features = false` + the three §R2 features.
- Todo 34 (export): `age::pq` round-trip proven; recipients parsed as
  `age::pq::Recipient` or `age::x25519::Recipient`; identity file strings
  are `AGE-SECRET-KEY-PQ-1...` / `AGE-SECRET-KEY-1...`; recipient strings
  come from `Identity::to_public()`, not from the identity string.