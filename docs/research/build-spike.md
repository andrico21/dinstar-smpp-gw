# Build spike: static musl binary with rustls/aws-lc-rs in distroless

Todo 5 of `.omo/plans/dinstar-smpp-gw.md` (closes GAP-12). Verified 2026-12-16
with Podman 5.7.0 on x86_64 (WSL2), toolchain rust 1.100.1.

## What was proven

A binary built for `x86_64-unknown-linux-musl` with rustls 0.23.49
(`aws-lc-rs` provider, kx group `X25519MLKEM768` only, webpki-roots) is:

- **static**: `readelf -d` shows 0 `NEEDED` entries (static PIE, musl);
- **runs in distroless**: `gcr.io/distroless/static-debian13:nonroot` under
  `--user 65532:65532 --read-only --cap-drop=all --security-opt no-new-privileges`
  completes a real TLS 1.3 handshake to `example.com:443` and prints the
  negotiated group `X25519MLKEM768`, exit 0;
- **small**: 3,843,024 bytes (3.7 MiB) with the §R16.1 release profile
  (`panic = "abort"`, `lto = "fat"`, `codegen-units = 1`, `strip = "symbols"`).

Since 2027-01-01 the image starts from `scratch` instead of distroless and is built with Rust 1.101. The binary needs nothing of distroless: the TLS root certificates and the time zones are inside it. The image went from 15.2 MB to 11.8 MB.

## Minimal packages

minimal packages: **none** (empty set)

Starting set per plan §R16.1: `musl-dev gcc g++ make cmake perl clang`.
Removal ladder, each step a full `podman build` from the pinned rust image
that produced a working static binary (exit 0):

| Step | Removed | Result |
| --- | --- | --- |
| 0 | (baseline: full starting set) | build ok, binary ok |
| 1 | `cmake`, `perl` | build ok |
| 2 | `g++` | build ok |
| 3 | `make` | build ok |
| 4 | `clang` | build ok |
| 5 | `gcc` | build ok |
| 6 | `musl-dev` | build ok |
| 7 | nothing left to remove | build ok |

`docker.io/library/rust:1.100.1-alpine` already bakes the C toolchain into the
image: `/usr/bin/cc -> gcc`, gcc crt objects and binutils are present, and
`apk info -e` lists 0 packages (the toolchain is not an apk package in this
image). `aws-lc-sys` 0.48.0 compiles its C sources through `cc` and needs no
`cmake`, `make` or `perl`.

QA failure scenario: no single removal broke the build; the ladder above is
the record. (One run of the finished binary hit a transient
`UnexpectedEof` when example.com closed the connection; a rerun succeeded.
Not a build issue.)

Consequence for `deploy/Containerfile.draft`: the builder stage needs **no
`apk add` at all**.

## Image digests (2026-12-16, `podman manifest inspect`; skopeo absent)

- `docker.io/library/rust:1.100.1-alpine` (amd64):
  sha256:f591aca0861d3f65e216266d3fbc12a79985c6dce9f07c36ce18fe6f32eb8bfa
- `gcr.io/distroless/static-debian13:nonroot` (amd64):
  sha256:89e00a7e78df216bcbf495e7f43135f03ddbd3e98024a4104731872d6c8cf3c6
- `gcr.io/distroless/static-debian13:nonroot` (arm64):
  sha256:1bc76f0b74a48a40fc9856f2d412d6dded9c796c5bd36d7a3f4381f24b5f6bd3

## arm64

Verified only in the release workflow (native `ubuntu-24.04-arm` runner,
§R16.4). The local spike ran amd64 only; the arm64 digest above is recorded
for the multi-arch pin in todo 37/40.

## Commands

```sh
# build (inside spikes/build, context = crate dir)
podman build --platform linux/amd64 \
  -f Containerfile.x35 -t spike-x35 .
# Containerfile.x35 (minimal = empty apk set):
#   FROM docker.io/library/rust:1.100.1-alpine@sha256:f591aca0...
#   RUN rustup target add x86_64-unknown-linux-musl
#   WORKDIR /src
#   COPY . .
#   RUN cargo build --release --target x86_64-unknown-linux-musl

# static check
podman run --rm --platform linux/amd64 spike-x35 \
  sh -c 'readelf -d /src/target/x86_64-unknown-linux-musl/release/build-spike | grep -c NEEDED'
# -> 0

# distroless run (the acceptance line)
podman run --rm --platform linux/amd64 --user 65532:65532 --read-only \
  --cap-drop=all --security-opt no-new-privileges spike-x35 \
  /src/target/x86_64-unknown-linux-musl/release/build-spike
# -> handshake ok; negotiated kx group: X25519MLKEM768; first bytes: [72, 84, 84, 80, 47, 49, 46, 49, 32, 50, 48, 48, ...]
# -> exit 0
```

Binary size: 3,843,024 bytes.

## rustls 0.23.49 API facts settled by the spike

These differ from what the plan's §R9 wording suggests; todo 6/15 and
`dsgw-tls` must use them:

- **Kx groups are set on the provider, not the builder.** There is no
  `ConfigBuilder::with_kx_groups` and no `ClientConfig.kx_groups` field.
  `CryptoProvider.kx_groups: Vec<&'static dyn SupportedKxGroup>` is the knob:

  ```rust
  let mut provider = default_provider(); // rustls::crypto::aws_lc_rs::default_provider()
  provider.kx_groups = vec![X25519MLKEM768]; // rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768
  let config = ClientConfig::builder_with_provider(Arc::new(provider))
      .with_safe_default_protocol_versions()?
      .with_root_certificates(roots)
      .with_no_client_auth();
  ```

  This matches §R9.1 ("provider constructed explicitly ... with `kx_groups`
  replaced per `pq_mode`").
- **Roots**: `with_root_certificates` takes `impl Into<Arc<rustls::RootCertStore>>`.
  webpki-roots 1.0.12 exposes `TLS_SERVER_ROOTS: &[TrustAnchor<'static>]`
  (not a `RootCertStore`); convert with
  `RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned())`.
- **Negotiated group**: `ClientConnection::negotiated_key_exchange_group()
  -> Option<&'static dyn SupportedKxGroup>`; `.name()` returns
  `rustls::msgs::NamedGroup`, which implements `Debug` but **not**
  `Display` (format with `{:?}`; variant `NamedGroup::X25519MLKEM768`).

## Spike crate

`spikes/build` (own `[workspace]`, excluded from the root workspace; deleted
after the spike): binary that builds the client config above and connects to
`example.com:443`. Deps: rustls 0.23.49 (`std`, `tls12`, `aws-lc-rs`,
`logging`), rustls-pki-types 1.16.0, webpki-roots 1.0.12. Release profile per
§R16.1.