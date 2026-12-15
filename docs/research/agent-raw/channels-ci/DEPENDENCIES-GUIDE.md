# SMPP↔Telegram Gateway: Dependencies & Architecture Guide

**Current Status**: P0 (Dinstar SMPP + Telegram); verified 2026-12-15

## Quick Reference

### Core Stack (P0)

| Layer | Component | Version | MSRV | Purpose |
|-------|-----------|---------|------|---------|
| **Runtime** | tokio | 1.x | Incl. | Async executor |
| **Web** | axum | 0.8.9 | 1.85 | REST API framework |
| **DB** | sqlx | 0.9.1 | ✓ | Postgres async driver |
| **TLS** | rustls | 0.23.49 | 1.71 | Pure-Rust TLS |
| **Telegram** | teloxide | 0.28 | ✓ | Telegram Bot API |
| **SMPP** | (custom or smpp crate) | 0.5 | ? | SMPP protocol |

### Future Channels (P1–P2)

**Email (P1)**:
- **Out (SMTP)**: `lettre 0.11.26` (async, rustls, feature-rich)
- **In (IMAP)**: `async-imap 0.12.0` (tokio, IDLE support)

**WhatsApp (P1)**:
- **API**: Meta Cloud API v20.0 (official; use `reqwest 0.12`)
- **Webhook verification**: HMAC-SHA256 (use `hmac-sha256 1.1`)
- ⚠️ **Avoid**: wacore, whatsmeow-style libs (ToS violation)

**REST API (P0 onwards)**:
- **Framework**: `axum 0.8.9` ✅
- **OpenAPI 3.1**: `utoipa 6.0.0` (derive macros)
- **Error handling**: `problem_details 0.11.0` (RFC 9457)

**SIP MESSAGE (P2)**:
- **Stack**: `rsipstack 0.8.13` (beta; needs MESSAGE verification)
- **Action**: Clone & grep for `MESSAGE` before P2 commitment

**HA Scaffolding (P2+)**:
- **Kubernetes**: `kube 5.3.0` (Lease-based leader election)
- **Postgres**: `sqlx 0.9.1` + advisory locks (simple, DB-backed)
- **Raft**: `openraft 0.10.2` (full consensus; overkill for simple HA)

---

## Architecture: Channel Adapter Trait

```rust
// src/channels/mod.rs
use async_trait::async_trait;
use anyhow::Result;

#[derive(Debug, Clone)]
pub struct Message {
    pub from: String,
    pub to: String,
    pub body: String,
    pub timestamp: chrono::DateTime<chrono::Utc>,
    pub metadata: std::collections::HashMap<String, String>,
}

#[async_trait]
pub trait ChannelAdapter: Send + Sync {
    /// Send a message via this channel
    async fn send(&self, msg: Message) -> Result<String>;  // Returns message ID

    /// Receive messages from this channel
    async fn receive(&mut self) -> Result<Option<Message>>;

    /// Check if this channel is connected
    async fn is_connected(&self) -> bool;

    /// Channel name (e.g., "telegram", "email", "whatsapp")
    fn name(&self) -> &'static str;
}

// P0 implementations
mod telegram {
    use super::*;
    pub struct TelegramAdapter { /* ... */ }
    #[async_trait]
    impl ChannelAdapter for TelegramAdapter { /* ... */ }
}

mod dinstar_smpp {
    use super::*;
    pub struct DinstarAdapter { /* ... */ }
    #[async_trait]
    impl ChannelAdapter for DinstarAdapter { /* ... */ }
}

// P1 implementations (ready to add without refactoring)
#[cfg(feature = "email")]
mod email {
    use super::*;
    pub struct EmailAdapter { /* ... */ }
    #[async_trait]
    impl ChannelAdapter for EmailAdapter { /* ... */ }
}

#[cfg(feature = "whatsapp")]
mod whatsapp {
    use super::*;
    pub struct WhatsAppAdapter { /* ... */ }
    #[async_trait]
    impl ChannelAdapter for WhatsAppAdapter { /* ... */ }
}

// P2 implementations
#[cfg(feature = "sip")]
mod sip {
    use super::*;
    pub struct SipAdapter { /* ... */ }
    #[async_trait]
    impl ChannelAdapter for SipAdapter { /* ... */ }
}

// Message router (uses trait objects)
pub struct Router {
    adapters: std::collections::HashMap<String, Box<dyn ChannelAdapter>>,
}

impl Router {
    pub async fn route_message(&self, from_channel: &str, msg: Message) -> Result<()> {
        // Transformation logic: from_channel → to_channel
        // Example: Telegram → Email, SMPP → Telegram, etc.
        todo!()
    }
}
```

**Benefits**:
- ✅ P0: 2 adapters (Telegram, Dinstar SMPP)
- ✅ P1–P2: Add adapters without touching core router
- ✅ Feature-gated: `cargo build --features email,whatsapp` only compiles those adapters
- ✅ Testable: Mock adapter for testing

---

## CI Pipeline: Version Pinning Strategy

### GitHub Actions Pinning

**Rule**: Pin to major version + exact commit SHA (not tag, not version string)

```yaml
# ✅ RECOMMENDED
- uses: actions/checkout@v7
  # v7.0.1 commit SHA
  with:
    ref: 3d3c42e5aac5ba805825da76410c181273ba90b1

- uses: dtolnay/rust-toolchain@d915a31d3c
  # dtolnay/rust-toolchain master (2026-12-15)
  with:
    toolchain: 1.100.1

# ❌ AVOID
- uses: actions/checkout@v7.0.1  # Can be re-tagged/deleted
- uses: actions/checkout@latest   # Implicit; unpredictable
- uses: actions/checkout          # Defaults to main; dangerous
```

**Why SHA?**
- Tags can be force-pushed or deleted
- SHAs are immutable
- Protects against supply-chain attacks

### Cargo Dependencies: Lock File

```bash
# Always commit Cargo.lock
git add Cargo.lock
git commit -m "deps: lock versions"

# In CI: enforce lock
cargo check --all --locked
cargo build --release --locked
```

**Monthly Audit**:
```bash
# Update & check for breakage
cargo update --dry-run
cargo test --all --locked
# If green, commit: cargo update && git add Cargo.lock
```

---

## Container Images: Recommended Setup

### Multi-Stage Dockerfile (Musl Static Build)

```dockerfile
# Stage 1: Builder (musl target for static linking)
FROM rust:1.100.1-alpine AS builder
RUN apk add --no-cache musl-dev pkg-config openssl-dev

WORKDIR /build
COPY . .

# Build with musl target → statically linked binary
RUN cargo build --release --target x86_64-unknown-linux-musl

# Stage 2: Runtime (minimal container)
FROM cgr.dev/chainguard/static:latest
# Chainguard static image:
# - ~10 MB (vs 20 MB for distroless)
# - musl-based (matches builder musl target)
# - No package manager, no libc, minimal attack surface

COPY --from=builder \
  /build/target/x86_64-unknown-linux-musl/release/smpp-gateway \
  /usr/local/bin/

ENTRYPOINT ["/usr/local/bin/smpp-gateway"]
```

### Image Selection Guide

| Scenario | Base Image | Why |
|----------|-----------|-----|
| Musl static + rustls (recommended) | `cgr.dev/chainguard/static:latest` | 10 MB, pure Rust TLS, no libc |
| glibc app | `distroless/static-debian12:latest` | 20 MB, trusted by industry |
| Development/debugging | `ubuntu:latest` | Larger, but tools available |
| Kubernetes-native | `gcr.io/distroless/static-debian12:nonroot` | Nonroot user enforcement |

### Pinning Images by Digest

```dockerfile
# ✅ RECOMMENDED: Pin by digest (immutable)
FROM cgr.dev/chainguard/static:latest@sha256:abc123...
COPY --from=builder ...

# ❌ AVOID: Tag-only (can change)
FROM cgr.dev/chainguard/static:latest
```

---

## Rust Stability: MSRV & Toolchain

### Project MSRV: 1.100.1

**Constraint**: Gated by `lettre 0.11.26` (MSRV 1.85)

**Verification in CI**:
```bash
# .github/workflows/ci.yml
- uses: dtolnay/rust-toolchain@d915a31d3c
  with:
    toolchain: 1.100.1  # Exact pin
    components: rustfmt, clippy

# Optional: test against MSRV
- uses: dtolnay/rust-toolchain@d915a31d3c
  with:
    toolchain: 1.85  # lettre's MSRV
  - run: cargo test --all
```

### Dependency MSRV Checks

```bash
# Verify all deps support MSRV
cargo update
cargo +1.85 build --all  # Build with MSRV toolchain

# Or use cargo-msrv (future P1 refinement)
cargo install cargo-msrv
cargo msrv verify
```

---

## Security: TLS & Hashing

### TLS Strategy

**Use `rustls` exclusively** (pure Rust, auditable):

```toml
[dependencies]
rustls = "0.23.49"
rustls-pemfile = "2"

# NOT: openssl, native-tls (C bindings, complexity)
```

**mTLS Setup**:
```rust
// Server: Load server cert + key
let certs = rustls_pemfile::certs(&mut cert_file)?
    .into_iter()
    .map(CertificateDer::from)
    .collect();

let privkey = rustls_pemfile::private_key(&mut key_file)?;

let server_config = ServerConfig::builder()
    .with_client_cert_verifier(client_verifier)
    .with_single_cert(certs, privkey)?
    .into();

// In axum via tower-service
```

### Bearer Token Hashing

```rust
use blake3;

// On first auth setup (hash token):
let token = "sk_live_abc123...";
let token_hash = blake3::hash(token.as_bytes()).to_hex();
// Store token_hash in DB

// On incoming request:
fn verify_bearer(req: &Request, db: &Db) -> bool {
    let bearer = extract_bearer(&req).unwrap_or("");
    let bearer_hash = blake3::hash(bearer.as_bytes()).to_hex();
    db.check_token_hash(&bearer_hash)
}
```

**Why blake3 over argon2**:
- `blake3`: Fast keyed hash (tokens are random, not passwords)
- `argon2`: Slow by design (passwords benefit; tokens don't)

### WhatsApp Webhook Verification

```rust
use hmac_sha256::HMAC;

// Meta sends: X-Hub-Signature-256: sha256=<sig>
// sig = HMAC-SHA256(webhook_secret, body)

fn verify_webhook(body: &[u8], signature: &str, secret: &str) -> bool {
    let expected = HMAC::mac(body, secret.as_bytes());
    let expected_hex = hex::encode(&expected);
    signature == format!("sha256={}", expected_hex)
}
```

---

## Logging & Observability

### Structured Logging

```rust
use tracing::{info, warn, debug, span, Level};

#[tokio::main]
async fn main() {
    // Initialize tracing subscriber
    tracing_subscriber::fmt()
        .with_max_level(Level::DEBUG)
        .with_writer(std::io::stderr)
        .json()  // JSON structured logs for ELK/CloudWatch
        .init();

    let span = span!(Level::INFO, "smpp_gateway_start");
    let _guard = span.enter();

    info!(version = env!("CARGO_PKG_VERSION"), "Gateway starting");
    // Logs: {"timestamp": "...", "level": "INFO", "message": "Gateway starting", "version": "0.1.0"}
}
```

### Telemetry Points (P1 audit)

- [ ] Request duration (axum middleware)
- [ ] Channel message latency (send → ack)
- [ ] Error counts by type
- [ ] Active channel connections
- [ ] DB connection pool stats

---

## Testing Strategy

### Unit Tests (per adapter)

```rust
#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_telegram_send_message() {
        // Mock HTTP server
        let server = httptest::Server::run();
        server.expect(
            httptest::Expectation::matching(
                httptest::matchers::request::method_path("POST", "/botXXX/sendMessage"),
            ).respond_with(httptest::status_code(200)),
        );

        let adapter = TelegramAdapter::new("http://...".to_string(), "botXXX");
        let msg = Message { /* ... */ };
        let result = adapter.send(msg).await;

        assert!(result.is_ok());
    }
}
```

### Integration Tests (router)

```rust
#[tokio::test]
async fn test_route_telegram_to_email() {
    let router = Router::new();
    // Add mock adapters
    router.add_adapter("telegram", Box::new(MockTelegram));
    router.add_adapter("email", Box::new(MockEmail));

    let msg = Message { from: "telegram", to: "user@example.com", /* ... */ };
    let result = router.route_message("telegram", msg).await;

    assert!(result.is_ok());
    // Verify email adapter was called
}
```

### End-to-End Tests (CI)

```bash
# .github/workflows/ci.yml - E2E stage
- name: E2E tests
  run: |
    docker compose -f docker-compose.test.yml up --abort-on-container-exit
    docker compose down
```

---

## Deployment Checklist (P0 Release)

- [ ] All tests green (nextest + coverage)
- [ ] Lints pass (clippy, fmt, typos, cargo-deny, cargo-audit)
- [ ] Security scan passes (trivy on image)
- [ ] SBOM generated (anchore)
- [ ] Image signed (cosign)
- [ ] Release notes written
- [ ] Docker image pushed to GHCR
- [ ] Binary artifacts uploaded to GitHub Releases
- [ ] Version tag pushed (v0.1.0)

---

## References

**Files in this repo**:
- `VERSIONS.md` — Full version audit (live as of 2026-12-15)
- `.github/workflows/ci.yml` — CI pipeline with pinned actions
- `Cargo.toml.template` — Dependency template
- `scripts/verify-versions.sh` — Monthly audit script

**External**:
- lettre: https://github.com/lettre/lettre
- async-imap: https://github.com/chatmail/async-imap (maintained fork)
- axum: https://github.com/tokio-rs/axum
- Meta WhatsApp Business Cloud API: https://developers.facebook.com/docs/whatsapp/cloud-api/reference
- rsipstack: https://github.com/kpot/rsipstack
- dtolnay/rust-toolchain: https://github.com/dtolnay/rust-toolchain (branch-based; pin to commit)

**Next Monthly Audit**: 2027-01-15
Run: `bash scripts/verify-versions.sh`
