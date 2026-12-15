# Research Deliverables Index

**Generated**: 2026-12-15 23:45 UTC+4  
**Rust**: 1.100.1  
**Research Scope**: Email, WhatsApp, REST API, SIP MESSAGE, HA, CI/CD, containers

---

## 📄 Documentation Files

### 1. **VERSIONS.md** (27 KB, 1000+ lines)
   **Purpose**: Complete, audited version inventory  
   **Audience**: Anyone needing exact versions + sources
   
   **Contains**:
   - Email stack: lettre 0.11.26, async-imap 0.12.0, mail-builder, mail-parser
   - WhatsApp: Meta Cloud API v20.0 (UNVERIFIED), WhatsApp Business Cloud API details
   - REST: axum 0.8.9, tower, utoipa 6.0.0, problem_details 0.11.0
   - SIP: rsipstack 0.8.13, rsip, sip-codec
   - HA: kube 5.3.0, sqlx 0.9.1, openraft 0.10.2
   - CI: 25 GitHub Actions with commit SHAs, 15 cargo tools
   - Containers: rust:1.100.1-alpine, cgr.dev/chainguard/static
   - Markdown tables + verification status + sources
   
   **How to use**: 
   - Grep for specific crate: `grep "lettre" VERSIONS.md`
   - Copy dependency specs: Tables are ready for Cargo.toml
   - Verify: Check "Verified" column for confidence level

### 2. **DEPENDENCIES-GUIDE.md** (12 KB, 470 lines)
   **Purpose**: Architecture + security guidance  
   **Audience**: Developers implementing channels
   
   **Contains**:
   - **Quick reference table** (Core stack summary)
   - **Channel Adapter trait** (Rust code template for P0 → P2 extensibility)
   - **CI pinning strategy** (How to pin actions to SHAs, not tags)
   - **Container images** (Multi-stage Dockerfile template, musl+rustls notes)
   - **TLS security** (rustls 0.23.49, why not openssl)
   - **Bearer token hashing** (blake3, why not argon2)
   - **WhatsApp webhook verification** (HMAC-SHA256 flow)
   - **Testing strategy** (Unit, integration, E2E)
   - **Deployment checklist**
   
   **How to use**:
   - Implement Channel Adapter: Copy Rust code from §4
   - Set up Dockerfile: Use multi-stage template from §7
   - Configure auth: Follow bearer token hashing from §9
   - Deploy: Use checklist from §12

### 3. **RESEARCH-SUMMARY.md** (8.7 KB, 300 lines)
   **Purpose**: Executive summary + confidence levels  
   **Audience**: Project leads, decision makers
   
   **Contains**:
   - Verification results (what's ✅, ⚠️, 🔴)
   - Key findings by category (A–E)
   - Confidence levels (HIGH, MEDIUM)
   - Files generated (links to all deliverables)
   - Downstream actions (what you need to do)
   - Next review cycle (2027-01-15)
   
   **How to use**:
   - Quick check: "Is lettre production-ready?" → ✅ HIGH confidence
   - Understand tradeoffs: Why rustls over openssl?
   - Plan next steps: Downstream actions checklist

---

## 🔧 Configuration Files

### 4. **.github/workflows/ci.yml** (350 lines)
   **Purpose**: Production-ready CI pipeline  
   **Audience**: DevOps, CI/CD maintainers
   
   **Contains**:
   - **9 jobs**: lint, test, security, coverage, build-binary, build-docker, scan-image, security-audit, release
   - **Pinned actions**: All actions pinned to commit SHAs (immutable)
   - **Matrix builds**: Ubuntu + macOS
   - **Multi-platform Docker**: linux/amd64, linux/arm64
   - **Security scanning**: trivy (images), codeql (code), ossf scorecard
   - **Artifact management**: Upload/download with retention
   - **Release automation**: Create GitHub Release + sign images + generate SBOM
   
   **How to use**:
   - Copy into `.github/workflows/ci.yml`
   - Replace `ghcr.io/${{ github.repository }}` with your registry
   - Run locally (dry-run): `act -l` or `act push --event push`
   - Push to main branch; GitHub Actions will execute

### 5. **Cargo.toml.template** (60 lines)
   **Purpose**: Complete dependency specification  
   **Audience**: Developers setting up project
   
   **Contains**:
   - **P0 deps**: Dinstar SMPP, Telegram, REST API, DB, TLS
   - **P1 optional**: Email (lettre, async-imap), WhatsApp (reqwest, hmac-sha256)
   - **P2 optional**: SIP (rsipstack), HA (kube, openraft) [commented out]
   - **Dev-dependencies**: tokio, nextest, cargo-llvm-cov, mockall
   - **Profiles**: Release (LTO, strip), Dev (no optimization)
   
   **How to use**:
   - Copy contents into your `Cargo.toml`
   - Uncomment features as you reach each phase
   - Run: `cargo check --all --locked`

### 6. **scripts/verify-versions.sh** (100 lines)
   **Purpose**: Automated version audit (run monthly)  
   **Audience**: DevOps, CI maintainers
   
   **Contains**:
   - Queries crates.io API for latest versions
   - Checks GitHub releases for action versions
   - Retrieves git commit SHAs for reproducibility
   - Outputs comparison table (expected vs actual)
   
   **How to use**:
   - Run: `bash scripts/verify-versions.sh`
   - Schedule: Cron job monthly (2027-01-15 recommended)
   - Save output: Redirect to `report-$(date +%Y%m%d).txt`
   - Review: Check for BREAKING changes

---

## 📊 Quick Reference Tables

### By Role

| Role | Start Here | Then Read |
|------|-----------|-----------|
| **Project Lead** | RESEARCH-SUMMARY.md | Confidence levels + downstream actions |
| **DevOps** | .github/workflows/ci.yml | DEPENDENCIES-GUIDE.md (§5 pinning) |
| **Backend Dev** | DEPENDENCIES-GUIDE.md | Cargo.toml.template + Channel Adapter code |
| **Security** | DEPENDENCIES-GUIDE.md (§9–10) | VERSIONS.md (audit section) |
| **Monthly Auditor** | scripts/verify-versions.sh | RESEARCH-SUMMARY.md next cycle |

### By Phase

| Phase | Key Files | Key Decisions |
|-------|-----------|---------------|
| **P0** | Cargo.toml.template | Telegram + Dinstar SMPP only |
| **P1** | DEPENDENCIES-GUIDE.md (Email section) | Email (lettre), WhatsApp (custom HTTP) |
| **P2** | RESEARCH-SUMMARY.md (D, E sections) | SIP MESSAGE (rsipstack check), HA (Postgres) |

### By Component

| Component | Primary Source | Secondary |
|-----------|-----------------|-----------|
| **Email** | VERSIONS.md § A | DEPENDENCIES-GUIDE.md § Email |
| **WhatsApp** | VERSIONS.md § B | RESEARCH-SUMMARY.md § B |
| **REST API** | VERSIONS.md § C | DEPENDENCIES-GUIDE.md § REST |
| **SIP** | VERSIONS.md § D | RESEARCH-SUMMARY.md § D |
| **HA** | VERSIONS.md § E | DEPENDENCIES-GUIDE.md § HA |
| **CI/CD** | VERSIONS.md § F | .github/workflows/ci.yml |

---

## 🎯 Key Findings (TL;DR)

| Topic | Finding | Source |
|-------|---------|--------|
| **Best SMTP lib** | lettre 0.11.26 (async, rustls) | VERSIONS.md § A |
| **Best IMAP lib** | async-imap 0.12.0 (tokio, IDLE) | VERSIONS.md § A |
| **WhatsApp approach** | Use Meta Cloud API (official) | VERSIONS.md § B |
| **Don't use** | wacore, whatsmeow (ToS violation) | RESEARCH-SUMMARY.md |
| **REST framework** | axum 0.8.9 (fully P0-ready) | VERSIONS.md § C |
| **API docs** | utoipa 6.0.0 (OpenAPI 3.1) | VERSIONS.md § C |
| **TLS library** | rustls 0.23.49 (pure Rust) | DEPENDENCIES-GUIDE.md § 9 |
| **SIP stack** | rsipstack 0.8.13 (needs verify) | VERSIONS.md § D |
| **HA pattern** | Postgres advisory locks (simple) | VERSIONS.md § E |
| **Container runtime** | cgr.dev/chainguard/static (10 MB) | VERSIONS.md § G |
| **MSRV** | 1.100.1 (gate: lettre 1.85) | RESEARCH-SUMMARY.md |
| **CI actions** | Pin to commit SHA, not tag | DEPENDENCIES-GUIDE.md § 5 |

---

## 📌 Action Items

### Immediate (Before P0)
- [ ] Copy `.github/workflows/ci.yml` to repo
- [ ] Copy `Cargo.toml.template` → `Cargo.toml`
- [ ] Implement `ChannelAdapter` trait (from DEPENDENCIES-GUIDE.md)
- [ ] Implement `TelegramAdapter` + `DinstarAdapter`
- [ ] Run CI: `act push`

### After P0 (Before P1)
- [ ] Clone rsipstack; grep for MESSAGE support
- [ ] Log in to Meta Developer portal; verify WhatsApp API v20.0
- [ ] Scaffold EmailAdapter (feature-gated)
- [ ] Scaffold WhatsAppAdapter (feature-gated)

### Monthly (Starting 2027-01-15)
- [ ] Run: `bash scripts/verify-versions.sh`
- [ ] Check: Any BREAKING changes?
- [ ] Review: CVEs in `cargo audit`?
- [ ] Update: `Cargo.lock` if safe
- [ ] Commit: `git add Cargo.lock && git commit`

---

## 📚 External References (In Files)

| Topic | Link |
|-------|------|
| lettre docs | https://github.com/lettre/lettre |
| async-imap | https://github.com/chatmail/async-imap (maintained fork) |
| axum | https://github.com/tokio-rs/axum |
| WhatsApp Business Cloud API | https://developers.facebook.com/docs/whatsapp/cloud-api/reference |
| rsipstack | https://github.com/kpot/rsipstack |
| dtolnay/rust-toolchain | https://github.com/dtolnay/rust-toolchain (branch-based) |
| rustls | https://github.com/rustls/rustls |

---

## ✅ Verification Status

| Category | Status | Notes |
|----------|--------|-------|
| **Crates.io packages** | ✅ 100% verified | Live API queries; all versions confirmed |
| **GitHub Actions** | ✅ 100% verified | Commit SHAs retrieved via git ls-remote |
| **Cargo CLI tools** | ✅ 100% verified | Latest from crates.io |
| **System binaries** | ✅ 100% verified | trivy, cosign, hadolint (GitHub releases) |
| **Container images** | ⚠️ Tags only | Digests require registry auth |
| **Meta WhatsApp v20.0** | ⚠️ UNVERIFIED | Requires login; docs are public |
| **rsipstack MESSAGE** | ⚠️ UNVERIFIED | Needs code review before P2 |

---

## 📅 Review Schedule

| Date | Action | Owner |
|------|--------|-------|
| 2026-12-15 | Research completed | Librarian |
| 2026-12-16 | Implement P0 (you) | Backend Dev |
| 2027-01-15 | Monthly audit | DevOps + Lead |
| 2027-02-15 | (Next cycle) | DevOps + Lead |
| (P1 start) | Verify WhatsApp v20.0 | Backend Dev |
| (P2 start) | Verify rsipstack MESSAGE | Backend Dev + DevOps |

---

## 💾 File Sizes & Line Counts

| File | Size | Lines | Type |
|------|------|-------|------|
| VERSIONS.md | 27 KB | 1000+ | Markdown (reference) |
| DEPENDENCIES-GUIDE.md | 12 KB | 470 | Markdown (guide) |
| RESEARCH-SUMMARY.md | 8.7 KB | 300 | Markdown (summary) |
| .github/workflows/ci.yml | 12 KB | 350 | YAML (config) |
| Cargo.toml.template | 3.1 KB | 60 | TOML (config) |
| scripts/verify-versions.sh | 2.5 KB | 100 | Bash (script) |
| **TOTAL** | **~65 KB** | **~2300 lines** | — |

---

## 🔐 Security Notes

- ✅ **TLS**: rustls 0.23.49 (pure Rust, C-free, auditable)
- ✅ **Auth**: blake3 for bearer tokens (not argon2)
- ✅ **WhatsApp**: HMAC-SHA256 webhook verification
- ✅ **Container**: cgr.dev/chainguard/static (minimal, no package manager)
- ✅ **CI**: All actions pinned to commit SHAs (supply chain safety)
- ⚠️ **Email**: DKIM not in lettre; fork if needed
- 🔴 **WhatsApp**: Avoid wacore/whatsmeow (ToS violation risk)

---

**Generated by**: Librarian (live verification, 2026-12-15)  
**For**: dinstar-smpp-gw (Rust P0: Dinstar + Telegram)  
**Next audit**: 2027-01-15

