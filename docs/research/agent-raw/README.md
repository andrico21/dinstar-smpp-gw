# Agent-generated raw research (UNVETTED)

Files under this directory were produced by research subagents on 2026-12-15. They are
**claims, not decisions**. Precedence when sources disagree:

1. `../dinstar-uc2000-ve-4g-brief.md` (owner brief) - authoritative for owner constraints.
2. Primary sources (vendor PDFs, SMPP specifications, RFC texts, crates.io API output).
3. The work plan `.omo/plans/dinstar-smpp-gw.md` and the curated digests in `../`.
4. Anything in this directory.

Known problems found during review:

- `dinstar/*`: the claims "SMPP over TLS is not supported", "port selection via routing
  rules", "enquire_link timeouts after ~15-30 min" and "default SMPP port 2775" carry **no
  citation**. Treat them as open questions (owner brief section 4 and section 7).
  The recommendation "HTTP API for day 1" **violates the owner constraint** (no web UI
  credentials outside the gateway) and is rejected.
- `channels-ci/VERSIONS.md`: "WhatsApp Cloud API v20.0" is marked UNVERIFIED by the agent
  itself and is very likely stale. `ci.yml.draft` and `Cargo.toml.template` were written
  into the project root without being requested and were moved here; they are **not**
  the project's CI or manifest. The plan defines those.
- `channels-ci/*`: "rustls is pure Rust, C-free" is wrong for the default `aws-lc-rs`
  provider (AWS-LC is C/assembly). See the plan's crypto section.
- `crates/CRATE_VETTING_REPORT.md` (written into `~` unasked, moved here): its claim that
  post-quantum key exchange needs rustls 0.24 is contradicted by the PQ research (rustls
  0.23.49 with `aws-lc-rs` ships X25519MLKEM768 by default); its "no C dependencies in the
  final stack" contradicts its own rustls/aws-lc-rs choice. Versions in the plan were
  re-verified live against the crates.io API on 2026-12-15 by the planner.
- `specs/*`: page counts ("SMPP v3.4: 10 pages") are wrong, and the statement that this
  project is the SMPP **server** is wrong: the Dinstar gateway is the SMPP server and this
  project binds to it as an ESME client (owner brief, section 2). No 3GPP spec was
  downloaded by the agent; the planner fetched ETSI TS 123 038 / 123 040 V19.0.0.
