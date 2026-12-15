---
slug: dinstar-smpp-gw
status: plan-approved
intent: clear
review_required: true
plan_path: .omo/plans/dinstar-smpp-gw.md
plan_sha256: c06a7f6bb2ec9617e668d062e2e6d17954a99fcd0198090ee009252c5b785d16
review_round_id: r5-20261216-dsgw
round_status: complete
pending-action: none (hand off; owner starts $ulw-execute dinstar-smpp-gw)
review:
  momus:
    status: approved
    workspace_root: /home/andrico/dinstar-smpp-gw
    runtime_home: null
    target: .omo/plans/dinstar-smpp-gw.md
    round_id: r5-20261216-dsgw
    plan_sha256: c06a7f6bb2ec9617e668d062e2e6d17954a99fcd0198090ee009252c5b785d16
    launch_id: momus-r5-dsgw
    session: ses_d8455a33dffei4EaFexPaPCK8f
    result: OKAY (R4-B1 closed; notes only)
  independent:
    status: approved
    workspace_root: /home/andrico/dinstar-smpp-gw
    runtime_home: null
    target: .omo/plans/dinstar-smpp-gw.md
    round_id: r5-20261216-dsgw
    plan_sha256: c06a7f6bb2ec9617e668d062e2e6d17954a99fcd0198090ee009252c5b785d16
    launch_id: oracle-r5-dsgw
    session: ses_d8455cc6dffeGcvK5amXPAPWsS
    result: OKAY (R4-B1 closed; no new blockers; convergence reached)
convergence_ledger:
  rounds: 1
  round1: {momus: REJECT (ses_d847f79dfffeSqhgfa6GSQm9rM), oracle: REJECT (ses_d847f35abffeWvGttDFeuNoEuL), plan_sha256: 0e70eaf8...552e}
  accepted_blockers (frozen after round 1):
    - L1 Landlock applied before verify() re-reads /proc/self/status; import/check-config/probe rulesets incomplete (Momus 1, Oracle 1) -> fixed §R10.1 swap + §R10.2
    - L2 Wave-4 seams undefined (ReceiptEvent, Messenger::is_paused, drain_pending_dlr_for) (Momus 2) -> fixed: todo 22 adds paused.rs, wake.rs, audit.rs; store dlr API; todo 28/29/30/32 rewired
    - L3 IS-4 audit clause undelivered (Momus 3) -> fixed §R11.6 + todo 29 (k), todo 31 (k), success row IS-4
    - L4 Throttled on segment k>1 resends accepted segments (Oracle 2) -> fixed §R7.1 + todo 29 (i),(j)
    - L5 age default-features=false lacks x25519 (Oracle 3) -> fixed §R2 features ["legacy"]
    - L6 architecture test needs cargo metadata/process spawn (Oracle 4) -> fixed: toml-parse Cargo.toml
    - L7 data_coding masking contradicts S5 4.7.7 (Oracle 5) -> fixed §R4.10 + todo 28 (l)
    - L8 clone3 allowed bypasses namespace ban (Oracle 6) -> fixed: ENOSYS rule + jq checks
    - L9 receipts acked without being stored (Oracle 7) -> fixed: pending_dlr in record_deliver txn, Notify wake
  notes folded: wave table; todo 37->36; masking rule/test (8 stars, first digit); message_state table 4-50 incl SKIPPED; system_id 15; exclusions 29-2=27; OR-6 nightly rustfmt (owner approved); testkit deps; e2e post-hardening entry run_daemon + Harden trait in TestEnv; ci-local/lint-policy tolerate missing fuzz/; TL;DR three overlays; docs/research/README create; backoff equal-jitter formula + injected JitterSource; observer static/ffdhe/fips/component group; PQ fallback 3 consecutive resets + documented downgrade; probe TLV redaction; duplicate-crate batch in todo 4; check-config 24-line summary; Retry CAS inside ingest_update txn; Delivering crash recovery + IS-1 wording; esm_class 0x20/0x08/0x10.
  notes not folded: none material
  round2: {momus: OKAY (ses_d84651f3dffefSSQkJ9k5iSPQi; L1-L9 closed), oracle: REJECT (ses_d8464dfa2ffenDQLn6wY2v75hn; L4 OPEN - window>1 lets segments of one message overlap), plan_sha256: 331eb472...e9e7}
  round2 fixes: L4 strict in-order segments per message (§R7.1, todo 29 + tests (l)); notes folded: complete store API for waves 4-5 in todo 19 (no wave-4 store edits), core manifest deps up-front in todo 22, Messenger signatures, DlrWake/InboundPipeline signatures, equal-jitter wording in todo 23, TS 23.038 citation + latin1 unpacked, receipts never downgrade final state, Retry re-authorization + audit retry=true (todo 31, test 29(m)), toml/rcgen in §R2, run_daemon entry in todo 33, throttle-resume Unknown after outbound_pending_ttl, data_dir creation before Landlock.
  round3: {momus: OKAY (ses_d845df565ffeYB4XclnpLoboE5; L4 closed), oracle: REJECT (ses_d845e27c8ffeXikYJDsQd0jdgP; L4 closed; new regressions R3-B1 core deps list missing dsgw-testkit dev-dep + dsgw-smpp-codec, R3-B2 throttle-resume->Unknown rule had no loop step/test), plan_sha256: 544e1cc5...030e}
  round3 fixes: R3-B1 todo 22 deps list (+codec, tls, dev testkit/tempfile/proptest/tokio test-util), architecture test scoped to [dependencies]; R3-B2 todo 29 loop expiry step + test (m) + store list_throttle_resume_older_than; notes: OutboundPipeline dlr_wake param, get_outbound(id), store-edit wording (export.rs), todo 35 wording, backoff exponent cap 16, apply_receipt monotonic, FakeTransport deferred responses, export fails if data_dir missing, step 3 creates data_dir.
  round4: {momus: OKAY (ses_d8459c0e5ffe36icH2uzagjK4o; R3-B1/B2 closed), oracle: REJECT (ses_d8459f4c1ffecNoRbCwGmlsZDd; R3-B1/B2 closed; new R4-B1 serde_json dev-dep missing for FakeBotApi scripts in todos 31/32), plan_sha256: 77d72a00...8334}
  round4 fixes: R4-B1 serde_json + tracing-subscriber dev-deps in todo 22; dev-dep cfg(test) shims (machete-safe); pause_started_at persisted for throttle-resume expiry; step 3 order (create data_dir after reading config).
  round5: {momus: OKAY (ses_d8455a33dffei4EaFexPaPCK8f), oracle: OKAY (ses_d8455cc6dffeGcvK5amXPAPWsS), plan_sha256: c06a7f6bb2ec9617e668d062e2e6d17954a99fcd0198090ee009252c5b785d16} -> CONVERGED; live re-hash before handoff MATCH.
  final non-blocking notes for the executor (not folded, to keep approvals valid): todo 29 line 'persist (accepted ids, k, reference)' must also pass pause_started_at + not_before (signature in todo 19 is authoritative); audit log-capture tests 31(k) must run on a current-thread tokio runtime (set_default is thread-local); if dsgw-telegram's BotClient::new takes secrecy::SecretString, todo 22 must add `secrecy` to dsgw-core dev-deps (decide when todo 20 fixes the API); §R2 'used by' columns for serde_json/tracing-subscriber omit the core dev-dep use (cosmetic); integration tests under crates/dsgw-core/tests/ would need their own `use <dep> as _;` lines.
  total rounds: 5; total accepted blockers closed: 9 (L1-L9) + 3 regressions (R3-B1, R3-B2, R4-B1).
approach: SMPP-first ESME bridge (own v5-superset codec + session) to Telegram Bot API (own client), probe-gated transport choice (legacy TCP API fallback), at-most-once outbound, line+user isolation, encrypted redb store, unified rustls/aws-lc-rs PQ policy, hardened rootless container; 48 todos + F1-F4.
---

# Draft: dinstar-smpp-gw

## Affected user and ideal state
<!-- Who this output touches (a customer, another programmer, a program or agent consuming it - often more than one) and how each uses it today and will use it after. -->
<!-- IS-n | property of the ideal state: nothing snags, feels odd, regresses, or degrades for them | reason -->
<!-- GAP-n | difference between IS-n and today | reason | closed by todo(s) -->

## Components (topology ledger)
<!-- Lock the SHAPE before depth. One row per top-level component that can succeed or fail independently. -->
<!-- id | outcome (one line) | status: active|deferred | evidence path -->

## Open assumptions (announced defaults)
<!-- Record any default you adopt instead of asking, so the user can veto it at the gate. -->
<!-- assumption | adopted default | rationale | reversible? -->

## Findings (cited - path:lines)

- Hindsight bank `opencode::dinstar-smpp-gw` created (plugin derives id = `opencode::<basename>`; dir is not a git repo yet). 68 RFCs retained (async, doc ids `rfcNNNN`), owner brief retained (`owner-brief-dinstar-uc2000-ve-4g`), 6 PDFs via files/retain (SMPP 3.3/3.4/5.0, Dinstar manual EN 20p, datasheet, ZH manual V2.1).
- OWNER BRIEF (authoritative): docs/research/dinstar-uc2000-ve-4g-brief.md. Gateway = SMPP SERVER (we are ESME client); SMPP has separate port+password, enabling needs device restart (maintenance window). HTTP API uses WEB-UI creds -> FORBIDDEN to store -> no HTTP send, no USSD/get_port_info/CDR. Push events unauthenticated (only `sn`) -> receiver must be network-isolated. Two SIMs, different purposes -> sender SIM selection via SMPP UNKNOWN (likely SMS Routing, manual 4.8.3) = KEY RISK, must be tested on device first. Constraints: don't touch voice/SIP config; diagnostics output <= one screen or to file.
- Guidelines repo cloned /tmp/opencode/refs/rust-guidelines (tracks 1.100). Core §9 profile (4 tables incl [workspace.lints.cargo]), clippy.toml sample, deny.toml sample, .cargo/config.toml (build.warnings=deny, global-min-publish-age="3 days", incompatible-publish-age="deny"), §12: no rust-toolchain.toml pin, rust-version=latest stable, gate tools pinned (cargo-deny/audit/vet), YAML versions quoted. Overlay contract README:44-59; project overlay format overlays/projects/kpasswd-rs.md, rmcp-server-kit.md (vendors docs/rust-guidelines + SHA256SUMS). Domain overlay http-services.md applies to ANY HTTP listener (health/metrics/push receiver!). WATCH: Cargo 1.101 2026-12-24 removes dead_code_pub_in_binary FP.
- krb-passwd-ui privileges: crates/portal/src/privileges.rs (not a separate crate): refuse if any of uid/euid/suid/fsuid==0 (gid 0 allowed for OpenShift); clear caps order Ambient,Bounding(best-effort EPERM),Inheritable,Effective,Permitted via `caps` 0.5; nix prctl set_no_new_privs; re-read /proc/self/status verify all caps 0, NNP=1, Threads==1; called first in main() before logging and before tokio Builder::build (caps are per-thread); no #[tokio::main]; source_guards.rs tests; port floor >=1024; failures -> stderr + ExitCode::FAILURE. Design doc docs/startup-privilege-drop-plan.md.
- sip2tg: Telegram via grammers =0.12.0 MTProto USER session (calls only, no messaging, no Bot API); config-rs 0.15 + SIP2TG_ env `__` separator; tracing JSON + ScrubbingMakeWriter; distroless/cc-debian13:nonroot; systemd hardening; deny.toml bans; NOT the guidelines' exact profile (uses forbid tier, test carve-outs in clippy.toml which the guidelines forbid) -> do not copy its lints; copy core §9 instead.
- PQ (claims, verify in spike): RFC 10024 (Aug 2026) X25519MLKEM768/SecP256r1MLKEM768/SecP384r1MLKEM1024; RFC 9846 TLS1.3bis; RFC 9954 hybrid design; RFC 9881 ML-DSA X.509; RFC 9935/9936 ML-KEM X.509/CMS (all fetched & verified exist). rustls 0.23.49 aws-lc-rs default X25519MLKEM768 (claim). Claim: api.telegram.org ~17% RST with PQ ClientHello (tdlib/telegram-bot-api#896) -> needs fallback/verification. MTProto: no PQ. Dinstar SMPP: plaintext TCP (TLS undocumented). Symmetric at-rest 256-bit = PQ-safe.
- Agent raw artifacts moved to docs/research/agent-raw/ (librarian wrote ci.yml/Cargo.toml.template into root unasked).

## Decisions (with rationale)

Owner answers 2026-12-16 (two question rounds; recorded in Hindsight doc `owner-decisions-2026-12-16`):
- D1 SMPP: own codec + own ESME session, TDD. Codec = SMPP v5.0 PDU/TLV superset; bind interface_version 0x50, read sc_interface_version; absent/0x34 -> v3.4 rules, no unknown TLVs sent (S5 §2.11). Gateway = SMPP server only (manual p.36).
- D2 Dinstar transport: SMPP in P0; legacy "Old Version" TCP API (gateway connects to bridge; own API user/password; explicit port both ways; SIM status; USSD) fully specified, BUILT ONLY IF probe shows deliver_sm lacks receiving-port identity. API modes are an exclusive radio (manual p.36) -> no SMPP+push combo expected.
- D3 Telegram: Bot API, own typed client on reqwest+rustls, long polling (no webhook ingress), optional HTTP/SOCKS5 proxy.
- D4 Isolation = BOTH: by SIM line AND per Telegram user (conversation owned by one user; line owner receives unowned inbound). Destinations per (user,line): DM reply-to mode or forum supergroup topic-per-number mode, configurable; chat shared by lines only with explicit opt-in; forum groups guarded (membership guard).
- D5 SIM selection opt-in per configured Telegram user (default off), sticky + explicit, knobs. Up to 8 SIMs typical; port index 0..=31.
- D6 Inbound path decided by device probe (probe subcommand built in wave 1; owner runs it in maintenance windows).
- D7 Send authorization: allowlisted Telegram user ids + destination number prefixes (+ rate limits).
- D8 TLS provider aws-lc-rs (owner accepted C/asm inside provider).
- D9 Encryption "both": unified crypto policy for every TLS link + at-rest AEAD of the store + streaming AEAD (age format) for exports/backups.
- D10 Retention minimal by default; N-day history opt-in per line/number.
- D11 Podman rootless + Quadlet; amd64 + arm64 images; GHCR on tags, cosign keyless, CycloneDX SBOM.
- D12 CI: scripts/ci-local.sh first (pre-push), GitHub Actions after; minimise minutes.
- D13 Logs P0: stdout (JSON/text) + syslog RFC 5424 (UDP/TCP/TLS). OTLP not P0/P1 (seam only).
- D14 Health/metrics listener on separate port (http-services overlay applies).
- D15 Toolchain: guidelines (rust-version = "1.100", no rust-toolchain.toml; bump on 1.101).
- D16 Overlays in andrico21/rust-guidelines; planner drafts now in /home/andrico/rust-guidelines on a branch, uncommitted, owner reviews.
- D17 License MIT OR Apache-2.0.
- D18 Outbound crash semantics: at-most-once; in-flight at crash -> state Unknown + Telegram Retry button.
- D19 Pre-approved exceptions: semver-checks non-blocking; nightly only for fuzz job/script; gate tools at latest pins (cargo-deny 0.22.3, cargo-audit 0.23.0, cargo-vet 0.10.5); guideline-sanctioned #[expect] patterns. Anything else -> executor stops and asks owner.
- Approval: the owner's original request is "create the plan, validated by all critics"; both question rounds answered -> plan writing authorized (no separate gate turn).

## Scope IN

## Scope OUT (Must NOT have)

## Open questions

## Approval gate
status: approved (owner's original request = create plan validated by critics; question rounds 1-3 answered 2026-12-16)
<!-- When exploration is exhausted and unknowns are answered, set status: awaiting-approval. -->
<!-- That durable record is the loop guard: on a later turn read it and resume at the gate instead of re-running exploration. -->

## Metis (2026-12-16, ses_d849f2341ffeWHzJ8HhppcLEMR)
Blockers B1-B5 and majors M1-M21 folded into plan (B1 transport swap §R14/§R15; B2 -> owner chose "decide each change later" -> gates G1-G4; B3 §R6.4; B4 §R7.1; B5 §R4.13). Executor failure points 1-44 folded into §R18, todo 4 spike, and per-todo MUST NOT lines.
Owner answer round 3: gateway changes = decide each later (runbook + gates); probe test numbers = owner fills probe config.
Senthan/dinstar-sms-api reviewed -> findings F9.
