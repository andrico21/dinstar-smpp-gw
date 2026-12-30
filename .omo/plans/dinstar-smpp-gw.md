# dinstar-smpp-gw - Work Plan

## TL;DR (For humans)

**Who this is for and what changes for them:**
- **You, the owner:** your Dinstar gateway's SMS go to Telegram, and you can answer them from Telegram. Each SIM line and each Telegram user sees only their own conversations.
- **Your correspondents:** they never get an SMS twice.
- **The developer AI that builds this:** a workspace that is strict and checked automatically from the first commit.

**What you'll get:**
- One small hardened program in a locked-down rootless container. It talks to the gateway over SMPP and to Telegram through its bot interface, handling Cyrillic and emoji, long messages, delivery status and a Retry button.
- Flexible logging (screen plus syslog), health and metrics, encrypted storage, and post-quantum protected backups.
- A device "probe" tool with a step-by-step runbook, so you can see exactly how your gateway behaves before deciding on each gateway change.

**Why this approach:**
- The gateway documents almost nothing about its SMPP behaviour, and its API modes are mutually exclusive. So the plan measures the real device first and picks the transport from evidence. If SMPP cannot tell which SIM received a message, it falls back to Dinstar's older TCP interface, which uses its own credentials and keeps your web-UI password out of everything.
- Sending is "at most once": if the connection breaks mid-send, the message is marked "unknown" with a Retry button instead of being resent blindly.

**What it will NOT do:**
- It never uses or stores the gateway's web-UI password, and never changes gateway or voice settings by itself.
- No email, WhatsApp, REST, SIP or high availability yet, only clean extension points and design notes.
- No message text and no unmasked phone number ever appears in logs.

**Effort:** XL
**Risk:** Medium - driven by unknown device behaviour (SIM identity over SMPP, encodings), which the early probe and a possible transport switch contain.
**Decisions to sanity-check:**
- Outbound SMS default to UCS-2 (70 chars per SMS) until the probe proves the gateway's 7-bit handling.
- The inbound dedup window of 10 minutes can merge two identical texts sent within 10 minutes.
- Two Telegram users never share a chat; forum groups must contain only their owner and the bot (strangers are kicked).
- Licence allowlist additions: `CDLA-Permissive-2.0` (root certificates), `Apache-2.0 WITH LLVM-exception`, `MIT-0`, `CC0-1.0`.
- Retention defaults: bodies deleted after delivery, routing metadata 30 days, opt-in history per line or number.
- The three new guideline overlays (plus the README table rows) are drafted in your rust-guidelines repository (branch `dinstar-smpp-gw-overlays`, uncommitted) for your review.

Your next move: start execution with `$ulw-execute dinstar-smpp-gw` once you're happy. Owner gates are built in: G1-G4 for gateway changes, plus the overlay review, the exception rulings and the probe decision. Full execution detail follows below.

---

> TL;DR (machine): XL, risk Medium; 48 implementation todos (41 standard incl. e2e todo 48, 3 conditional on the device probe 42-44, owner gate 27, owner overlay gate 45, date-gated 46, final gate 47) + F1-F4; deliverables: an 11-crate strict Rust workspace, an SMPP v5-superset codec and ESME session, a Telegram Bot API bridge with line/user isolation and at-most-once sending, a hardened rootless container with seccomp/Quadlet, a device probe + runbook, local-first CI + SHA-pinned GitHub workflows.

## Scope
### Affected user and ideal state

**Affected users and how they use the result:**

- **Owner/operator** (andrico21). Today the Dinstar UC2000-VE-4G handles voice/SIP only and SMS lives in the gateway web UI. After this work the owner:
  - deploys one hardened rootless Podman container;
  - configures it with one TOML file plus Podman secrets;
  - runs a device probe in a maintenance window, then reads one screen of results;
  - decides each gateway change themselves;
  - watches logs (stdout JSON + syslog) and metrics.
- **Telegram users** (the owner and other allowlisted accounts):
  - receive the SMS of the SIM lines they are entitled to, in their own chats only;
  - reply or start SMS conversations from Telegram, with Unicode (Cyrillic, emoji);
  - see delivery status as reactions.
- **SMS correspondents** (third parties): receive SMS from the SIM that the conversation belongs to. They never get a duplicate, because sending is at-most-once.
- **Implementing agent / future maintainers** (a lower-tier LLM executes this plan): work in a workspace that is strict from commit one: the full guideline lint profile, TDD, local-first CI, and an exception register the owner controls.
- **The Dinstar gateway** (peer system): must not be disturbed. The project never touches voice/SIP config, never uses web-UI credentials, and never changes gateway config without an explicit owner decision.

| Row | Statement | Reason |
| --- | --- | --- |
| IS-1 | An SMS received on any configured SIM line appears in Telegram, with sender, line and UTC time. Only the owning user's chat for that line receives it, and only once (sole exception: a crash between Telegram accepting the message and the store recording it can produce one duplicate Telegram message; never a duplicate SMS). Concatenated/long and Unicode SMS arrive as one readable text. | The core day-1 bridge value. The owner wants line and user isolation "even visibility" (D4). |
| GAP-1 | No bridge exists. SMS are only in the gateway inbox. | Nothing reaches Telegram today. |
| IS-2 | An allowlisted user can send an SMS from Telegram: by replying (direct mode), by writing in a conversation topic (forum mode), or with `/sms`. It goes out via the conversation's SIM line, gets a status reaction, and is never sent twice, including after a crash, a reconnect, a timeout or a replayed Telegram update. | Day-1 bridge value. Duplicate SMS cost money and trust (D18, Metis B3/B4). |
| GAP-2 | No send path. There is no idempotency or crash semantics. | Must be built. |
| IS-3 | Sending SIM selection is deterministic per line. Selecting a different SIM is opt-in per Telegram user (`may_select_line`) and limited to lines bound to the current chat. Replies are sticky to the conversation's line. | The two SIMs serve different purposes (owner brief section 4, D5). |
| GAP-3 | How SMPP selects a SIM is unverified (findings F3). | Needs the probe plus SMS Routing prefix steering. |
| IS-4 | Only allowlisted Telegram user ids can send, only to allowlisted destination prefixes, within per-user and per-line rate limits and daily caps. Every send attempt is audited in logs with PII masked. | Fraud and cost control (D7, Metis M17). |
| GAP-4 | No authorization model. | Must be built. |
| IS-5 | The process refuses to start as any root UID (and as GID 0 unless allowed) and drops every capability. It also sets no_new_privs and non-dumpable, applies Landlock, and runs in a read-only, seccomp-restricted, capability-free rootless container. | The owner's explicit hardening requirement. |
| GAP-5 | Nothing exists. | Must be built and tested on fixtures and in a container. |
| IS-6 | TLS to Telegram (and to syslog) uses one crypto policy: TLS 1.3, post-quantum hybrid X25519MLKEM768 preferred, the negotiated group observable in metrics. Stored message bodies and numbers are encrypted at rest. Exports/backups are streamed into age format to post-quantum hybrid recipients. | The owner wants PQ "where applicable" plus streamlined encryption (D8, D9). |
| GAP-6 | Nothing exists. | Must be built. |
| IS-7 | Logging is flexible: stdout JSON or text, plus syslog RFC 5424 over UDP/TCP/TLS. Per-target filters can be changed on SIGHUP without a restart. Message texts never appear in any log, and phone numbers appear only masked. | The owner asked for flexible logging (D13). PII safety. |
| GAP-7 | Nothing exists. | Must be built. |
| IS-8 | A health/metrics listener on its own port answers `/healthz`, `/readyz` and `/metrics`, with the http-services overlay headers. A `healthcheck` subcommand drives the container health check. | Operability (D14). |
| GAP-8 | Nothing exists. | Must be built. |
| IS-9 | Before any gateway change, the owner gets a runbook and a `probe` subcommand. It measures the real device (SMPP version, bind mode, inbound SIM identity, data_coding semantics, concatenation, DLRs, routing-prefix steering) and writes a report file, printing 24 lines or fewer. Every gateway change is an explicit owner decision (gates G1-G4). | Owner: "decide after device probe", "decide each change later". Owner brief section 8. |
| GAP-9 | The device's behaviour is unknown (findings F2-F7). | The probe and runbook must be built first. |
| IS-10 | Whichever Dinstar transport the probe selects (SMPP, or the legacy TCP API if SMPP cannot identify the receiving SIM), the bridge behaves the same for users. | D2, Metis B1: the API modes are exclusive. |
| GAP-10 | No transport abstraction, and no legacy implementation. | The transport is built behind one trait. The legacy transport is built only if gate G2 requires it. |
| IS-11 | From the first commit the workspace passes the guidelines' strictest profile (core section 9, all four tables), `build.warnings = "deny"`, cargo-deny/audit/vet, machete, rustdoc `-D warnings`, fmt and typos. `scripts/ci-local.sh` runs all of it locally before any CI minute is spent. Every exception is machine-checked against an owner-approved register. | The owner's explicit requirement, and saving CI minutes (D12, D19). |
| GAP-11 | The repository is empty. | Must be bootstrapped. |
| IS-12 | Container images are multi-arch (amd64 + arm64), static, distroless, nonroot, with digest-pinned bases. They are published to GHCR on tags only, with a cosign keyless signature and a CycloneDX SBOM. A Quadlet unit, a seccomp allowlist and an example config ship in `deploy/`. | D11. |
| GAP-12 | Nothing exists. | Must be built. |
| IS-13 | Email, WhatsApp, REST API, SIP MESSAGE, OTLP and HA can be added later without refactoring the core. The seams are the `Messenger` and `DeviceTransport` traits and the `LeaderGate` instance lock, with design notes. Nothing beyond the seams is built. | The owner asked to "keep in mind" and "scaffold HA" (P1/P2). |
| GAP-13 | No seams. | The traits plus `docs/future-channels.md` and `docs/ha.md`. |
| IS-14 | The guideline overlays the project follows live in `andrico21/rust-guidelines` (drafted on branch `dinstar-smpp-gw-overlays`). The repository's `RUST_GUIDELINES.md` pointer names them and the pinned guideline commit. | D16. |
| GAP-14 | The overlays are drafted but not yet committed by the owner. | An owner review gate, plus the pointer file. |
| IS-15 | The toolchain tracks the latest stable: `rust-version = "1.100"` now, bumped to `"1.101"` after 2026-12-24, with the `dead_code_pub_in_binary` expectations removed. | D15, guidelines section 12, Metis M19. |
| GAP-15 | Not scheduled. | A dated todo. |

### Must have
- Every IS row delivered, and proven by the QA scenario named in `## Success criteria`.
- Decisions D1-D19 (recorded in `.omo/drafts/dinstar-smpp-gw.md`, section "Decisions") are honoured exactly. The normative design is in the Execution strategy section `### Design reference (normative)`. Todos cite it as §R*n*.
- TDD: each behaviour change starts with a failing test in the same todo. Implementation and tests are one todo and one commit.
- Owner gates G1-G4 (§R14) stay owner actions. The executor prepares the material, stops, and asks. It never assumes approval.

### Must NOT have (guardrails, anti-slop, scope boundaries)
- **Credentials:** no storage, field, CLI flag, or code path for the Dinstar web-UI credentials, and no implementation of the Dinstar HTTP "New Version" API (owner constraint, brief section 3). `check-config` rejects any config key under `[gateway]` named `web_*`, `http_api*`, `admin*`, `ui_*`.
- **Gateway config:** nothing touches the gateway's configuration programmatically, and nothing touches voice/SIP. Gateway changes are owner runbook steps only.
- **Code hygiene:**
  - No `unsafe` in any first-party crate (`unsafe_code = "forbid"`).
  - No `#[allow]`/`#![allow]`. Any `#[expect]` outside the sanctioned forms needs an owner ruling in `docs/exceptions.toml` (§R3.6).
  - No `#[tokio::main]`. No `std::process::Command` / `tokio::process::Command`.
- **Explicitly out of scope:** no email/WhatsApp/REST/SIP/OTLP/HA implementation beyond the seams in §R19, and no MTProto user account (D3).
- **PII:**
  - No `parse_mode` on any Telegram send (§R6.6).
  - No message text in logs at any level. No unmasked phone number in logs or metric labels.
  - No derived `Debug` on PII types.
- **Sending safety:**
  - No automatic resend of an ambiguous submit (`Unknown`). No truncation of any SMPP field: oversize is an error.
  - No TLVs sent to a peer whose bind_resp lacked `sc_interface_version`. No `short_message` and `message_payload` in the same PDU.
- **Time and secrets:**
  - No real-time sleeps in tests (§R18.4).
  - No secrets in argv, environment, URLs in logs, or the repository. No `reqwest::Error` logged without `.without_url()`.
- **Agent-written material:**
  - No file from `docs/research/agent-raw/` is cited as evidence. `docs/research/agent-raw/dinstar/DINSTAR_UC2000-VE_FACTS.md` in particular is unreliable (Metis).
  - No "helpful" extra files at the repository root. Research subagents once wrote unrequested `ci.yml` and `Cargo.toml.template`; reject such output.

## Verification strategy
> Zero human intervention - all verification is agent-executed.
- Test decision: **TDD** (owner requirement). Frameworks:
  - the built-in `#[test]` / `#[tokio::test]` (tokio `test-util` feature for `start_paused`);
  - `proptest` 1.12 (properties);
  - `cargo-nextest` 0.9.154 (runner) plus `cargo test --doc`;
  - `cargo-fuzz` 0.13.2 on a dated nightly (fuzz only, owner ruling 2);
  - `cargo-mutants` 27.1.0 (scheduled).
- Test tiers (§R18):
  - **T1** unit and property tests, in-crate;
  - **T2** integration with in-process fakes (`dsgw-testkit`: fake SMSC over `tokio::io::duplex` or loopback, fake Bot API on axum);
  - **T3** container smoke under the shipped seccomp profile (`scripts/container-smoke.sh`, rootless Podman 5.7);
  - **T4** live device and Telegram (owner-run `probe` only, never in CI).
- The only human-involved steps are owner gates G1-G4 (§R14) and the overlay review (todo 45). Each produces a file artifact that the next todo verifies mechanically.
- Evidence: `.omo/evidence/task-<N>-dinstar-smpp-gw.<ext>` for every todo (command transcript, test output, report files). The executor writes the exact command plus its exit code into the evidence file.
- Every todo's acceptance criteria include, implicitly:
  - `scripts/ci-local.sh --quick` exits 0 (fmt, lint-policy, clippy full profile, nextest, doc tests);
  - `lsp_diagnostics` is clean on the changed files.
- Wave-end todos run `scripts/ci-local.sh` (the full gate).

## Execution strategy
### Parallel execution waves
> Two todos share a wave unless one reads what the other produces or both write the same file, generated artifact, schema, port or branch; shared setup (install, codegen, fixture, test server) is ONE todo the others depend on; every edge names its reason.

| Wave | Todos | Theme |
| --- | --- | --- |
| 0 | 1 -> 2 -> 4; 3, 5, 6 after 1 (parallel with 2) | Bootstrap, gate scripts, refs, spikes (lint traps, musl + aws-lc-rs, TLS/PQ + age) |
| 1 | codec chain 7 -> 8 -> 9 -> 10 -> 11 (same files, sequential); in parallel: 12 -> 13 -> 14; 15 -> 17 -> 18; 16 | Sans-IO libraries |
| 2 | 21 (after 11); 19, 22 (after 14); 20 (after 15 + 21); 23 (after 11 + 15 + 21) | Store, testkit fakes, Bot API client, domain config + seams, SMPP session |
| 3 | 24 (after 16, 17, 22) -> 25 -> 26 | Binary skeleton + startup order, **probe** (shipped early), owner runbook |
| Gate | 27 (owner G1/G2, optionally G3) | Device probe on the real gateway; transport decision record |
| 4 | 28, 29, 30, 31 in parallel; 32 after 31 | Inbound, outbound, DLR, Telegram UX/ingest, membership guard |
| 5 | 33 -> 48; 34, 35 after 33; 36 after 27 + 33 | Daemon assembly, end-to-end proof, export/import, retention, device defaults |
| 6 | 37 -> 38 -> 39; 40 after 37 + 38; 41 after 33-39 | Container, seccomp + smoke, Quadlet, GitHub workflows, docs |
| C | 42 -> 43 (only if decision 0001 = Legacy); 44 (only if TRX rejected) | Conditional transports |
| 7 | 45 (owner overlay review; any time after 2), 46 (date-gated >= 2026-12-24), 47 (final gate) | Guidelines pin, toolchain bump, final gate |

### Dependency matrix
| Todo | Writes (files, shared state) | Depends on (reason) | Blocks |
| --- | --- | --- | --- |
| 1 | root manifests and configs, crate skeletons, `RUST_GUIDELINES.md` | - | all |
| 2 | `scripts/*`, `docs/exceptions.toml`, `supply-chain/` | 1 (the workspace exists) | 4, 7-47 (the gate) |
| 3 | `scripts/fetch-refs.sh`, `docs/references.md`, `docs/refs/` (untracked) | 1 | 7-14 (spec texts) |
| 4 | `docs/research/lint-trap-spike.md`, register entries | 2 (lint-policy script, register) | 7-48 (proven patterns) |
| 5 | `docs/research/build-spike.md`, `deploy/Containerfile.draft` | 1 | 26 (probe build), 37 |
| 6 | `docs/research/tls-age-spike.md` | 1 | 15, 34 |
| 7 | `dsgw-smpp-codec/src/{lib,header,command,status,primitives,tlv,sequence,error,pdu}.rs` | 2, 3, 4 | 8 |
| 8 | `dsgw-smpp-codec/src/pdu/session.rs`, `pdu.rs` | 7 (types, `pdu.rs`) | 9 |
| 9 | `dsgw-smpp-codec/src/pdu/message.rs`, `pdu.rs` | 8 (same `pdu.rs`) | 10 |
| 10 | `dsgw-smpp-codec/src/pdu/ancillary.rs`, `pdu.rs` | 9 (same `pdu.rs`) | 11 |
| 11 | `dsgw-smpp-codec/tests/**`, `fuzz/**` | 10 (all PDUs exist) | 21, 23 |
| 12 | `dsgw-sms/src/{gsm7,ucs2}.rs`, `lib.rs` | 2, 3, 4 | 13 |
| 13 | `dsgw-sms/src/{segment,udh,reassembly}.rs` | 12 (codecs; same `lib.rs`) | 28, 29 |
| 14 | `dsgw-sms/src/{address,text,receipt,render}.rs` | 2, 4, 13 (same `lib.rs`; sequential after 13) | 19, 22, 28, 30 |
| 15 | `dsgw-tls/**` | 4, 6 (trait facts) | 17, 20, 23 |
| 16 | `dsgw-harden/**` | 4 | 24 |
| 17 | `dsgw-observe/src/{lib,logging,syslog}.rs` | 4, 15 (syslog TLS config) | 18, 24 |
| 18 | `dsgw-observe/src/metrics.rs`, `lib.rs` | 17 (same `lib.rs`) | 33 |
| 19 | `dsgw-store/**` (except `export.rs`) | 4, 14 (record types) | 28-35 |
| 20 | `dsgw-telegram/**` | 4, 15 (TLS configs), 21 (FakeBotApi for tests) | 31, 32 |
| 21 | `dsgw-testkit/**` (lib) | 11 (codec for FakeSmsc) | 20, 23, 25, 28-33, 48, 38 |
| 22 | `dsgw-core/Cargo.toml` (all core dependencies added up-front), `dsgw-core/src/{lib,config,model,authz,resolve,transport,messenger,fakes,paused,wake,audit}.rs` + empty module files, `deploy/config.example.toml` | 14 (types) | 24, 28-32 |
| 23 | `dsgw-smpp/**` | 11, 15, 21 | 25, 28-30 |
| 24 | `dinstar-smpp-gw/src/{lib,main,cli,config_load}.rs`, `tests/cli.rs` | 16, 17, 22 | 25, 33 |
| 25 | `dinstar-smpp-gw/src/probe/**` | 23 (frame codec), 24 (startup, config) | 26, 27 |
| 26 | `docs/device-runbook.md`, `deploy/probe.example.toml` | 5 (build recipe), 25 (CLI surface) | 27 |
| 27 | `docs/decisions/0001-*` | 26 + owner actions G1/G2 | 36, 42, 43, 44 |
| 28 | `dsgw-core/src/{inbound,transport_smpp}.rs` | 13, 19, 21, 22, 23 | 33, 35, 48 |
| 29 | `dsgw-core/src/outbound.rs` | 13, 19, 21, 22, 23 | 33, 35, 48 |
| 30 | `dsgw-core/src/dlr.rs` | 14, 19, 21, 22 | 33, 35, 48 |
| 31 | `dsgw-core/src/telegram_ui.rs` (+ `TelegramMessenger`) | 19, 20, 21, 22 | 32, 33, 48 |
| 32 | `dsgw-core/src/guard.rs` | 20, 21, 22, 31 (`TelegramMessenger`) | 33, 48 |
| 33 | `dinstar-smpp-gw/src/{run,health,signals,supervise}.rs`, `tests/{source_guards,architecture}.rs` | 16, 17, 18, 24, 28-32 | 34-41, 48 |
| 48 | `dinstar-smpp-gw/tests/e2e.rs` | 33 (daemon) | 47 |
| 34 | `dsgw-store/src/export.rs`, export/import subcommands | 6 (age outcome), 19, 33 | 38 |
| 35 | `dsgw-core/src/retention.rs` (+ minimal calls in 28-30 files) | 19, 28-30, 33 | 38 |
| 36 | config defaults, `deploy/config.example.toml`, golden fixtures | 27 (decision), 33 | 38 |
| 37 | `deploy/Containerfile`, `.containerignore` | 5, 33 | 38, 40 |
| 38 | `deploy/seccomp.json`, `deploy/seccomp.md`, `scripts/container-smoke.sh`, `dsgw-testkit` bin `dsgw-fakes` | 21, 33-37 | 39, 40, 41 |
| 39 | `deploy/quadlet/**` | 38 (profile path, flags proven) | 41 |
| 40 | `.github/**` | 2, 37, 38 | 47 |
| 41 | `README.md`, `docs/*.md` | 33-39 | 47 |
| 42 | `dsgw-dinstar-legacy/**`, `probe/legacy.rs`, fuzz target | 27 = Legacy + owner G1' | 43 |
| 43 | `dsgw-core/src/transport_legacy.rs`, config, smoke/e2e variants | 42 | 47 |
| 44 | `dsgw-smpp/src/pair.rs` | 27 = TRX rejected | 47 |
| 45 | `RUST_GUIDELINES.md`, lint-policy pin | 2 + owner commit in the guidelines repo | 47 |
| 46 | `Cargo.toml` (`rust-version`), removed expects, register | date >= 2026-12-24 with 1.101 stable | 47 (if landed first) |
| 47 | `.omo/evidence/final-summary.md` | all active todos | F1-F4 |

### Design reference (normative)

Todos cite these sections. When a todo and a section disagree, the section wins. Report the conflict in the evidence file.

#### §R0 Sources and precedence
1. Owner brief: `docs/research/dinstar-uc2000-ve-4g-brief.md` (authoritative for owner constraints).
2. Owner decisions D1-D19: `.omo/drafts/dinstar-smpp-gw.md` ("Decisions"); also Hindsight document `owner-decisions-2026-12-16`.
3. This plan.
4. Primary specifications, fetched by `scripts/fetch-refs.sh` (todo 3) into the gitignored `docs/refs/`, with these SHA-256:
   - `SMPP_v5.pdf` (`42c0f77c05fd6f6f4ca2e4802825021c946315b312cea457ea14a1254ad0ba42`), URL `https://smpp.org/SMPP_v5.pdf`.
   - `SMPP_v3_4_Issue1_2.pdf` (`c29f4d7461ddca08fd58db1f716610a2b3f36f9c0f2620bf4f5ea9b698f0912b`), `https://smpp.org/SMPP_v3_4_Issue1_2.pdf`. This is the source of the delivery-receipt format, Appendix B.
   - `ts_123038v190000p.pdf` (`68c74cd0ef9233e4347e73104f1626ea9a1528b458afc4b129090bf8b4c40bc6`), `https://www.etsi.org/deliver/etsi_ts/123000_123099/123038/19.00.00_60/ts_123038v190000p.pdf`.
   - `ts_123040v190000p.pdf` (`5c467e4bfe8dbaf020f384cd407a208b3d38d96d640ef5cf6a8a100f29791eeb`), `https://www.etsi.org/deliver/etsi_ts/123000_123099/123040/19.00.00_60/ts_123040v190000p.pdf`.
   - Dinstar manual V3.3 (`e32ecb01557998a2b3aa18c2b8bc24692b226a3c38a2d6bff928539246a81e4b`), `https://dinstar.ar/wp-content/uploads/2024/01/UC2000-VEVFVG_GSM-_LTE_VoIP_Gateway_User_Manual.pdf`.
   - IETF RFCs from `https://www.rfc-editor.org/rfc/rfc<N>.txt`. RFC 5424/5425/5426/6587 (syslog), RFC 3629 (UTF-8), RFC 2781 (UTF-16), RFC 9846 (TLS 1.3), RFC 10024 (hybrid ML-KEM groups), RFC 9325 (TLS BCP), RFC 3966 (tel URI), RFC 9457 (problem details, future REST).
5. Planner digest `docs/research/dinstar-smpp-findings.md` (F1-F9).
6. The Hindsight bank `opencode::dinstar-smpp-gw` holds all of the above for recall.
7. Never use `docs/research/agent-raw/**` as evidence.
8. Guidelines: `andrico21/rust-guidelines` at commit `5e41bd93dde2791de21dd30ffebe1a98363c5ec4` (core), plus the overlay drafts on local branch `dinstar-smpp-gw-overlays` in `/home/andrico/rust-guidelines`.
   - Load order: core -> `overlays/domains/binary-wire-protocols.md` -> `overlays/domains/hardened-linux-daemons.md` -> `overlays/domains/http-services.md` -> `overlays/projects/dinstar-smpp-gw.md`.
   - Core section numbers cited below refer to that commit's `RUST_GUIDELINES.md`.

#### §R1 Workspace layout and crate responsibilities
Repository root `/home/andrico/dinstar-smpp-gw` (git repo initialised by todo 1; remote `github.com/andrico21/dinstar-smpp-gw`, created by the owner when CI is wanted). All members: edition 2024, `rust-version.workspace = true`, `license = "MIT OR Apache-2.0"`, `publish = false`, `[lints] workspace = true`.

| Crate (path `crates/<name>`) | Kind | Responsibility | May depend on (first-party) |
| --- | --- | --- | --- |
| `dsgw-smpp-codec` | lib | Sans-IO SMPP v5.0 PDU/TLV encode/decode (superset of 3.4). No tokio, no logging of payloads. | - |
| `dsgw-sms` | lib | Text model: GSM 03.38 7-bit, UCS-2/UTF-16, segmentation, UDH/SAR, reassembly, delivery-receipt text parser, `Address`/`MsisdnE164`, Telegram-safe text sanitizer and splitter | - |
| `dsgw-tls` | lib | The single crypto policy: rustls `ClientConfig` builder (aws-lc-rs), PQ modes, root stores, kx observer metrics, PQ-fallback classifier | - |
| `dsgw-harden` | lib | Privilege floor (refuse/drop/verify), Landlock rulesets, `/proc/self/status` parser | - |
| `dsgw-observe` | lib | Logging init (stdout JSON/text, reloadable filter), RFC 5424 syslog sink (UDP/TCP/TLS), metrics registry | `dsgw-tls` |
| `dsgw-store` | lib | redb store, AEAD envelope, blind indexes, typed repositories, retention primitives, export/import (age) | `dsgw-sms` (types) |
| `dsgw-telegram` | lib | Typed Bot API subset client, rate limiter, long-poll loop primitives | `dsgw-tls` |
| `dsgw-smpp` | lib | Tokio ESME session: framing, bind/negotiation, window, timers, reconnect, events | `dsgw-smpp-codec`, `dsgw-tls` |
| `dsgw-core` | lib | Domain config/model, authorization, routing/isolation, pipelines (inbound, outbound, DLR), Telegram UX, membership guard, retention sweeper, `DeviceTransport`/`Messenger` traits, `LeaderGate` | all libs above |
| `dsgw-testkit` | lib + bin `dsgw-fakes` | Test-only fakes: `FakeSmsc`, `FakeBotApi` (plain `serde_json::Value`), fixtures; bin used by the container smoke | `dsgw-smpp-codec` only |
| `dinstar-smpp-gw` | bin | CLI (`run`, `check-config`, `healthcheck`, `probe`, `export`, `import`, `version`), config loading, startup ordering, supervision, health/metrics HTTP | all |
| `dsgw-dinstar-legacy` | lib (conditional, todo 42) | Dinstar "Old Version" TCP API codec + server | - |

`fuzz/` is a separate cargo workspace (root `Cargo.toml` `exclude = ["fuzz"]`) whose `Cargo.toml` carries the four lint tables **byte-identical** to the root ones. `scripts/check-lint-policy.py` enforces this (§R3.5).

Dependency direction is enforced by a test in `dinstar-smpp-gw/tests/architecture.rs`. It parses every `crates/*/Cargo.toml` with the `toml` crate (dev-dependency; no process spawning, which `disallowed-methods` forbids) and asserts that no first-party `path` edge in `[dependencies]` (and `[build-dependencies]`) lies outside the table above. `[dev-dependencies]` are out of scope: any crate may dev-depend on `dsgw-testkit`.

#### §R2 Third-party dependencies
Versions are the latest stable on crates.io as of 2026-12-15, verified live by the planner. They are **minimums**, not pins: add each with `cargo add <crate>@<version>` so the resolver picks the newest version that has passed the 3-day cooldown (core section 10), then record the resolved version in the evidence file (Metis m4). Use `default-features = false` everywhere and enable only the listed features.

| Crate | Min version | Features | Used by | Notes |
| --- | --- | --- | --- | --- |
| tokio | 1.54.2 | `rt-multi-thread`, `net`, `io-util`, `time`, `sync`, `macros`, `signal` (dev: `test-util`) | smpp, core, telegram, observe, bin | no `full` |
| tokio-util | 0.7.20 | `codec`, `rt` | smpp, core | `CancellationToken` |
| futures-util | 0.3.34 | `sink`, `std` | smpp | `SinkExt`/`StreamExt` on `Framed` |
| bytes | 1.12.2 | `std` | codec, smpp | |
| thiserror | 2.0.21 | `std` | all libs | |
| rustls | 0.23.49 | `std`, `tls12`, `aws-lc-rs`, `logging` | tls (only crate constructing configs) | `prefer-post-quantum` NOT needed: groups set explicitly |
| tokio-rustls | 0.26.6 | `aws-lc-rs` | smpp (optional TLS), observe (syslog TLS) | |
| webpki-roots | 1.0.12 | - | tls | licence CDLA-Permissive-2.0 (deny allowlist) |
| rustls-pki-types | 1.16.0 | `std` | tls | PEM parsing via `pem` feature APIs |
| reqwest | 0.13.5 | `rustls-no-provider`, `json`, `socks` | telegram | `tls_backend_preconfigured(rustls::ClientConfig)`; no `default-tls`, no `system-proxy` |
| serde | 1.0.230 | `derive`, `std` | all | |
| serde_json | 1.0.157 | `std` | telegram, store export, probe report | |
| config | 0.15.27 | `toml` | bin | env overlay `DSGW__` |
| secrecy | 0.10.3 | - | tls, telegram, smpp, store, bin | `SecretString`, `SecretBox<[u8; 32]>` |
| zeroize | 1.9.2 | `derive` | store, bin | |
| tracing | 0.1.45 | `std`, `attributes` | all | |
| tracing-subscriber | 0.3.24 | `std`, `fmt`, `json`, `env-filter`, `registry` | observe | `reload` module (std) |
| prometheus-client | 0.26.0 | - | observe | |
| axum | 0.8.9 | `tokio`, `http1` | bin (health), testkit (fake Bot API) | |
| tower-http | 0.7.1 | `set-header` | bin | OWASP headers |
| caps | 0.5.6 | - | harden | |
| nix | 0.32.0 | `process`, `resource`, `fs` | harden | `prctl` (NNP, dumpable), `setrlimit`, `umask` |
| landlock | 0.4.8 | - | harden | |
| redb | 5.0.1 | - | store | |
| chacha20poly1305 | 0.11.0 | `alloc` (XChaCha20Poly1305) | store | |
| hkdf | 0.13.0 | - | store | |
| hmac | 0.13.0 | - | store | blind index |
| sha2 | 0.11.3 | - | store | |
| getrandom | 0.4.4 | `std` | store, smpp (jitter) | nonces, jitter |
| postcard | 1.2.0 | `alloc` | store | record serialization inside envelopes |
| age | 0.13.0 | `legacy` (with `default-features = false`; `age::x25519` recipients and identities require it, verified in age-0.13.0 `src/lib.rs` and `src/native/x25519.rs`) | store (export/import) | `age::pq` recipients (mlkem768x25519, `age1pq...`), `age::x25519` fallback |
| uuid | 1.29.3 | `v7`, `std` | store, core | |
| jiff | 1.1.1 | `std`, `tzdb-bundle-always` | sms, core | UTC by default; bundled tzdb (distroless has none) |
| unicode-segmentation | 1.14.0 | - | sms | grapheme boundaries |
| base64 | 0.23.1 | `std` | store (keys file), core (callback ids) | |
| clap | 4.6.10 | `std`, `derive`, `help`, `usage`, `error-context` | bin | |
| arc-swap | 1.9.5 | - | core, bin | reloadable authz/filters |
| proptest (dev) | 1.12.0 | `std` | codec, sms, store, core | |
| tempfile (dev) | 3.27.0 | - | store, core, bin | |
| toml (dev) | 1.2.3 | `parse`, `serde`, `std` | bin (`tests/architecture.rs`) | same major as the one `config` pulls in, to avoid a duplicate |
| rcgen (dev) | latest at `cargo add` time | `aws_lc_rs`, `pem` with `default-features = false` (its default pulls `ring`, which is banned) | tls, testkit | test certificates only |

Bans (`deny.toml [bans] deny`), reasons in comments:
- `ring` (a second crypto provider makes `ClientConfig::builder()` ambiguous; Metis 33);
- `openssl`, `openssl-sys`, `native-tls`;
- `aws-lc-fips-sys` (no FIPS build);
- `rustls-platform-verifier` is allowed only as a reqwest transitive and is never called. Verify with `cargo tree -e features -p dsgw-telegram`.

#### §R3 Lint, tooling and exception baseline
1. **Lint profile.** Copy the four tables `[workspace.lints.rust|rustdoc|clippy|cargo]` **verbatim** from core section 9 "The profile". At guideline commit `5e41bd9`, that is `RUST_GUIDELINES.md` lines 1677-1902 between the ```` ```toml ```` fences. Add nothing, remove nothing.
2. **`clippy.toml`.** Use the core section 9 sample verbatim, plus:
   - `doc-valid-idents = ["..", "SMPP", "ESME", "SMSC", "Dinstar", "UCS-2", "UTF-16", "GSM", "TLV", "PDU", "DLR", "MSISDN", "IMSI", "USSD", "Telegram", "Quadlet", "Podman", "Landlock", "OpenTelemetry", "WhatsApp", "BLAKE3", "ML-KEM", "X25519MLKEM768", "XChaCha20-Poly1305"]`;
   - `disallowed-methods` per the hardened-linux-daemons overlay (`std::process::Command::new`, `tokio::process::Command::new`), with reasons;
   - `allowed-duplicate-crates = []`. Every addition requires an owner ruling (§R3.6).
3. **`rustfmt.toml`.** Use the core sample (`imports_granularity = "Crate"`, `group_imports = "StdExternalCrate"`, `edition = "2024"`). These options are nightly-only; `scripts/ci-local.sh` runs `cargo +nightly-2026-12-01 fmt --check` *if that toolchain is installed* and stable `cargo fmt --check` always (the same split as sip2tg). Before relying on it, verify that `nightly-2026-12-01` is installable with `rustup toolchain install nightly-2026-12-01 --profile minimal -c rustfmt`. If it is not, use the newest dated nightly that is, and record it in `scripts/toolchains.env`.
4. **`.cargo/config.toml`:**
   ```toml
   [build]
   warnings = "deny"
   [registry]
   global-min-publish-age = "3 days"
   [resolver]
   incompatible-publish-age = "deny"
   ```
5. **`scripts/check-lint-policy.py`** (stdlib Python 3; exit non-zero on any failure). Checks:
   - (a) the root lint tables equal the guideline profile, extracted from `$RUST_GUIDELINES_DIR/RUST_GUIDELINES.md` (default `/home/andrico/rust-guidelines`, checked out at the commit pinned in `RUST_GUIDELINES.md`) or, if that directory is absent, from `https://raw.githubusercontent.com/andrico21/rust-guidelines/<sha>/RUST_GUIDELINES.md`;
   - (b) every member manifest has `[lints]` with `workspace = true`;
   - (c) `fuzz/Cargo.toml` lint tables equal the root ones (prints `SKIP (no fuzz/)` and counts as passing while `fuzz/` does not exist);
   - (d) there are no `#[allow(` or `#![allow(` in `crates/` or `fuzz/` (grep);
   - (e) the core section 9 completeness check (the bash/python snippet of "Keeping the profile complete", ported) prints exactly 27 names: the 29 rows of the core exclusions table minus `clippy::redundant_pub_crate` and `cargo::manual_readme`, which the profile lists with level `allow` (so the manifest contains them);
   - (f) every `expect(` lint attribute matches a sanctioned form (§R3.6) or has a register entry.
6. **Exception register `docs/exceptions.toml`.** Each entry has: `id`, `kind` (`expect` | `deny-skip` | `duplicate-crate` | `advisory-ignore` | `license` | `other`), `location` (path or crate), `lint_or_item`, `reason`, `owner_ruling_date` (YYYY-MM-DD), `ruling` (text).
   - The pre-approved owner rulings of 2026-12-16 are the first entries: (1) semver-checks informational; (2) nightly for the fuzz job and local fuzz script only; (3) gate tools pinned at the latest releases (cargo-deny 0.22.3, cargo-audit 0.23.0, cargo-vet 0.10.5); (4) the sanctioned core section 9 expect forms; (5) the aws-lc-rs provider; (6) a date-pinned nightly rustfmt for the `cargo fmt --check` leg only (the import-grouping options of `rustfmt.toml`), approved by the owner 2026-12-16 in a separate question.
   - The sanctioned `#[expect]` forms that need no entry are exactly these:
     - the test-module pair `#[expect(clippy::missing_errors_doc, clippy::missing_panics_doc, reason = "test code is not rendered API documentation")]` and `#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]`, with optionally `clippy::too_long_first_doc_paragraph` in the first;
     - `#![cfg_attr(test, expect(dead_code_pub_in_binary, reason = "public API: unused inside the unit-test harness"))]` in a lib.rs (removed by todo 46);
     - `#[expect(missing_copy_implementations, reason = "secret material must not be implicitly copied")]`;
     - `#![expect(clippy::pub_use, reason = "public facade")]` on a re-export module.
   - **Any other `#[expect]`, `deny.toml` skip, `clippy.toml` duplicate, licence addition beyond §R3.7, or `.cargo/audit.toml` ignore: STOP.** Write the proposed entry with `owner_ruling_date = "PENDING"` and ask the owner. The lint-policy check fails on `PENDING`.
7. **`deny.toml`.** Start from the core section 10 sample verbatim (strictest; it parses on cargo-deny 0.19, re-verify on 0.22.3), then:
   - `[graph] targets = ["x86_64-unknown-linux-musl", "aarch64-unknown-linux-musl", "x86_64-unknown-linux-gnu"]`;
   - licence allowlist additions: `"Apache-2.0 WITH LLVM-exception"` (rustix), `"CDLA-Permissive-2.0"` (webpki-roots), `"MIT-0"`, `"CC0-1.0"`, `"Unicode-3.0"` (already present). Any other licence requires an owner ruling.
   - The §R2 bans.
   - `.cargo/audit.toml` exists with an empty ignore list.
8. **Gate tools** are installed by `scripts/install-tools.sh` with `cargo install --locked <tool>@<version>`:
   - pinned gate tools: cargo-deny 0.22.3, cargo-audit 0.23.0, cargo-vet 0.10.5;
   - the others at the latest verified: cargo-nextest 0.9.154, cargo-machete 0.10.1, cargo-llvm-cov 0.9.4, cargo-mutants 27.1.0, cargo-semver-checks 0.52.0, cargo-hack 0.6.48, cargo-auditable 0.7.8, cargo-cyclonedx 0.5.10, typos-cli 1.53.0, taplo-cli 0.10.0, cargo-fuzz 0.13.2, zizmor 1.33.1;
   - non-cargo binaries, downloaded with a sha256 check from GitHub releases: actionlint v1.7.12, gitleaks v8.30.1.
9. **cargo-vet.** Run `cargo vet init`, then import the audits of Mozilla, Google, Bytecode Alliance, Embark and ZcashFoundation (`cargo vet import <name>`). Remaining crates go into the `exemptions` that `init` writes. This is the documented bootstrapping, not an exception. New crates later need `cargo vet certify` or an exemption added in the same commit.

#### §R4 SMPP profile (codec + session)
1. **Role and version.** The bridge is an ESME; the Dinstar gateway is the SMPP server ("MC") (F1).
   - The codec implements every PDU and TLV of SMPP v5.0 (S5 sections 4.1-4.8), which is a superset of v3.4.
   - Bind sends `interface_version = 0x50` when `gateway.interface_version = "auto" | "5.0"`, and `0x34` for `"3.4"`.
   - `auto`: if bind_resp is a non-ESME_ROK status, or the connection closes before bind_resp, reconnect and bind again with 0x34. Remember the result for the process lifetime.
   - After a successful bind_resp: `tlvs_allowed = bind_resp contains sc_interface_version (tag 0x0210) with value >= 0x34`. If it is false, the session sends no TLVs, and the encoder returns `EncodeError::TlvNotAllowed` (S5 section 2.11.2).
   - `negotiated_version = min(our version, sc_interface_version)`.
2. **PDUs** (command_id; resp = id | 0x8000_0000):
   - `generic_nack` 0x8000_0000;
   - `bind_receiver` 0x01, `bind_transmitter` 0x02, `query_sm` 0x03, `submit_sm` 0x04, `deliver_sm` 0x05, `unbind` 0x06, `replace_sm` 0x07, `cancel_sm` 0x08, `bind_transceiver` 0x09, `outbind` 0x0B, `enquire_link` 0x15, `submit_multi` 0x21;
   - `alert_notification` 0x0102 (no resp), `data_sm` 0x0103, `broadcast_sm` 0x0111, `query_broadcast_sm` 0x0112, `cancel_broadcast_sm` 0x0113.
   - Transcribe field lists and maximum lengths from S5 section 4 tables (`docs/refs/SMPP_v5.txt`, extracted by todo 3).
3. **Status codes.** Transcribe all command_status values from S5 section 4.7.6 (Table 4-45 "command_status values") into `CommandStatus { Known(KnownStatus), Other(u32) }`. Used explicitly:
   - `ESME_ROK` 0x0, `ESME_RINVCMDLEN` 0x2, `ESME_RINVCMDID` 0x3, `ESME_RINVBNDSTS` 0x4, `ESME_RALYBND` 0x5, `ESME_RSYSERR` 0x8, `ESME_RBINDFAIL` 0x0D, `ESME_RINVPASWD` 0x0E, `ESME_RINVSYSID` 0x0F;
   - `ESME_RMSGQFUL` 0x14, `ESME_RTHROTTLED` 0x58, `ESME_RX_T_APPN` 0x64, `ESME_RINVTLVSTREAM` 0xC0, `ESME_RUNKNOWNERR` 0xFF.
4. **TLVs.** Transcribe all tags from S5 section 4.8.4 into `TlvTag { Known(KnownTag), Other(u16) }`.
   - Typed values: `message_payload` 0x0424, `sar_msg_ref_num` 0x020C, `sar_total_segments` 0x020E, `sar_segment_seqnum` 0x020F, `sc_interface_version` 0x0210, `receipted_message_id` 0x001E, `message_state` 0x0427, `network_error_code` 0x0423, `congestion_state` 0x0428, `user_message_reference` 0x0204.
   - Every other TLV is kept as `Tlv { tag, value: Bytes }`, in order (decode -> encode identity, overlay binary-wire-protocols).
5. **Framing limits.**
   - `command_length` must be in `16..=max_pdu_len`, where `max_pdu_len` comes from config `gateway.max_pdu_len`, default 66_560, range 1024..=1_048_576. Otherwise `DecodeError::InvalidCommandLength`, and the session closes the connection: a peer that lies about lengths is not trusted further.
   - An unknown command_id with a valid length: reply `generic_nack` with `ESME_RINVCMDID` and the same sequence_number.
   - A header that cannot be parsed at all: `generic_nack` with sequence_number 0 and `ESME_RINVCMDLEN`, then close.
6. **Fields.**
   - C-Octet strings: the maximum length **includes** the NUL. Over the maximum, or no NUL within it, is an error. Never truncate.
   - `password` is at most 9 octets including NUL (8 characters). `check-config` rejects longer passwords with a message (Metis M7).
   - `system_id` is a C-Octet string of at most 16 octets including the NUL, i.e. at most 15 characters.
   - `short_message` is at most 255 octets (`sm_length` u8).
   - `message_payload` excludes `short_message`: `sm_length` must be 0 when the payload is present. The encoder rejects both.
7. **Sequence numbers.** `SequenceNumber` newtype over `0x0000_0001..=0x7FFF_FFFF`; `next()` wraps to 1. 0 is only for the generic_nack case in item 5.
8. **Session.**
   - Bind mode `transceiver` (TRX). If the probe shows TRX is rejected, todo 44 adds a TX+RX pair. Until then, `bind = "transmitter+receiver"` is rejected by `check-config` with "not built".
   - Timers (config knobs, defaults): `bind_timeout` 15s, `response_timeout` 60s (the device has an "SMS Sending Delay", manual p.104 line ref `dinstar-manual-en.txt:3202-3204`), `enquire_link_interval` 30s (sent when idle that long), `reconnect_min` 2s, `reconnect_max` 120s.
   - Backoff ("equal jitter", exact): attempt n >= 0 waits `base = min(reconnect_max, reconnect_min << min(n, 16))` in milliseconds as `u64` (the exponent is capped at 16 so no bits can be shifted out; `checked_shl` alone does not detect lost bits), then sleeps `half + jitter` where `half = base >> 1` and `jitter` is uniform in `[0, half]` from an injected `JitterSource` (real: `getrandom`; tests: a fixed value). n resets to 0 after a successful bind.
   - `window` (max outstanding requests) default 1, range 1..=16.
   - Exactly one writer task owns the write half; requests and responses share its bounded queue (capacity 64). The reader task uses `FramedRead` with the codec (cancel-safe) and dispatches responses by sequence number to the oneshot of the pending request. Requests from the MC (`deliver_sm`, `data_sm`, `enquire_link`, `unbind`, `alert_notification`) go to the event channel or are answered inline: `enquire_link` -> `enquire_link_resp` immediately; `unbind` -> `unbind_resp`, then close.
   - Inbound `deliver_sm`/`data_sm` are emitted as `SessionEvent::Deliver { pdu, ack: Acker }`. The session keeps reading while acks are pending, and responses may go out of order. An `Acker` dropped without an answer sends `ESME_RX_T_APPN`.
   - Throttling: a submit_sm_resp with `ESME_RTHROTTLED` or `ESME_RMSGQFUL` is a **definite reject** (nothing was accepted). The submit API returns `SubmitError::Throttled`. The session pauses new submits for `throttle_pause` (config, default 10s).
   - Session loss, or a response timeout on a submit, makes every in-flight submit resolve to `SubmitError::Ambiguous` (Metis B4).
   - Graceful stop: stop accepting submits, wait up to `shutdown_grace` (default 10s) for in-flight responses (unanswered ones become Ambiguous), send `unbind`, wait for `unbind_resp` up to 5s, close.
9. **Addresses (outbound).**
   - `source_addr_ton`, `source_addr_npi` and `source_addr` come from config, default `0`/`0`/`""` (F5: the device overrides the source).
   - Destination, with steering (findings F3): `dest_addr_ton = gateway.dest_ton` (default 0 = unknown), `dest_addr_npi = gateway.dest_npi` (default 1 = ISDN), `destination_addr = line.routing_prefix ++ digits(E.164 without "+")`. When `gateway.dest_plus = true`, use `"+" ++ digits` instead (no prefix allowed with `dest_plus`). The probe determines the working combination (gate G3).
10. **Data coding.**
    - Outbound default: `data_coding = 0x08` (UCS-2 as UTF-16BE, surrogate pairs allowed) for everything (Metis M5).
    - GSM 7-bit outbound only when `gateway.outbound_gsm7 = true` *and* the probe-confirmed `gateway.dc0_alphabet` is `gsm7-unpacked` or `gsm7-packed`. The default for `dc0_alphabet` is `gsm7-unpacked` (inbound interpretation of dc=0).
    - Inbound: `0x00` per `dc0_alphabet` (`gsm7-unpacked` | `gsm7-packed` | `latin1`); `0x01` IA5/ASCII; `0x03` Latin-1; `0x08` UTF-16BE; `0x02`/`0x04` binary, rendered as `[binary SMS, N bytes]`; any other value as `[unsupported data_coding 0xNN, N bytes]`.
    - `data_coding` interpretation per S5 section 4.7.7 (Table 4-46): match 0x00-0x0E **exactly** (never mask 0x00-0xBF); 0xC0-0xDF -> GSM7 (per `dc0_alphabet` packing; unpacked when `dc0_alphabet = "latin1"`); 0xE0-0xEF -> UCS-2 (Table 4-46 marks 0xC0-0xFF per GSM 03.38; the meanings here follow TS 23.038 section 4, "Message Waiting Indication" and "Data coding/message class" groups); 0xF0-0xFF -> bit 2 clear = GSM7 (per `dc0_alphabet`; unpacked when it is `latin1`), bit 2 set = 8-bit binary; every other value -> unsupported. A test in todo 28 asserts that dc 0x03 decodes as Latin-1 and dc 0x01 as IA5.
11. **Concatenation.**
    - Outbound default: UDH IEI `0x00` (8-bit reference), esm_class bit `0x40` (UDHI) set, one submit_sm per segment (Metis M4).
    - Alternatives, set by `gateway.long_message`: `udh16` (IEI `0x08`), `sar` (TLVs, only if `tlvs_allowed`), `payload` (one submit_sm with `message_payload`, `sm_length = 0`, only if `tlvs_allowed`).
    - The 8-bit reference counter is persisted in the store `meta` table and incremented per message.
    - Inbound: decode all of UDH `0x00`/`0x08`, `sar_*` and `message_payload`. esm_class is tested with bit masks (`& 0x40`, `& 0x3C`), never equality.
12. **Delivery receipts.**
    - Classification by `esm_class & 0x3C`: `0x04` (MC delivery receipt) -> receipt; `0x20` (intermediate delivery notification) -> receipt with state EnRoute; `0x08` / `0x10` (SME delivery or manual/user acknowledgement) -> acknowledged with ESME_ROK, logged at DEBUG, never delivered to Telegram; `0x00` -> mobile-originated message; any other value -> quarantine with reason `unsupported-esm-class`.
    - Correlation id: the `receipted_message_id` TLV if present, else the text `id:` value. Comparison is case-insensitive and trimmed, never fixed-width (Dinstar uses 36-char UUIDs, F5).
    - Receipt text parsing per S34 Appendix B: tokens `id:`, `sub:`, `dlvrd:`, `submit date:`, `done date:`, `stat:`, `err:`, `text:`, keys case-insensitive, unknown keys ignored, missing keys allowed.
    - State: the `message_state` TLV if present (S5 section 4.8.4.37, values per Table 4-50: 0 SCHEDULED -> EnRoute, 1 ENROUTE -> EnRoute, 2 DELIVERED -> Delivered, 3 EXPIRED -> Failed, 4 DELETED -> Failed, 5 UNDELIVERABLE -> Failed, 6 ACCEPTED -> Accepted, 7 UNKNOWN -> ReportUnknown, 8 REJECTED -> Failed, 9 SKIPPED -> Failed; any other value -> ReportUnknown), else `stat:` text: `DELIVRD` -> Delivered; `ACCEPTD` -> Accepted (intermediate, F5); `ENROUTE` -> EnRoute (intermediate); `EXPIRED`, `DELETED`, `UNDELIV`, `REJECTD`, `SKIPPED` -> Failed; `UNKNOWN` and anything else -> ReportUnknown (intermediate).
    - The receipt dates have no timezone and are ignored. The bridge stores its own receive time.
13. **Inbound acknowledgement** (Metis B5).
    - Every `deliver_sm`/`data_sm` is written to the store **before** the ack is answered, in one committed write transaction. This covers decodable messages (inbox/reassembly/receipt rows) and undecodable ones (`quarantine` row: the raw PDU encrypted plus the reason).
    - After commit: ESME_ROK. On a store write error: ESME_RX_T_APPN.
    - When the inbound backlog (`inbound` rows in state Pending) is >= `limits.inbound_backlog_max` (default 10_000): ESME_RX_T_APPN without writing, plus metric `dsgw_inbound_backlog_full_total` and an ERROR log (Metis M16).
14. **Inbound dedup** (Metis M1). Key = blind index over `(line_id, source_addr, destination_addr, data_coding, esm_class & 0x40, UDH/SAR (ref, total, seq) or none, SHA-256 of the user-data bytes)`, TTL `dedup_ttl` (default 10 min). This false-dedups two genuinely identical messages within 10 minutes; that trade-off is accepted and documented in `docs/operations.md`.

#### §R5 Text model (`dsgw-sms`)
1. **GSM 03.38 default alphabet** (TS 23.038 section 6.2.1, Figure 6.2.1-1). This is authoritative data; a golden test compares it with the table extracted from `docs/refs/ts23038.txt` where legible. Write every non-ASCII char as `'\u{XXXX}'` (`non_ascii_literal`).
   - 0x00 `@` U+0040, 0x01 `£` U+00A3, 0x02 `$`, 0x03 `¥` U+00A5, 0x04 `è` U+00E8, 0x05 `é` U+00E9, 0x06 `ù` U+00F9, 0x07 `ì` U+00EC, 0x08 `ò` U+00F2, 0x09 `Ç` U+00C7, 0x0A LF, 0x0B `Ø` U+00D8, 0x0C `ø` U+00F8, 0x0D CR, 0x0E `Å` U+00C5, 0x0F `å` U+00E5;
   - 0x10 `Δ` U+0394, 0x11 `_`, 0x12 `Φ` U+03A6, 0x13 `Γ` U+0393, 0x14 `Λ` U+039B, 0x15 `Ω` U+03A9, 0x16 `Π` U+03A0, 0x17 `Ψ` U+03A8, 0x18 `Σ` U+03A3, 0x19 `Θ` U+0398, 0x1A `Ξ` U+039E, 0x1B ESC, 0x1C `Æ` U+00C6, 0x1D `æ` U+00E6, 0x1E `ß` U+00DF, 0x1F `É` U+00C9;
   - 0x20-0x3F as ASCII, **except** 0x24 = `¤` U+00A4 (0x24 is NOT `$`; `$` is 0x02);
   - 0x40 `¡` U+00A1; 0x41-0x5A `A`-`Z`; 0x5B `Ä` U+00C4, 0x5C `Ö` U+00D6, 0x5D `Ñ` U+00D1, 0x5E `Ü` U+00DC, 0x5F `§` U+00A7;
   - 0x60 `¿` U+00BF; 0x61-0x7A `a`-`z`; 0x7B `ä` U+00E4, 0x7C `ö` U+00F6, 0x7D `ñ` U+00F1, 0x7E `ü` U+00FC, 0x7F `à` U+00E0.
   - Extension table (after ESC 0x1B), 2 septets each: 0x0A form feed U+000C, 0x14 `^`, 0x28 `{`, 0x29 `}`, 0x2F `\`, 0x3C `[`, 0x3D `~`, 0x3E `]`, 0x40 `|`, 0x65 `€` U+20AC. Other extension codes decode as the base-table character (TS 23.038 note).
   - National language shift tables are not supported: those texts use UCS-2.
2. **Packing.** `gsm7-unpacked` means one septet per octet (the SMPP norm). `gsm7-packed` follows TS 23.040 section 9.2.3.24 / 23.038 section 6.1.2.1. With a UDH, pad to the septet boundary with fill bits: UDH of 6 octets -> 1 fill bit, so 153 septets per segment.
   - Packed decoding must not treat 0x00 (`@`) as a terminator.
   - All arithmetic uses shifts and `checked_*` (lints `integer_division`, `modulo_arithmetic`, `arithmetic_side_effects`).
3. **Capacities** (octets of TP-UD = 140):
   - GSM7: single 160 septets; with UDH8 153; UDH16 152.
   - UCS-2: single 70 UTF-16 code units; with UDH8 67; UDH16 66.
   - A GSM7 extension character counts 2 septets and is never split across segments. A UTF-16 surrogate pair is never split.
4. **Segmentation algorithm** `plan_segments(text, encoding, concat) -> Result<Vec<Segment>, SegmentError>`:
   - walk the grapheme clusters (`unicode-segmentation`, extended);
   - append a cluster while it fits the current segment;
   - if a cluster does not fit in an **empty** segment, fall back to splitting that cluster at Unicode-scalar boundaries (never inside a surrogate pair or an ESC pair) (Metis 25);
   - `max_segments` (config `limits.max_segments`, default 6, max 255) is exceeded -> `SegmentError::TooLong { segments_needed }`.
   - Property tests: concatenation of segment texts == input; every segment within capacity; segment count minimal for ASCII-only input.
5. **Reassembly.**
   - Key = `(line_id, source_addr, ref, total)` from UDH 8/16 or SAR.
   - Parts are persisted (store table `reassembly`) as **raw user-data bytes**, and decoded only after all parts are joined. A surrogate pair split across parts therefore decodes correctly (Metis 23).
   - Duplicate seq: keep the first.
   - Timeout `reassembly_timeout` (default 10 min, injected clock in tests): deliver what arrived, in order, with the header line `[segments missing: <missing>/<total>]`.
   - `total` == 0, `seq` == 0 or `seq` > `total`: treat as a single non-concatenated message and log WARN (masked).
6. **Addresses.**
   - `MsisdnE164` (a `+` followed by 1..=15 digits, first digit 1-9) is the only valid outbound destination.
   - `Address { ton, npi, value }` holds any inbound source: alphanumeric (TON 5) senders and short codes are valid conversation keys, but **not reply targets**. A reply to one gets "This sender cannot receive replies" (Metis M6).
   - Normalisation knob per line: `national_prefix_8_to_plus7` (default false) rewrites `8XXXXXXXXXX` (11 digits) to `+7XXXXXXXXXX` for display and reply.
   - `Display` of `MsisdnE164` shows the full number (needed in Telegram). Logging uses `MaskedNumber` (§R11.3). `Debug` is implemented manually and masked.
7. **Telegram-safe rendering.**
   - CRLF/CR -> LF.
   - Remove C0 controls except LF and TAB.
   - Replace bidi controls U+202A-U+202E and U+2066-U+2069 with the visible text `<U+202E>` etc., so that header spoofing is impossible.
   - Split into chunks of at most 4000 UTF-16 code units at grapheme boundaries. Continuation chunks are prefixed `(cont. k/n) `.

#### §R6 Domain model, isolation and Telegram UX (`dsgw-core`)
1. **Entities:**
   - `Line { id: LineId([a-z0-9-]{1,32}), port: PortIndex(0..=31), label, msisdn: Option<MsisdnE164>, routing_prefix: DigitString(0..=8 digits), owner: TgUserId, send_enabled, daily_send_cap, national_prefix_8_to_plus7 }`.
   - `TelegramUser { id: TgUserId(i64 > 0), name, lines: Vec<LineId>, may_select_line: bool (default false), allowed_destination_prefixes: Vec<"+"digits> (empty = may not send), per_minute: u32 (default 5), per_day: u32 (default 50) }`.
   - `Destination { user, line, chat_id: i64, mode: Direct | Forum, default_for_chat: bool, allow_shared_chat: bool, allowed_extra_member_ids: Vec<TgUserId> }`.
   - `Conversation { line, remote: Address, owner: TgUserId, topic_id: Option<i32>, last_activity, history_opt_in }`.
2. **Validation** (`check-config` and startup; every violation listed, exit code 2):
   - every line has exactly one owner, who is a configured user and lists the line;
   - every `(user, line)` the user lists has exactly one destination;
   - a `chat_id` used by more than one destination requires the same user on all of them and `allow_shared_chat = true` on all of them, with exactly one `default_for_chat = true`. Different users never share a chat (isolation by user, D4);
   - Direct destinations have `chat_id == user id`;
   - Forum destinations have `chat_id < 0`;
   - port indices are unique across lines;
   - routing prefixes are unique and none is a prefix of another (an ambiguous gateway rule is otherwise possible);
   - `allowed_destination_prefixes` entries are `+` followed by 0..=15 digits (`"+"` alone = any number, which must be explicit).
3. **Inbound routing.**
   - Resolve the line from the PDU (method from decision 0001: `destination_addr` == `line.msisdn`, a vendor TLV, or `only-line` when exactly one line is configured).
   - Conversation `(line, source)`: existing -> its owner; new -> `line.owner` becomes owner.
   - Deliver to `Destination(owner, line)`.
   - An unresolvable line: a quarantine row with reason `unknown-line` and an ERROR log. It is never delivered to anyone (fail closed).
4. **Outbound ingress** (one redb write transaction per update; Metis B3).
   - For each update from `getUpdates`, in a single transaction:
     - (a) store `meta.tg_offset = update_id + 1`;
     - (b) if the update yields an SMS request that passes validation, insert `outbound` (state Pending) plus `outbound_by_tg[blind(chat_id, message_id)]`. If that key already exists, do nothing.
     - (c) record pending Telegram replies (rejections) in the `tg_outbox` table.
   - Side effects (Telegram replies, submits) run after the commit, from persisted rows.
   - Validation order:
     - the user is configured;
     - the chat is a destination of that user;
     - the target conversation or line is resolved (below);
     - the line is in `user.lines` and `send_enabled`;
     - the destination is a valid `MsisdnE164` and matches one of `allowed_destination_prefixes`;
     - per-minute, per-day user and per-day line caps (counters in `rate_counters`, UTC day);
     - the text is non-empty and segments within `max_segments`.
   - Each failure produces a specific plain-text reply. No SMS row is created.
5. **Line and conversation resolution for a message from user U in chat C.**
   - Forum mode: a message in a topic T that maps to a conversation -> that conversation (sticky line). A message in the General topic must be `/sms`.
   - Direct mode: a reply to a bot message mapped in `tg_msg_map` -> that conversation. Otherwise it must be `/sms`.
   - `/sms <number> <text>` -> line = the chat's line (single destination), or the destination with `default_for_chat` when the chat is shared.
   - `/sms @<line-id> <number> <text>` is allowed only when `U.may_select_line` and `<line-id>` is bound to C for U. Otherwise the reply is "Line selection is not enabled for you" or "Line <id> is not available in this chat".
   - A conversation whose owner != U -> rejected with "This conversation belongs to another user". This cannot happen without a misconfiguration, but it is checked.
   - Media, stickers, captions-only messages: reply "Not sent: only text messages are supported".
   - `edited_message`: reply "Edits are not sent; send a new message".
6. **Messages sent by the bot.**
   - Plain text only, **no `parse_mode`** (D3, project overlay rule 5), with `link_preview_options.is_disabled = true`.
   - Inbound SMS, Direct mode:
     ```
     SMS | <line label> (port <n>)
     From: <full number or alphanumeric sender>
     Received: <YYYY-MM-DD HH:MM:SS> <tz>   (tz = telegram.display_time_zone, default UTC)
     [segments missing: k/n]                 (only if partial)

     <sanitized text>
     ```
   - Forum mode: the topic name is `<full number or sender>`, at most 128 chars. A topic is created via `createForumTopic` on the first message and mapped in `tg_topic_map`; if a send fails with "message thread not found", the topic is recreated and remapped. The header is `Received: ... [segments missing: k/n]`.
   - Commands (registered with `setMyCommands`):
     - `/start` and `/help` (usage);
     - `/sms`;
     - `/lines` (lines bound to this chat for the user, with session state `bound | connecting | down` and last-bound time);
     - `/whoami` (user id, lines, `may_select_line`, prefixes).
7. **Status feedback** on the user's message: `setMessageReaction`. Emoji are `\u{...}` literals:
   - Submitting -> no change;
   - Submitted -> U+1F44D;
   - Delivered -> U+1F44C;
   - Failed/Rejected/Expired -> U+1F44E plus a reply with the reason;
   - Unknown -> U+1F914 plus a reply: "Outcome unknown: the gateway connection was lost before it confirmed. The recipient may already have received it. [Retry]".
   - If the reaction is refused (HTTP 400), send the status as a reply instead.
   - Retry is an inline button with `callback_data = "r:" + base64url(16-byte outbound id)` (24 chars, under the 64-byte limit). It is accepted only from the conversation owner, as a compare-and-set `Unknown -> Pending` in the same transaction that stores the update offset (double clicks and replayed updates are no-ops). It is answered with `answerCallbackQuery`, and the button is removed with `editMessageReplyMarkup`.
8. **Membership guard** (Forum destinations; Metis M10). Run at startup, every 10 minutes, and on every `chat_member` update.
   - Checks: `getChat` shows a supergroup with `is_forum = true`; `getChatMember(bot)` is an administrator with `can_manage_topics` and `can_restrict_members`; `getChatMemberCount` <= 2 + `allowed_extra_member_ids.len()`; `getChatMember(user)` is a member, administrator or creator.
   - A violation marks the destination **paused**: deliveries wait (fail closed), there is an ERROR log, `dsgw_destination_paused{line}` = 1, and one notice "Delivery paused: unexpected chat members or missing bot rights" is posted to the General topic.
   - A `chat_member` update adding a user outside `{owner user, bot, allowed_extra_member_ids}` triggers a kick (`banChatMember`, then `unbanChatMember` with `only_if_banned = true`), then a re-check.
   - Direct destinations: `getChat` must have type `private`. If the bot gets 403 "bot was blocked by the user", the destination is paused.
9. **Startup checks** (fail start with a named error):
   - `getMe` succeeds;
   - `deleteWebhook(drop_pending_updates = false)` succeeds (long polling requires no webhook);
   - every destination is reachable per item 8.
   - A `getUpdates` HTTP 409 means another consumer: ERROR plus metric, back off 60s, never a tight loop (Metis M10).

#### §R7 State machines
1. **Outbound message** (one row per Telegram request; segments inside):
   - `Pending -> Submitting` (persisted **before** the first submit_sm of the message is written; the segment index that is about to be written is recorded).
   - `Submitting -> Submitted` (all segments got ESME_ROK, message_ids stored).
   - `Submitting -> Rejected` (any segment got a definite non-OK status before any ambiguity; segments already accepted are listed in the reply: "Partially sent: 2/3 segments accepted, then rejected (<status>)").
   - `Submitting -> Unknown`: `SubmitError::Ambiguous`, or a crash while in Submitting, detected at startup by scanning `Submitting` rows (D18, Metis B4).
   - `Submitted -> Accepted | EnRoute | ReportUnknown` (intermediate receipts, still not final).
   - `-> Delivered`: all segments have a Delivered receipt.
   - `-> Failed`: any segment has a Failed receipt.
   - `Submitted|Accepted|EnRoute|ReportUnknown -> NoReport` after `dlr_wait` (default 48h): final, no reaction change.
   - `Pending -> Expired` after `outbound_pending_ttl` (default 30 min) without a bound session: final, U+1F44E plus "Not sent: gateway unavailable".
   - **Segments of one message are submitted strictly in order:** segment k+1 is written only after segment k's response has been recorded. `window` > 1 only overlaps segments of *different* messages. This keeps "accepted segments" always a prefix 1..k-1, which the throttle and ambiguity rules below rely on.
   - Throttling (`SubmitError::Throttled`, a definite reject of that one PDU):
     - on the **first** segment (nothing accepted yet): `Submitting -> Pending` with `not_before = now + throttle_pause`; the concatenation reference is released and a new one is taken on the next attempt;
     - on segment k > 1: the row **stays Submitting**, with the accepted segment message ids, the next segment index k and the concatenation reference persisted; after `throttle_pause` the pipeline resumes at segment k with the **same** reference. Accepted segments are never resent. If the session is not bound again within `outbound_pending_ttl` of the pause start, the row becomes Unknown (never Expired: part of it was accepted), with the Retry reply.
   - `Unknown -> Pending` only through the Retry callback. A retry re-sends **all** segments with a **new** concatenation reference. The reply text warns about possible duplicates.
   - Never automatic `Unknown -> *`.
2. **Receipts before responses.** A receipt whose correlation id is not yet in `smpp_msgid` is stored in `pending_dlr` (TTL 1h) and applied when the submit_sm_resp is recorded (Metis M2).
3. **Inbound:**
   - `Received -> Stored` (with the ack, §R4.13).
   - `Stored -> Delivering -> Delivered`: Telegram returned message ids; the body is deleted unless history is opted in.
   - Startup recovery: rows left in `Delivering` by a crash go back to `Stored` (at-least-once towards Telegram; one duplicate Telegram message is possible and documented in `docs/operations.md`). Test (k) in todo 28.
   - `Delivering -> Stored` on a retryable Telegram error (exponential backoff 2s..10 min).
   - `-> Held` while the destination is paused.
   - Undecodable PDUs go to `quarantine`; the line owner gets "An SMS could not be decoded (stored for diagnosis, id <uuid>)" if the line is known.
4. **SMPP session:** `Disconnected -> Connecting -> Binding -> Bound(version, tlvs_allowed) -> Unbinding -> Disconnected`. Any I/O error or timeout leads to `Disconnected` plus backoff. Exposed as gauge `dsgw_smpp_session_state` (0..=4) and via `/lines`.

#### §R8 Store (`dsgw-store`, redb)
1. File `<instance.data_dir>/dsgw.redb`. Instance lock `<data_dir>/instance.lock` via `std::fs::File::try_lock()` (stable since 1.89; an flock-style lock, so no stale lock after a kill; Metis 41). `probe`, `export` and `import` take the same lock.
2. **Single writer.** One `StoreWriter` actor thread (std thread spawned after the privilege floor) owns all write transactions and receives commands over a tokio mpsc. Each command carries a oneshot reply. Reads use `spawn_blocking` with short-lived read transactions. No transaction crosses an `.await` (Metis 14). Every write commits explicitly.
3. **Keys file** `crypto.storage_keys_file`: UTF-8 lines `"<kid> <base64 standard of exactly 32 bytes>"`, `kid` 1..=255, at least one line. The first line is the active write key; the others are read-only (rotation). Never logged. A missing or unreadable file, or any key length other than 32 bytes, is a fatal start (exit 3). The store is never re-initialised because of key problems (Metis key-file point).
4. **Derivation.** For each kid: `HKDF-SHA256(ikm = key, salt = "dinstar-smpp-gw/v1")` with info `"store-aead"` -> 32-byte AEAD key, info `"blind-index"` -> 32-byte HMAC key.
   - Blind index = `HMAC-SHA256(blind_key_of_active_kid, domain_tag ++ 0x00 ++ canonical bytes)`, truncated to the first 16 bytes. Domain tags: `"conv"`, `"tgmsg"`, `"tgtopic"`, `"outbound-by-tg"`, `"dedup"`, `"smpp-msgid"`, `"reassembly"`, `"rate"`.
   - Rotation re-indexes lazily. Until a `rekey` command exists (future), only the first kid is used for blind indexes, and changing the first line requires the documented `export` -> new data_dir -> `import` procedure (`docs/operations.md`).
5. **Envelope** (all values except `meta`): `[0x01 version][kid u8][nonce 24 bytes][XChaCha20-Poly1305 ciphertext || tag]`. AAD = `"dsgw/v1" ++ 0x00 ++ table_name ++ 0x00 ++ row key bytes` (binds rows to their table and key; Metis M9). The plaintext is `postcard` of the record struct with a `schema: u16` field.
6. **Tables** (`TableDefinition<&[u8], &[u8]>` unless noted):
   - `meta` (`&str -> &[u8]`, plaintext): `schema_version` u16 = 1, `tg_offset` i64, `udh_ref` u8, `udh16_ref` u16, `created_at`.
   - `outbound` (uuid v7): `OutboundRecord`.
   - `outbound_by_tg` (blind): uuid.
   - `smpp_msgid` (blind of the lowercased id): `(uuid, segment)`.
   - `pending_dlr` (blind of the lowercased correlation id): receipt (state, err, network_error_code, received_at). Every receipt is written here by `record_deliver` in the same transaction that precedes the ack; the DLR processor (todo 30) applies and deletes it once the id is in `smpp_msgid`.
   - `inbound` (uuid v7): `InboundRecord`.
   - `inbound_dedup` (blind): expiry u64 + uuid.
   - `reassembly` (blind): parts.
   - `quarantine` (uuid v7): raw PDU + reason.
   - `conversations` (blind of line + remote): `Conversation`.
   - `tg_msg_map` (blind of chat + msg id): conversation blind key.
   - `tg_topic_map` (blind of chat + topic): conversation blind key.
   - `tg_outbox` (uuid v7): pending bot replies.
   - `rate_counters` (blind of scope + UTC day): u32.
   - `history` (uuid v7): opt-in records.
   - The schema version is checked at open. A mismatch is a fatal start with "unsupported schema"; there are no migrations in v1.
7. **Retention classes** (Metis M8; config `[retention]`, defaults):
   - inbound body: deleted on Delivered;
   - outbound body: deleted on a final state (Delivered/Failed/Rejected/Expired/NoReport), but kept while Unknown, up to `unknown_body_ttl` 7d (needed for Retry);
   - row metadata: `metadata_ttl` 7d after final;
   - conversations and Telegram maps: `conversation_ttl` 30d after last activity;
   - dedup: 10 min; `pending_dlr`: 1h; quarantine: 7d; rate counters: 2 days;
   - history (opt-in, `[[retention.history]] line = "...", numbers = ["+..."] or [] (= all), keep_days = N` with 1..=3650): `history` rows are written when the message reaches a final state and deleted after `keep_days`.
   - The sweeper runs every 15 min plus at startup (todo 35).
8. **Export/import** (todo 34).
   - `export --out <path>` writes a logical JSON-Lines dump (one line per decrypted record, with table name) of every table except `meta.tg_offset`. It streams under **one read transaction** into the `age` encryptor (age STREAM: ChaCha20-Poly1305, 64 KiB chunks) for every recipient in `crypto.export_recipients`.
   - Recipient types: `age1pq...` (`age::pq`, mlkem768x25519, post-quantum hybrid, preferred) and `age1...` (`age::x25519`). At least one is required; `check-config` warns when no `age1pq` recipient exists.
   - The output file is created with `create_new` and mode 0o600.
   - `import --in <path> --identity-file <path>` restores into an **empty** data_dir only (refuses otherwise) and re-encrypts with the current keys file.

#### §R9 Crypto policy (`dsgw-tls`; D8, D9)
1. **One function** `client_config(&TlsPolicy, Endpoint) -> Result<Arc<rustls::ClientConfig>, TlsError>`. It is the only place a `ClientConfig` is built (source-guard test in `dinstar-smpp-gw/tests/source_guards.rs`).
   - The provider is constructed explicitly from `rustls::crypto::aws_lc_rs::default_provider()`, with `kx_groups` replaced per `pq_mode` and `cipher_suites` filtered.
   - `ClientConfig::builder_with_provider(Arc::new(provider)).with_protocol_versions(...)`. Never use `ClientConfig::builder()`.
2. **`pq_mode`** (per endpoint, default `prefer`). Group names verified in rustls 0.23.49 `crypto::aws_lc_rs::kx_group`:
   - `require` = `[X25519MLKEM768, SECP256R1MLKEM768, SECP384R1MLKEM1024]`;
   - `prefer` = `[X25519MLKEM768, X25519, SECP256R1, SECP384R1]`;
   - `off` = `[X25519, SECP256R1, SECP384R1]`.
   - Pure `MLKEM768`/`MLKEM1024` are never offered.
3. **Versions and suites.**
   - Default TLS 1.3 only. Per-endpoint `min_tls = "1.2"` (needed for some syslog collectors) adds TLS 1.2 with ECDHE suites only (`TLS_ECDHE_{ECDSA,RSA}_WITH_{AES_256_GCM_SHA384,CHACHA20_POLY1305_SHA256,AES_128_GCM_SHA256}`).
   - TLS 1.3 suites in order: `TLS13_AES_256_GCM_SHA384`, `TLS13_CHACHA20_POLY1305_SHA256`, `TLS13_AES_128_GCM_SHA256`.
4. **Roots.** `webpki-roots` by default. Per endpoint, `ca_file` (PEM) replaces them (`roots = "file"`) or adds to them (`roots = "webpki+file"`). Optional client certificate and key for syslog mTLS. Hostname verification is always on, with no "insecure" switch anywhere.
5. **Negotiated-group observability.** Wrap every `SupportedKxGroup` in `ObservedKxGroup { inner, endpoint }`, whose `ActiveKeyExchange::complete*` increments `dsgw_tls_kx_completed_total{endpoint, group}`. Completion only happens for the group the server selected, so this records the negotiated group even inside reqwest (Metis M12). The trait signatures (rustls 0.23.49 `crypto/mod.rs`) are `SupportedKxGroup::{start, start_and_complete, name, usable_for_version}` and `ActiveKeyExchange::{complete, complete_for_tls_version, hybrid_component, complete_hybrid_component, pub_key, group}`. Delegate **every** method, including the provided ones (`#[deny(clippy::missing_trait_methods, reason = "every method must delegate to the wrapped group")]` on the impls; the core encourages this per-item use). Implementation notes (from the rustls 0.23.49 source): the trait also has provided methods `ffdhe_group` and `fips`, which the deny lint forces you to delegate too; `CryptoProvider.kx_groups` is `Vec<&'static dyn SupportedKxGroup>`, so each `ObservedKxGroup` is created once per endpoint config with `Box::leak` (bounded: configs are built only at startup); `complete_hybrid_component` must record the **component** group (for example X25519), never the hybrid name, so a classical fallback is never reported as post-quantum.
6. **PQ fallback** (`prefer` only; Telegram endpoint).
   - If a request fails with a connect error whose source chain contains `io::ErrorKind::ConnectionReset` or `UnexpectedEof` **and** no `complete` was recorded for that attempt, three times in a row (no successful completion in between; a counter in the Telegram client, reset by any recorded completion), the Telegram client switches to a second client built with `pq_mode = off` for `pq_fallback_cooldown` (default 1h). The downgrade is forceable by an on-path attacker who injects resets; `docs/security.md` states this and that `pq_mode = "require"` removes it.
   - It logs WARN `"post-quantum key exchange downgraded for <endpoint>: handshake reset"` and increments `dsgw_tls_pq_fallback_total{endpoint}`. After the cooldown it tries `prefer` again.
   - `require` never falls back.
   - The 17% RST claim for api.telegram.org (tdlib/telegram-bot-api#896) is a **hypothesis**. Spike todo 6 measures it, and `probe telegram-tls` lets the owner measure it from their network.
7. **Where PQ does NOT apply** (documented in `docs/security.md`):
   - SMPP to Dinstar is plaintext TCP; the device has no documented TLS, and SMPP has no native encryption (S5 section 2.10). Mitigation: network isolation (gateway Access Rules, gate G4; a dedicated VLAN or WireGuard tunnel, whose PQ property needs a PSK and is the operator's choice). The SMPP password never appears in logs.
   - MTProto is not used.
   - At-rest symmetric 256-bit keys are not weakened by known quantum attacks beyond Grover (still 128-bit security).
   - Telegram itself stores message contents (README privacy note, Metis m7).
   - The SMPP `TlsPolicy` is supported (`gateway.tls.enabled`) for future SMSCs, but off for Dinstar.

#### §R10 Startup order, hardening, signals (`dsgw-harden`, bin)
1. **`fn main() -> ExitCode`, no `#[tokio::main]`.** The exact order:
   1. parse argv with clap (no file I/O);
   2. `harden::refuse_privileged_identity()`: read `/proc/self/status`; refuse any UID 0 (exit 4, message `"refusing to run: running as root (uid/euid/suid/fsuid contains 0)"`). It runs before any operator-named path is opened. GID 0 is checked later (it needs config);
   3. for subcommands that take `--config` (`run`, `check-config`, `probe`, `export`, `import`): read the config file, `/etc/hostname` (for syslog), the secret files (`*_file`), and for `probe` also `--probe-config`; validate (exit 2 on invalid config); then, for `run`/`probe`/`import` only, create `instance.data_dir` (mode 0o700) if it is missing. `healthcheck` and `version` skip steps 3-4;
   4. GID-0 check (refuse unless `instance.allow_gid_zero`);
   5. `harden::drop_privileges()`: clear caps for non-empty sets only, in the order Ambient, Bounding, Inheritable, Effective, Permitted (bounding EPERM recorded, not fatal); `PR_SET_NO_NEW_PRIVS`; `PR_SET_DUMPABLE 0`; `RLIMIT_CORE 0`; umask 0o077;
   6. `harden::verify()`: re-read `/proc/self/status`: UIDs non-zero, CapPrm/CapEff/CapInh/CapAmb == 0, CapBnd == 0 if the bounding drop succeeded, NoNewPrivs == 1, Threads == 1. Exit 4 on mismatch. This MUST run before Landlock: a Landlock ruleset that handles file reads also denies `/proc/self/status` (verified on this host, Landlock ABI 7);
   7. `harden::apply_landlock(ruleset_for_subcommand)` (needs NNP, which is set; for `run`, `probe` and `import`, `instance.data_dir` is created with mode 0o700 in step 3 if it does not exist (`export` instead fails with exit 2 when it is missing), because Landlock path rules need existing paths). `instance.landlock = "best-effort"` (default) or `"required"` or `"off"`. Nothing after this step reads `/proc`;
   8. init logging (stdout and syslog sinks; the syslog sender runs as a tokio task later, so this step spawns no thread);
   9. build the tokio runtime: `new_multi_thread().worker_threads(instance.worker_threads)` (default 2, so no cgroup reads are needed after Landlock) `.enable_all()`;
   10. `block_on(run(...))`.
   - Errors before step 8 are written to stderr via `std::io::Write`, one line, and the process returns an `ExitCode`.
2. **Landlock rulesets** (only with `landlock != off`):
   - `run`: read-only on the config file, the secret files, the CA files, `/etc/resolv.conf`, `/etc/hosts`, `/etc/nsswitch.conf` (where they exist); read-write on `instance.data_dir`;
   - `probe`: as `run`, plus read on `--probe-config` (read in step 3) and read-write on the directory of `--out`;
   - `export`: as `run`, plus write on the parent of `--out`;
   - `import`: as `run` (read-write on `instance.data_dir`, read on config and secrets), plus read on `--in` and `--identity-file`;
   - `check-config`: read-only on the config and secrets, plus write on the parent directory of `--out` when given;
   - `healthcheck`: no filesystem access at all (an empty ruleset handling all filesystem access rights).
   - A best-effort result logs the ABI and status at INFO.
3. **Signals** (tokio `signal::unix`):
   - SIGTERM/SIGINT -> cancel the root `CancellationToken`. Tasks drain per §R4.8 and §R7; the store writer flushes and exits; the process exits 0 within `shutdown_grace` + 5s.
   - SIGHUP -> re-read the config file. Apply only the reloadable parts: `logging.filter`, `logging.pii`, `[[telegram.users]]` prefixes, rates and caps, `[retention]`. Swap them via `ArcSwap`. Log at WARN which non-reloadable keys changed ("restart required").
4. **Exit codes:** 0 ok; 1 runtime failure; 2 invalid config; 3 key/secret problem; 4 privilege floor violated; 5 instance lock held; 64 CLI usage error (clap).

#### §R11 Observability (`dsgw-observe`)
1. **stdout sink.**
   - `logging.format = "json"` (default; tracing-subscriber JSON: timestamp RFC 3339 UTC, level, target, fields, current span) or `"text"` (compact, no ANSI).
   - `logging.filter` uses EnvFilter syntax (default `"info"`). It is reloadable on SIGHUP via a `reload::Layer` handle. `RUST_LOG` overrides at startup only.
2. **Syslog sink** (`[logging.syslog]`, off by default):
   - RFC 5424 header: `<PRI>1 TIMESTAMP HOSTNAME APP-NAME PROCID MSGID - BOM MSG`. Timestamp RFC 3339 with microseconds in UTC. `HOSTNAME` from `logging.syslog.hostname` (default: the value of `/etc/hostname` read before Landlock, else `-`). `APP-NAME` `dinstar-smpp-gw`. `MSGID` = the event target with `::` replaced by `.`, cut to 32 chars.
   - `MSG` = message plus ` key=value` pairs (logfmt; values quoted when they contain a space, quotes escaped). No structured data.
   - PRI = facility (config, default `daemon` = 3) * 8 + severity (ERROR=3, WARN=4, INFO=6, DEBUG/TRACE=7), computed with `checked_mul`/`checked_add`.
   - Transports: `udp` (RFC 5426; one datagram per message; truncated to `max_message_len`, default 2048, at a UTF-8 char boundary with the suffix `...`), `tcp` (RFC 6587 octet counting), `tls` (RFC 5425: octet counting over TLS via `dsgw-tls` with that endpoint's policy).
   - The sender is a tokio task fed by a bounded channel (capacity 4096). When full, drop and increment `dsgw_syslog_dropped_total`; never block a logging call. It reconnects with backoff 1s..60s.
3. **PII rules** (project overlay rule 2):
   - `SmsText` and `TelegramText` have manual `Debug` printing `"<redacted N chars>"` and no `Display`, so the text can only be rendered via an explicit `expose_for_delivery()`.
   - `MsisdnE164` and `Address` have a masked `Debug`. `MaskedNumber(&MsisdnE164)` prints `+`, the **first digit** after `+`, one `*` per remaining digit except the last 2, then the last 2 digits (`+79991234512` -> `+7********12`; no country-code table). With `logging.pii = "hashed"` it prints `h:` + the first 8 hex chars of the blind index (default `"masked"`).
   - A test captures the log output of a full inbound+outbound e2e flow and asserts that no fixture phone number or text appears (todo 48).
4. **Metrics** (prometheus-client, text exposition at `/metrics`). Label sets are bounded; **never** a number or user id as a label:
   - `dsgw_smpp_pdus_total{direction,command}`, `dsgw_smpp_session_state`, `dsgw_smpp_submit_total{line,result}`;
   - `dsgw_sms_inbound_total{line,kind}` (kind=mo|receipt|quarantine), `dsgw_sms_outbound_total{line,final_state}`;
   - `dsgw_telegram_requests_total{method,result}`, `dsgw_destination_paused{line}`;
   - `dsgw_inbound_backlog`, `dsgw_inbound_backlog_full_total`;
   - `dsgw_tls_kx_completed_total{endpoint,group}`, `dsgw_tls_pq_fallback_total{endpoint}`;
   - `dsgw_syslog_dropped_total`, `dsgw_store_errors_total{op}`, `dsgw_build_info{version}`.
5. **Health** (listener `[health] listen`, default `0.0.0.0:9464`, port >= 1024):
   - `GET /healthz` -> 200 `{"status":"ok"}` while the supervisor heartbeat is younger than 30s;
   - `GET /readyz` -> 200 when the store is open and the Telegram poller completed a `getUpdates` within 120s, else 503 `{"status":"not-ready"}`. SMPP bound state is a field and metric, **not** readiness (Metis M15);
   - `GET /metrics`; anything else -> 404 `{"status":"not-found"}`;
   - Headers on every response: the http-services overlay table plus `Content-Type`. No `Server` header.
   - `healthcheck` subcommand: a TCP connect to `127.0.0.1:<port>` with a raw HTTP/1.1 `GET /healthz`, 3s timeout; exit 0 on 200, 1 otherwise. No reqwest.

6. **Audit events** (IS-4). Target `dsgw_core::audit`, level INFO, never filtered out by the default filter (the default `logging.filter` is `"info"`; operators who lower it are warned at startup if `dsgw_core::audit` would be suppressed). One event per:
   - `event = "sms_send_attempt"` (an authorized request, or an authorized Retry, was persisted as Pending): fields `user` (Telegram user id), `line`, `destination` (`MaskedNumber`), `outbound_id`, `retry` (bool);
   - `event = "sms_send_denied"`: fields `user`, `chat`, `line` (if resolved), `destination` (masked, if parsed), `reason` (the `Denial` variant name);
   - `event = "sms_submit_result"`: fields `outbound_id`, `line`, `outcome` (`submitted | rejected | throttled | unknown | expired`), `segments_accepted`, `segments_total`, `command_status` (hex, if any).
   - Telegram user ids are not phone numbers and may be logged; message text never is.

#### §R12 Configuration schema (TOML; `deploy/config.example.toml` is the canonical example and a test parses it)
Env overlay: `DSGW__<SECTION>__<KEY>` (double underscore), for non-secret scalar keys only. Secrets come **only** from `*_file` keys. Durations use humantime-like strings parsed by our own `DurationStr` (`"30s"`, `"10m"`, `"48h"`, `"7d"`).
```toml
[instance]
data_dir = "/var/lib/dinstar-smpp-gw"
worker_threads = 2
allow_gid_zero = false
landlock = "best-effort"            # off | best-effort | required

[logging]
format = "json"                     # json | text
filter = "info"
pii = "masked"                      # masked | hashed
[logging.syslog]
enabled = false
transport = "tls"                   # udp | tcp | tls
address = "logs.example.net:6514"
facility = "daemon"
max_message_len = 2048
# hostname = "bridge-1"
[logging.syslog.tls]
server_name = "logs.example.net"
roots = "webpki"                    # webpki | file | webpki+file
# ca_file = "/run/secrets/syslog_ca"
# client_cert_file = "/run/secrets/syslog_cert"
# client_key_file = "/run/secrets/syslog_key"
min_tls = "1.3"
pq_mode = "prefer"

[health]
listen = "0.0.0.0:9464"

[crypto]
storage_keys_file = "/run/secrets/dsgw_storage_keys"
export_recipients = ["age1pq..."]

[gateway]
transport = "smpp"                  # smpp | legacy (legacy only after todo 43)
host = "192.0.2.10"
port = 2775
system_id = "dsgw"
password_file = "/run/secrets/dsgw_smpp_password"
system_type = ""
interface_version = "auto"          # auto | 3.4 | 5.0
bind = "transceiver"
window = 1
bind_timeout = "15s"
response_timeout = "60s"
enquire_link_interval = "30s"
reconnect_min = "2s"
reconnect_max = "120s"
throttle_pause = "10s"
shutdown_grace = "10s"
max_pdu_len = 66560
dest_ton = 0
dest_npi = 1
dest_plus = false
source_addr = ""
source_ton = 0
source_npi = 0
dc0_alphabet = "gsm7-unpacked"      # gsm7-unpacked | gsm7-packed | latin1
outbound_gsm7 = false
long_message = "udh8"               # udh8 | udh16 | sar | payload
registered_delivery = true
inbound_line_resolution = "only-line"  # only-line | destination-addr | tlv  (set by decision 0001)
# inbound_line_tlv = 0x1401          # when inbound_line_resolution = "tlv"
[gateway.tls]
enabled = false

[[lines]]
id = "personal"
port = 0
label = "Personal SIM"
# msisdn = "+79990000001"
routing_prefix = ""
owner = 111111111
send_enabled = true
daily_send_cap = 200
national_prefix_8_to_plus7 = false

[telegram]
bot_token_file = "/run/secrets/dsgw_telegram_bot_token"
api_base_url = "https://api.telegram.org"   # https required unless host is loopback
# proxy_url_file = "/run/secrets/dsgw_telegram_proxy"  # http://, https://, socks5://, socks5h://
poll_timeout = "50s"
display_time_zone = "UTC"
pq_mode = "prefer"
pq_fallback_cooldown = "1h"
min_tls = "1.3"

[[telegram.users]]
id = 111111111
name = "owner"
lines = ["personal"]
may_select_line = false
allowed_destination_prefixes = ["+7"]
per_minute = 5
per_day = 50

[[telegram.destinations]]
user = 111111111
line = "personal"
chat_id = 111111111
mode = "direct"                     # direct | forum
default_for_chat = true
allow_shared_chat = false
allowed_extra_member_ids = []

[limits]
max_segments = 6
inbound_backlog_max = 10000
outbound_pending_ttl = "30m"
dlr_wait = "48h"
reassembly_timeout = "10m"
dedup_ttl = "10m"

[retention]
metadata_ttl = "7d"
unknown_body_ttl = "7d"
conversation_ttl = "30d"
quarantine_ttl = "7d"
# [[retention.history]]
# line = "personal"
# numbers = []
# keep_days = 90
```
Validation (beyond §R6.2):
- every `*_file` exists, is a regular file, and is not world-writable (WARN if world-readable);
- ports >= 1024 for `health.listen` (and the legacy listen port);
- `api_base_url` scheme https, unless the host is `127.0.0.1`, `::1` or `localhost`;
- the SMPP password is <= 8 bytes and ASCII;
- `system_id` <= 15 ASCII chars;
- durations are in range;
- unknown keys are an error (`#[serde(deny_unknown_fields)]` on every config struct);
- forbidden keys per Must NOT have.
- `check-config` prints to stdout at most 24 lines: `OK` or `INVALID`, the count of violations, the first violations (one line each, truncated to fit), the keys whose value differs from the default (one line each, secrets shown as `<from file: path>`), and the hint `full report: <path>` when `--out` is given. The full effective config and all violations go to `--out <file>`.

#### §R13 CLI (`dinstar-smpp-gw`)
| Subcommand | Purpose | Notes |
| --- | --- | --- |
| `run --config <path>` | the daemon | default config `/etc/dinstar-smpp-gw/config.toml` |
| `check-config --config <path> [--out <file>]` | validate; exit 0/2 | no network, no store open |
| `healthcheck [--port <n>]` | container health | §R11.5 |
| `probe smpp --config <path> --probe-config <path> --out <file> [--wait-inbound <dur>]` | device probe | §R14; takes the instance lock |
| `probe telegram-tls --config <path> --out <file> [--attempts 50]` | PQ handshake statistics to api.telegram.org (via the configured proxy) | records the group per attempt via the kx observer |
| `export --config <path> --out <file>` | age-encrypted logical backup | §R8.8 |
| `import --config <path> --in <file> --identity-file <path>` | restore into an empty data_dir | §R8.8 |
| `version` | version, git sha (build-time env `DSGW_GIT_SHA`), rustc version | stdout via `io::Write` |

#### §R14 Device probe, owner runbook and gates
- **Probe config** `deploy/probe.example.toml`:
  - `[[test_destinations]] line = "<id>", number = "+..."` (owner-owned; required for send tests; the probe **refuses** send tests without it);
  - `send_tests = ["ucs2-short", "gsm7-short", "ucs2-long-udh8", "ucs2-long-payload"]`, at most 4 SMS per line;
  - `inbound_wait` (default 10m);
  - `expected_inbound_markers` (default `["probe-port-<n>"]` per line).
- **Steps** of `probe smpp`:
  1. TCP connect.
  2. `bind_transceiver` with 0x50, then (if not OK) 0x34; record the statuses, `system_id` and all TLVs. If both fail, try `bind_transmitter` and `bind_receiver` separately and record.
  3. Three `enquire_link`s, recording RTT.
  4. Wait for MC-initiated `enquire_link` or deliver_sm for up to `inbound_wait`, while showing the prompt: "Send an SMS with text `probe-port-<n>` to the SIM in port <n> now (one per line)". Record every inbound PDU.
  5. Per line, for each enabled send test: submit, record the resp status, message_id and the elapsed time; wait for receipts until `inbound_wait` ends.
  6. Unbind and write the report.
- **Report** (JSON, file mode 0o600):
  - `bind` (per attempt: interface_version sent, status, sc_interface_version, system_id);
  - `enquire_link_rtt_ms`;
  - `inbound[]`: command, all mandatory fields structurally, TLVs (tag, len, value hex only for tags that are neither `message_payload` nor address-like per the redaction rule below), `pdu_hex_redacted` (the PDU with every redacted byte range replaced by `00`);
  - `sends[]`;
  - `receipts[]`;
  - `observations`: computed booleans: `tlvs_allowed`, `dest_addr_matches_line_msisdn` per inbound, `vendor_tlvs_present`, `dc0_seen`, `udh_seen`, `sar_seen`, `payload_seen`, `receipt_id_matches_submit_id`.
- **Redaction** (Metis M18):
  - address octets, and the values of address-like TLVs (`callback_num` 0x0381, `source_subaddress` 0x0202, `dest_subaddress` 0x0203, and every vendor TLV in 0x1400-0x3FFF), are replaced by `"<len, ton/npi if any, sha256-8 salted>"`; the salt is per report, random, and not stored, so equality inside one report stays visible;
  - short_message/payload bytes are replaced by their length, **unless** the decoded text matches `^probe-port-\d{1,2}$` or is a probe-sent test text, in which case it is kept.
- **Stdout:** a summary of at most 24 lines (owner brief section 8). Test: `| wc -l` <= 24.
- **Owner gates.** The executor prepares, stops and asks. The owner acts in the web UI. Nothing is automated.
  - **G1 - Enable SMPP** (owner decision, maintenance window, the restart drops calls): the runbook lists the current API mode to note down first, the exact fields (`API: SMPP`, listener port, password of at most 8 chars), the restart, and how to revert (re-select the noted mode, restart). Then run `probe smpp` without send tests.
  - **G2 - Transport decision.** From the probe report, the executor writes `docs/decisions/0001-device-transport.md` with the decision table:
    - (a) inbound PDUs carry a field that distinguishes the SIM: `destination_addr == msisdn` or a vendor TLV. Transport is **SMPP**, `inbound_line_resolution` = that method, todos 42-43 skipped;
    - (b) only one line is configured, so transport is SMPP with `only-line`;
    - (c) otherwise transport is **Legacy**: todos 42-43 become active; the owner decides G1' (switch API mode to Old Version), which turns SMPP off entirely (Metis B1);
    - TRX accepted? If not, todo 44 becomes active.
    - The owner confirms the decision record (approval recorded in the file).
  - **G3 - Routing rules** (owner decision; only for SMPP with more than one line): per line one `SMS Routing` rule `Source=SMPP, Destination Number=<prefix>, Destination Port=port-<n>, Digits to be Deleted=<len(prefix)>, Prefix to Add=<"" or "+">`. Then `probe smpp` with send tests; the report shows which `dest_ton/dest_npi/dest_plus/prefix-to-add` combination delivered.
  - **G4 - Access rule** (owner decision): `Security Center -> Access Rules`, allow the SMPP port only from the bridge host's IP.
- Runbook: `docs/device-runbook.md` (todo 26): a step list per gate, with screenshots referenced by manual page, plus "what you should see" and "how to revert".

#### §R15 Legacy TCP API transport (conditional; active only if decision 0001 = Legacy)
Source: findings F6 (DWG SMS API v1.4).
- The bridge listens on `gateway.legacy.listen` (port >= 1024; allowed peer IPs `gateway.legacy.allowed_peers`). The gateway connects to it.
- Header: `Length` (u32 BE, body length), `ID` (16 octets: MAC 8, time u32 BE, serial u32 BE), `Type` (u16 BE), `Flag` (u16 BE, unused).
- Types per F6: 0x00 keepalive, 0x01/0x02 send request/response, 0x03/0x04 send result/response, 0x05/0x06 receive/response, 0x07/0x08 status/response, 0x09-0x0C USSD (codec only).
- The authentication frame layout is **unknown**: todo 42 starts with `probe legacy --listen <addr> --duration <d>` capture support (an addition to todo 25's probe module), and the owner runs it after G1'. The frame layout is then fixed in the decision record before any codec code for authentication is written.
- Credentials: `gateway.legacy.user_id`, `gateway.legacy.password_file`.
- Behaviour mapping:
  - send = 0x01 with an explicit `port` (= `line.port`), encoding 1 (Unicode, UTF-16BE);
  - 0x02 result `0` = accepted (Submitted), other codes = Rejected;
  - 0x03 per-number result -> Delivered-to-SMSC semantics (`Accepted`);
  - 0x05 receive -> inbound with an explicit port (line = the port's line);
  - 0x07 status -> metric `dsgw_port_status{line}` and `/lines`.
- The acknowledgement rules of §R4.13 apply to 0x05 (store first, then 0x06).
- Ambiguity: a connection loss after 0x01 but before 0x02 -> Unknown.

#### §R16 Container and deployment
1. **Containerfile** (todo 37, `deploy/Containerfile`), multi-stage.
   - Builder: the exact image and packages come from spike todo 5. Default candidate: `docker.io/library/rust:1.100.1-alpine` plus `apk add musl-dev gcc g++ make cmake perl clang` (aws-lc-sys).
   - Build: `cargo auditable build --release --locked --target <arch>-unknown-linux-musl -p dinstar-smpp-gw`, then `strip`.
   - Assert static: `readelf -d` shows no `NEEDED`, and `file` says "statically linked".
   - Runtime: `gcr.io/distroless/static-debian13:nonroot`. Both FROM lines are pinned `@sha256:<digest>`, resolved at implementation time with `podman manifest inspect` / `skopeo inspect --raw` and recorded with the tag in a comment.
   - `USER 65532:65532`, `ENTRYPOINT ["/usr/local/bin/dinstar-smpp-gw"]`, `CMD ["run","--config","/etc/dinstar-smpp-gw/config.toml"]`, `EXPOSE 9464`, no shell.
   - `[profile.release]`: `panic = "abort"`, `lto = "fat"`, `codegen-units = 1`, `strip = "symbols"`, `overflow-checks = true`, `debug = false`.
2. **seccomp** (`deploy/seccomp.json`; Metis M14):
   - `defaultAction: SCMP_ACT_ERRNO` (errnoRet 1, EPERM); arches x86_64 and aarch64.
   - An allowlist built by: (a) starting from Podman's default profile (`/usr/share/containers/seccomp.json`) **filtered** to the syscalls the smoke actually needs; (b) running the smoke with a `SCMP_ACT_LOG` variant (`deploy/seccomp.log.json`, generated by the script) and reading the audit log where available. Rootless hosts often cannot read the audit log, so the fallback is iterative: run under ERRNO and fix every EPERM the smoke surfaces.
   - Never allow: `clone3` (ENOSYS rule instead, see todo 38), `ptrace`, `process_vm_*`, `kexec_*`, `*mount*`, `pivot_root`, `bpf`, `perf_event_open`, `keyctl`, `add_key`, `request_key`, `init_module`, `finit_module`, `delete_module`, `userfaultfd`, `unshare`, `setns`, `clone` with namespace flags (argument filter on `clone` flags `CLONE_NEW*` denied), `execve`/`execveat` (allowed only for the initial exec: Podman applies seccomp before exec, so `execve` must be present; document that no exec happens afterwards, which the clippy ban guarantees).
3. **Quadlet** (`deploy/quadlet/dinstar-smpp-gw.container`, `dinstar-smpp-gw-data.volume`):
   - `Image=ghcr.io/andrico21/dinstar-smpp-gw:<tag>`; `User=65532`; `Group=65532`; `ReadOnly=true`; `ReadOnlyTmpfs=false`; `DropCapability=all`; `NoNewPrivileges=true`; `SeccompProfile=%h/.config/dinstar-smpp-gw/seccomp.json`;
   - `Volume=dinstar-smpp-gw-data.volume:/var/lib/dinstar-smpp-gw:Z`; `Volume=%h/.config/dinstar-smpp-gw/config.toml:/etc/dinstar-smpp-gw/config.toml:ro,Z`;
   - `Secret=dsgw_telegram_bot_token,type=mount,target=/run/secrets/dsgw_telegram_bot_token,mode=0400,uid=65532,gid=65532` and the same for `dsgw_smpp_password` and `dsgw_storage_keys`;
   - `PublishPort=127.0.0.1:9464:9464`; `HealthCmd=/usr/local/bin/dinstar-smpp-gw healthcheck`; `HealthInterval=30s`; `HealthStartPeriod=30s`; `Notify=healthy`; `PodmanArgs=--pids-limit=128 --memory=256m`.
   - `[Service] Restart=on-failure`, `TimeoutStopSec=40`. `[Install] WantedBy=default.target`.
   - Validated with `/usr/libexec/podman/quadlet -dryrun -user` (Podman 5.7.0 is available locally).
4. **Publishing** (tags `v*` only; todo 40 release workflow):
   - Build amd64 on `ubuntu-24.04` and arm64 on `ubuntu-24.04-arm`, natively (Metis M20), with `buildah`.
   - Push by digest to `ghcr.io/andrico21/dinstar-smpp-gw`, then create the manifest list.
   - `cosign sign --yes` (keyless OIDC; this writes to the public Rekor log, D11 accepted, Metis m5).
   - `cargo cyclonedx` SBOM attached via `cosign attest --type cyclonedx`.
   - GitHub release with the SBOM and checksums.

#### §R17 CI (local-first; D12)
1. **`scripts/ci-local.sh`** (bash, `set -euo pipefail`). Legs run in this order. Each writes `target/ci-local/<leg>.log`. The script prints at most one screen: one `PASS|FAIL|SKIP <leg> (<secs>s)` line per leg, plus the failing log's tail (20 lines) for the first failure. It exits non-zero on any FAIL.
   - **Modes:** `--quick` runs legs 1-6 and 8 only. `--ci` makes missing optional tools a FAIL instead of a SKIP. `--container` adds leg 16.
   - Legs:
     1. `typos`
     2. `taplo fmt --check` + `taplo lint`
     3. `cargo fmt --all --check` (stable), plus the nightly fmt check when the toolchain from `scripts/toolchains.env` is installed (SKIP otherwise, FAIL with `--ci`)
     4. `python3 scripts/check-lint-policy.py`
     5. `CARGO_BUILD_WARNINGS=deny cargo check --workspace --all-targets --all-features --keep-going`
     6. `cargo clippy --workspace --all-targets --all-features -- -D warnings`, then per library `cargo clippy -p <lib> --all-targets -- -D warnings`
     7. `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features`
     8. `cargo nextest run --workspace --all-features` + `cargo test --workspace --doc --all-features`
     9. `cargo machete crates`
     10. `cargo deny check`
     11. `cargo audit`
     12. `cargo vet --locked`
     13. `gitleaks detect --no-banner --redact`
     14. `zizmor .github/workflows` + `actionlint` (SKIP if no `.github`)
     15. fuzz build check: `cargo +<nightly> fuzz build` (SKIP when `fuzz/` does not exist yet or the nightly is missing; FAIL with `--ci` only for a missing nightly once `fuzz/` exists)
     16. container: `scripts/container-smoke.sh`
   - `scripts/install-git-hooks.sh` installs a `pre-push` hook that runs `scripts/ci-local.sh --quick`.
2. **GitHub Actions** (todo 40). Every `uses:` is pinned to a full commit SHA with a `# vX.Y.Z` comment (verified 2026-12-16):
   - `actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1` (v7.0.1);
   - `actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9` (v7.0.2);
   - `actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333` (v8.0.2);
   - `Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0` (v2.9.3);
   - `taiki-e/install-action@796b71f44efba433c90f3fb578eeb2fc2e0c364c` (v2.91.2);
   - `step-security/harden-runner@a0aec960f8e7f7f2a0335a089fb53d28a4bedeab` (v2.24.0);
   - `crate-ci/typos@530a344fe896d73d3051f14d9985d10463c95fba` (v1.53.0);
   - `zizmorcore/zizmor-action@1b4550e929643b8b26a62303c6bd64814271a4f1` (v0.9.2);
   - `redhat-actions/buildah-build@fe349219661724c38ee6c7c550cf888f5516b32e` (v3.2.0);
   - `redhat-actions/podman-login@7719287bc958425c28c9137c5c95a2c13dae854b` (v2.0.1);
   - `redhat-actions/push-to-registry@8574edeb4472e7345a0730cd12948183718000d3` (v3.0.1);
   - `sigstore/cosign-installer@881c63bd87e38389154debd8331404ce7ca8a3ab` (v4.1.4);
   - Before pinning, re-verify each with `gh api repos/<o>/<r>/releases/latest` and update it if newer (Version Policy). `dtolnay/rust-toolchain` is not used: runners use `rustup toolchain install stable --profile minimal -c clippy,rustfmt,rust-docs`, with the version printed and quoted in YAML as `"1.100"` where a version appears.
   - `.github/workflows/ci.yml`:
     - `on: pull_request` and `push: branches: [main]`, with `paths-ignore: ['docs/research/**', '**/*.md']`. Markdown-only changes are skipped, except `RUST_GUIDELINES.md`, which re-includes via a `paths` filter in a separate small `lint-policy` job;
     - `concurrency: { group: ci-${{ github.ref }}, cancel-in-progress: true }`, `permissions: contents: read`;
     - job `gate`: harden-runner (egress audit), checkout, rust-cache, install-action for the §R3.8 tools at their versions, `scripts/ci-local.sh --ci`;
     - job `workflows`: zizmor + actionlint.
   - `.github/workflows/scheduled.yml`:
     - `schedule: cron "17 3 * * 1"` (weekly) plus `workflow_dispatch`;
     - jobs: `mutants` (`cargo mutants -p dsgw-smpp-codec -p dsgw-sms -p dsgw-core --in-place --timeout 300`), `fuzz` (dated nightly, each target `-max_total_time=300`), `semver` (informational, `continue-on-error: true`), `deps` (a `cargo update --dry-run` report artifact);
     - `container-smoke` runs only on `workflow_dispatch`.
   - `.github/workflows/release.yml`: `on: push: tags: ['v*']`, `permissions: contents: write, packages: write, id-token: write`, per §R16.4.
   - `.github/dependabot.yml`: ecosystems `cargo`, `github-actions`, `docker` (deploy/), weekly, `cooldown: default-days: 3`.
   - Repository settings (owner action, documented in `docs/operations.md`): secret scanning plus push protection on, `main` branch protection requiring `gate`.

#### §R18 Test conventions (lint-compatible; from spike todo 4)
1. **Unit tests:** `#[cfg(test)] mod tests` in the same file, carrying the two sanctioned expects (§R3.6).
   - Each test fn has a `///` doc comment saying what it pins.
   - Tests return `Result<(), Box<dyn core::error::Error>>` and use `?`. **No `unwrap`/`expect`/`panic!` outside `assert*!`**.
   - Never copy the reference `privileges.rs` test module verbatim: it uses `#[allow]` at line 385 (Metis 1).
2. **Integration tests** (`tests/<name>.rs`) also wrap their tests in `#[cfg(test)] mod tests { ... }`.
3. **`proptest!` and `#[tokio::test]`:** use the exact patterns proven by spike todo 4 (recorded in `docs/research/lint-trap-spike.md`). Where an expansion trips a lint, put an `#[expect]` on the enclosing module, register it, and get an owner ruling. Rulings are asked **once** per pattern, in todo 4.
4. **Time:**
   - Session and timer tests run under `#[tokio::test(start_paused = true)]` over `tokio::io::duplex`, never real sockets (Metis 38).
   - Real-socket tests (fake Bot API over loopback, health listener) run with real time and await explicit signals (channels/oneshots), each wrapped in `tokio::time::timeout(Duration::from_secs(10), ...)` as a hang guard only.
   - Rate limiters take an injected `Clock` trait (`fn now(&self) -> tokio::time::Instant`), so token-bucket tests advance time deterministically.
5. **Fakes:**
   - `FakeSmsc` (dsgw-testkit) is scriptable: a sequence of expectations and actions (expect bind with version X -> respond status/TLVs; respond to submit with status/message_id/delay; inject deliver_sm; drop the connection after N PDUs). It records every PDU received.
   - `FakeBotApi` (axum on 127.0.0.1:0) holds an updates queue, records requests, and has scriptable errors (429 with `retry_after`, 409, 400, 403, 5xx).
   - Both expose `wait_for(predicate)` futures, so a test subscribes before triggering.
6. **Store tests** use `tempfile::TempDir`, one per test.
7. **Evidence:** every todo saves its test transcript under `.omo/evidence/` (§Verification strategy).

#### §R19 Future seams (design notes only; nothing else is built)
- `DeviceTransport` trait (core):
  ```rust
  async fn submit(&self, OutboundSms) -> Result<SubmitReceipt, SubmitError>;
  fn events(&self) -> mpsc::Receiver<TransportEvent>;
  fn state(&self) -> TransportState;
  ```
  It is used with generics, not `dyn`. Implementations: `SmppTransport`, (`LegacyTransport`), `FakeTransport` (tests).
- `Messenger` trait (core): `deliver(Destination, InboundRender) -> Result<DeliveryIds, DeliverError>`, `react(...)`, `reply(...)`. Implementations: `TelegramMessenger`, plus a fake for tests.
  - WhatsApp (Cloud API, Graph webhook HMAC-SHA256, 24h window, templates) and email (lettre 0.11.26 SMTP, async-imap 0.12.0 IDLE) would be further `Messenger` implementations. A REST API (axum, RFC 9457 problem details, bearer tokens) would be an ingress like the Telegram poller.
  - SIP MESSAGE (RFC 3428): Dinstar support is unknown (F1); it would be a `DeviceTransport` (rsipstack 0.8.13 is the candidate).
  - OTLP: an additional `tracing` layer.
  - All of this is written up in `docs/future-channels.md`. No code.
- `LeaderGate` trait with `InstanceLock` (the file lock) as its only implementation, plus `docs/ha.md`: future leader election via a Kubernetes Lease or a Postgres advisory lock. SMPP allows one bind per account on the device, so HA means active/passive with a lease.

## Todos
> Implementation + Test = ONE todo. Never separate.
<!-- APPEND TASK BATCHES BELOW THIS LINE WITH edit/apply_patch - never rewrite the headers above. -->
<!-- TODOS-ANCHOR -->

### Wave 0 - bootstrap and spikes

- [x] 1. Bootstrap the strict workspace: git repo, manifests, lint profile, tooling configs, crate skeletons
  What to do / Must NOT do:
  - `git init -b main` in `/home/andrico/dinstar-smpp-gw`.
  - `.gitignore`: `target/`, `docs/refs/`, `.codegraph/`, `.omo/run-continuation/`, `*.pem`, `*.key`, `secrets/`, `fuzz/target/`, `fuzz/corpus/*/` except the seed dirs, `fuzz/artifacts/`.
  - Root `Cargo.toml`:
    - `[workspace] resolver = "3"`, `members = ["crates/*"]`, `exclude = ["fuzz", "spikes"]`;
    - `[workspace.package]`: `edition = "2024"`, `rust-version = "1.100"`, `license = "MIT OR Apache-2.0"`, `repository = "https://github.com/andrico21/dinstar-smpp-gw"`, `publish = false`, `keywords`, `categories`, `authors = ["andrico21"]`;
    - `[workspace.lints.*]` = the §R3.1 tables verbatim;
    - an empty `[workspace.dependencies]` (crates are added with `cargo add` in later todos).
  - Create the 11 member crates of §R1 (all except `dsgw-dinstar-legacy`), each with:
    - a `Cargo.toml` inheriting `edition`, `rust-version`, `license`, `repository`, `publish`, `keywords`, `categories`, `authors`;
    - its own `description`;
    - `[lints] workspace = true`;
    - `src/lib.rs` with a `//!` crate doc (no code). The binary has `src/main.rs`: a `//!` doc plus `fn main() -> std::process::ExitCode { std::process::ExitCode::SUCCESS }` with a `///` doc, and `[[bin]] test = false` until todo 24.
  - Write `clippy.toml` (§R3.2), `rustfmt.toml` (§R3.3), `.cargo/config.toml` (§R3.4), `deny.toml` (§R3.7, bans from §R2), `.cargo/audit.toml` (empty ignore), `_typos.toml` (`extend-exclude = ["docs/refs", "docs/research/agent-raw", "**/fixtures/**"]`), `.taplo.toml` (align with cargo fmt style).
  - Write `LICENSE-MIT`, `LICENSE-APACHE` (standard texts, copyright "andrico21"), a `README.md` stub (one paragraph plus "see docs/"), and a `RUST_GUIDELINES.md` pointer with this exact content shape:
    - the README-of-guidelines pointer text;
    - the repository `https://github.com/andrico21/rust-guidelines`;
    - the pinned core commit `5e41bd93dde2791de21dd30ffebe1a98363c5ec4`;
    - the load order of §R0.8;
    - the note "overlays drafted on branch `dinstar-smpp-gw-overlays`, pending owner review (todo 45)".
  - If Cargo `cargo_common_metadata` (clippy `cargo` group) or a Cargo lint demands a field that is not listed here, add the field (for example `readme` is exempt via `manual_readme`). Never allow the lint.
  - MUST NOT: add any dependency; add a `rust-toolchain.toml`; weaken any lint; write any code beyond the skeletons.
  Closes: GAP-11
  Parallelization: Wave 0 | Blocked by: - | Blocks: all
  References (executor has NO interview context - be exhaustive):
  - §R1, §R3.1-§R3.4, §R3.7;
  - `/home/andrico/rust-guidelines/RUST_GUIDELINES.md` lines 1628-2160 (section 9: profile, clippy.toml, Satisfying the profile) and 2967-3040 (deny.toml sample);
  - `/home/andrico/rust-guidelines/README.md` lines 22-42 (pointer file shape);
  - sip2tg `deny.toml` for licence-clarify syntax examples (`/home/andrico/sip2tg/deny.toml`).
  Acceptance criteria (agent-executable):
  - `cargo metadata --format-version 1 --no-deps | jq '.packages | length'` == 11;
  - `CARGO_BUILD_WARNINGS=deny cargo check --workspace --all-targets` exits 0;
  - `cargo clippy --workspace --all-targets --all-features -- -D warnings` exits 0;
  - `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps` exits 0;
  - `cargo deny check` exits 0 (cargo-deny 0.22.3; install it here if missing via `cargo install --locked cargo-deny@0.22.3`);
  - `grep -L 'workspace = true' crates/*/Cargo.toml` prints nothing.
  QA scenarios (name the exact tool + invocation; time and failures driven through a fake clock or an injected fault, never a real wait or outage):
  - happy: run the acceptance commands, transcript to evidence;
  - failure: temporarily add `#[allow(dead_code)] fn x() {}` to one lib, run clippy, observe the `allow_attributes` error, revert; record the transcript.
  - Evidence `.omo/evidence/task-1-dinstar-smpp-gw.txt`.
  Commit: Y | chore(workspace): bootstrap strict workspace with guideline lint profile
  Recommended task executor category: unspecified-high - many config files that must match external sources exactly.

- [x] 2. Gate scripts, exception register and supply-chain bootstrap (`scripts/`, `docs/exceptions.toml`, `supply-chain/`)
  What to do / Must NOT do:
  - Write `scripts/check-lint-policy.py` with checks (a)-(f) of §R3.5. Python 3 stdlib only (`tomllib`, `re`, `subprocess`, `urllib`); each check prints one `PASS`/`FAIL` line and the reasons.
    - The (e) completeness check ports the core section 9 "Keeping the profile complete" snippet (`RUST_GUIDELINES.md` lines 2018-2040) and compares the printed set with the 27 names in the exclusions table (lines 1967-1997).
    - The (f) expect gate parses every `expect(` attribute in `crates/**/*.rs` and `fuzz/**/*.rs` (including `cfg_attr(..., expect(...))`). An occurrence passes if it matches one of the sanctioned forms of §R3.6 (compared by lint set plus reason text), or if `docs/exceptions.toml` has an entry with matching `location` and `lint_or_item` and a `owner_ruling_date` that is a valid date (not `PENDING`).
  - Write `docs/exceptions.toml` with the six 2026-12-16 owner rulings (§R3.6) as entries `OR-1`..`OR-6`.
  - Write `scripts/toolchains.env` (`FMT_NIGHTLY=nightly-2026-12-01`, `FUZZ_NIGHTLY=nightly-2026-12-01`; verify they are installable, else pick the newest dated nightly that is).
  - Write `scripts/install-tools.sh` (§R3.8: exact versions, `--locked`; actionlint and gitleaks downloaded from GitHub releases into `~/.local/bin` with sha256 verification against the release's checksums file).
  - Write `scripts/ci-local.sh` (§R17.1, all legs, modes `--quick`/`--ci`/`--container`, one-screen summary).
  - Write `scripts/install-git-hooks.sh` (a pre-push hook running `--quick`).
  - Run `cargo vet init` and the five `cargo vet import`s (§R3.9); commit `supply-chain/`.
  - MUST NOT: make any leg silently pass when its tool is missing in `--ci` mode; weaken the checks to make the bootstrap pass.
  Closes: GAP-11
  Parallelization: Wave 0 | Blocked by: 1 | Blocks: 4, 7-48
  References: §R3.5-§R3.9, §R17.1; `RUST_GUIDELINES.md` lines 1651-1671 (policy), 1919-1921 (inheritance), 3293-3330 (required CI tools), 3041-3056 (cargo vet); owner brief section 8 (one-screen output).
  Acceptance criteria (agent-executable):
  - `bash scripts/install-tools.sh` exits 0;
  - `python3 scripts/check-lint-policy.py` exits 0 and prints 6 PASS lines;
  - `scripts/ci-local.sh` exits 0, and `scripts/ci-local.sh | wc -l` <= 24;
  - `cargo vet --locked` exits 0.
  QA scenarios:
  - happy: full run of `scripts/ci-local.sh`;
  - failure 1: add `#![allow(unused)]` to a lib -> check (d) FAILs, exit != 0, revert;
  - failure 2: add `#[expect(clippy::unwrap_used, reason = "x")]` with no register entry -> check (f) FAILs;
  - failure 3: remove `workspace = true` from one member -> check (b) FAILs;
  - failure 4: set an entry's date to `PENDING` -> FAIL.
  - Evidence `.omo/evidence/task-2-dinstar-smpp-gw.txt`.
  Commit: Y | ci(local): add lint-policy gate, local CI script, exception register, cargo-vet
  Recommended task executor category: unspecified-high - scripting with exact semantics and negative tests.

- [x] 3. Reference fetcher with checksums and text extraction (`scripts/fetch-refs.sh`)
  What to do / Must NOT do:
  - Write `scripts/fetch-refs.sh`:
    - download every §R0.4 document to `docs/refs/` (gitignored), verify each SHA-256 (fail on mismatch);
    - download RFCs 3629, 2781, 3966, 5424, 5425, 5426, 6587, 9325, 9846, 10024, 9457 as `.txt`;
    - create a Python venv in `target/refs-venv` (bootstrapping pip with `python3 -m venv` + `get-pip.py` when `ensurepip` is missing, as the planner had to), install `pypdf==7.4.0`, and extract every PDF to `docs/refs/<name>.txt` with `=== PAGE n ===` markers.
  - Write `docs/references.md` (tracked; `docs/refs/` itself stays untracked) listing each source, URL, SHA-256 and what it is used for (§R0).
  - MUST NOT: commit PDFs or extracted texts (licensing), or skip checksum verification.
  Closes: GAP-11 (supports GAP-1/2/3)
  Parallelization: Wave 0 | Blocked by: 1 | Blocks: 7-14
  References: §R0.4 (URLs and SHA-256); `/tmp/opencode/refs/` (the planner's local copies; may be gone; do not depend on it).
  Acceptance criteria:
  - `bash scripts/fetch-refs.sh` exits 0;
  - `ls docs/refs/*.txt | wc -l` >= 15;
  - `grep -c "interface_version" docs/refs/SMPP_v5.txt` >= 10;
  - `git check-ignore docs/refs/SMPP_v5.pdf` exits 0.
  QA scenarios:
  - happy: a fresh run;
  - failure: edit one expected SHA-256 in the script, run, expect a non-zero exit and the message `checksum mismatch: SMPP_v5.pdf`; revert.
  - Evidence `.omo/evidence/task-3-dinstar-smpp-gw.txt`.
  Commit: Y | docs(refs): add checksum-verified reference fetcher
  Recommended task executor category: quick - one script plus a doc.

- [x] 4. Lint-trap spike: prove every test and derive pattern under the full profile, and request owner rulings once
  What to do / Must NOT do:
  - Create a temporary crate `spikes/lint-traps` (excluded from the workspace; give it its own `[workspace]` with the lint tables copied verbatim, and delete the directory at the end of the todo). Inside it, prove compiling and clippy-clean (`cargo clippy --all-targets -- -D warnings`) patterns for:
    - (a) a unit test module with the sanctioned expects and `Result`-returning tests;
    - (b) an integration test file wrapped in `#[cfg(test)] mod tests`;
    - (c) `proptest!` with a strategy;
    - (d) `#[tokio::test(start_paused = true)]` with `tokio::io::duplex`;
    - (e) a `#[non_exhaustive]` public enum from one crate matched exhaustively in another, together with `wildcard_enum_match_arm` (create two spike crates for this);
    - (f) `thiserror` derive on a public error enum;
    - (g) `serde` derive with `deny_unknown_fields`;
    - (h) an `axum` handler returning headers;
    - (i) `clap` derive;
    - (j) `tracing` macros with fields;
    - (k) the `pub use` facade with `#![expect(clippy::pub_use, ...)]`;
    - (l) `dead_code_pub_in_binary` in a lib with unit tests;
    - (m) `#[deny(clippy::missing_trait_methods, reason = ...)]` on a delegating trait impl;
    - (n) a manual `Debug` for a PII newtype;
    - (o) `cargo-fuzz` `fuzz_target!` in a `fuzz/`-style crate with the lint tables (`cargo +$FUZZ_NIGHTLY fuzz build`);
    - (p) GSM-table-style `'\u{00A3}'` char literals and `match` on them;
    - (q) `split_first_chunk::<4>()` integer reads plus `checked_sub` in a decoder.
  - Record each working snippet verbatim plus the lints each one triggered in `docs/research/lint-trap-spike.md`; later todos copy them.
  - Duplicate-crate batch: in the spike crate, `cargo add` the complete §R2 dependency set with the listed features, then run `cargo tree -d --target x86_64-unknown-linux-musl` and `cargo tree -d --target aarch64-unknown-linux-musl`. Every duplicate becomes one `PENDING` register entry (`kind = duplicate-crate`, naming the dependency chain), all asked in **one** question to the owner; record the rulings and mirror them into `clippy.toml` `allowed-duplicate-crates` and `deny.toml` `[bans] skip` when todo 1's files are next touched (this todo).
  - If a pattern needs an `#[expect]` that is not sanctioned (§R3.6), add a `PENDING` entry to `docs/exceptions.toml` for that **pattern** and STOP: ask the owner with the question tool for one ruling per pattern (option text: the lint, why it fires, the narrowest location). Record the rulings with today's date, then continue.
  - MUST NOT: leave `spikes/` in the tree; add any group-level allow.
  Closes: GAP-11
  Parallelization: Wave 0 | Blocked by: 2 | Blocks: 7-48
  References: §R18; Metis failure points 1-10 (recorded in `.omo/drafts/dinstar-smpp-gw.md`, Findings); `RUST_GUIDELINES.md` lines 2044-2148 (Satisfying the profile), 2068-2077 (test module expects), 2078-2083 (dead_code_pub_in_binary), 1999-2010 (per-item deny of excluded lints).
  Acceptance criteria:
  - `docs/research/lint-trap-spike.md` exists with sections (a)-(q), each containing a fenced code block and a "lints observed" line;
  - `test ! -d spikes`;
  - `python3 scripts/check-lint-policy.py` exits 0 (no PENDING entries left).
  QA scenarios:
  - happy: the clippy transcript of the spike crate before deletion, saved to evidence;
  - failure: for pattern (e), first write the match with a `_ =>` arm, capture the clippy error, then the fixed version.
  - Evidence `.omo/evidence/task-4-dinstar-smpp-gw.txt`.
  Commit: Y | docs(research): record lint-compatible patterns for tests, derives and fuzzing
  Recommended task executor category: deep-low - discovery work against the compiler; must settle each pattern from evidence.

- [x] 5. Build spike: a static musl binary with rustls/aws-lc-rs running in distroless static under rootless Podman
  What to do / Must NOT do:
  - In a temporary crate (`spikes/build`, deleted at the end), write a binary that builds a rustls `ClientConfig` with the aws-lc-rs provider and the `X25519MLKEM768` group, then connects to `example.com:443` (or, offline, does a handshake against an in-process rustls server on loopback).
  - Build it inside `docker.io/library/rust:1.100.1-alpine` with `podman build` for `x86_64-unknown-linux-musl`. Determine the **minimal** apk package set needed by `aws-lc-sys` (start with `musl-dev gcc g++ make cmake perl clang`, and remove packages one at a time until the build fails; record the minimal set).
  - Verify the binary is static (`readelf -d` shows no NEEDED) and that it runs in `gcr.io/distroless/static-debian13:nonroot` with `podman run --rm --user 65532:65532 --read-only --cap-drop=all --security-opt no-new-privileges`.
  - Resolve the current digests of both images with `podman manifest inspect` / `skopeo inspect` and record them.
  - Write `docs/research/build-spike.md` (packages, digests, commands, binary size) and `deploy/Containerfile.draft`, which todo 37 finalises.
  - arm64: record that it is verified only in the release workflow (native `ubuntu-24.04-arm` runner).
  - MUST NOT: use glibc static tricks, or a C TLS library.
  Closes: GAP-12
  Parallelization: Wave 0 | Blocked by: 1 | Blocks: 26, 37
  References: §R16.1; Metis M20.
  Acceptance criteria:
  - `docs/research/build-spike.md` contains `minimal packages:` and two `sha256:` digests;
  - the evidence shows `podman run ... distroless` exit 0 with the handshake success line (or the loopback variant).
  QA scenarios:
  - happy: the podman build and run transcript;
  - failure: build without `cmake` (or without whichever package proved necessary) and record the aws-lc-sys error.
  - Evidence `.omo/evidence/task-5-dinstar-smpp-gw.txt`.
  Commit: Y | docs(research): prove static musl build with aws-lc-rs in distroless
  Recommended task executor category: deep-low - toolchain discovery with an empirical exit criterion.

- [x] 6. TLS/PQ and age spike: Telegram PQ handshake statistics, reqwest preconfigured TLS, `age::pq` round-trip
  What to do / Must NOT do:
  - In a temporary crate `spikes/tls-age` (deleted at the end):
    - (a) Using tokio-rustls directly, do N=50 handshakes each to `api.telegram.org:443` with `pq_mode` `prefer`, `off` and `require` (§R9.2). Record success/failure counts, error kinds, and the negotiated group (`ClientConnection::negotiated_key_exchange_group()`). If there is no network, record `SKIPPED: no network` and keep the §R9.6 default.
    - (b) Prove that `reqwest 0.13` with `default-features = false, features = ["rustls-no-provider", "json", "socks"]` accepts our `rustls::ClientConfig` via `ClientBuilder::tls_backend_preconfigured(config)` (verify that the rustls versions resolve to one copy with `cargo tree -d`), and that `getMe` against a loopback fake answers.
    - (c) Prove that `age 0.13` `age::pq` can generate an identity, encrypt a 1 MiB stream through `Encryptor::with_recipients` to an `age1pq...` recipient, and decrypt it. Also check interop with the `age` CLI if `age --version` >= 1.3 is installed (else record "CLI interop not tested").
    - (d) Confirm the `SupportedKxGroup`/`ActiveKeyExchange` method list of the resolved rustls version against §R9.5.
  - Write `docs/research/tls-age-spike.md` with explicit yes/no outcomes per item.
  - If (c) fails, set `export_recipients` support to X25519-only and note it in the decision section of that doc. Todo 34 reads it.
  - MUST NOT: disable certificate verification in any experiment.
  Closes: GAP-6
  Parallelization: Wave 0 | Blocked by: 1 | Blocks: 15, 34
  References: §R9, §R8.8, §R2 (reqwest, age); rustls source `crypto/mod.rs` (SupportedKxGroup at line 393, ActiveKeyExchange at 459); reqwest `async_impl/client.rs:2209` (`tls_backend_preconfigured`); age `src/native/pq.rs` (recipient tag `mlkem768x25519`, prefix `age1pq`).
  Acceptance criteria:
  - `docs/research/tls-age-spike.md` has lines `pq-telegram:`, `reqwest-preconfigured: yes|no`, `age-pq-roundtrip: yes|no`, `kx-trait-methods: matches|differs`;
  - `test ! -d spikes`.
  QA scenarios:
  - happy: the evidence transcript of all four experiments;
  - failure: for (b), deliberately enable `rustls` (aws-lc default) **and** `ring` in the spike and show the `cargo deny check bans` failure from the §R2 ban.
  - Evidence `.omo/evidence/task-6-dinstar-smpp-gw.txt`.
  Commit: Y | docs(research): measure PQ TLS to Telegram and verify reqwest/age integration
  Recommended task executor category: deep-low - empirical verification with network and crypto APIs.

### Wave 1 - sans-IO libraries

- [x] 7. `dsgw-smpp-codec` foundations: header, command ids, status, primitives, TLV stream, sequence numbers, errors, PDU dispatch skeleton
  What to do / Must NOT do:
  - TDD. In `crates/dsgw-smpp-codec/src/`:
    - `header.rs`: `Header { command_length: u32, command_id: CommandId, command_status: CommandStatus, sequence_number: u32 }`, decoded with `split_first_chunk::<4>()` and `u32::from_be_bytes`; bounds per §R4.5 against a caller-supplied `max_pdu_len`.
    - `command.rs`: `CommandId { Known(KnownCommand), Other(u32) }` covering all §R4.2 ids, plus `is_response()` and `response_id()`.
    - `status.rs`: every command_status value transcribed from `docs/refs/SMPP_v5.txt` section 4.7.6, `CommandStatus { Known(KnownStatus), Other(u32) }`.
    - `primitives.rs`: `COctetString` read/write with max-including-NUL (bounded terminator search, error on overflow, never truncate); fixed-length `Octets`; `u8`/`u16`/`u32` BE readers over a cursor type `Reader<'a> { buf: &'a [u8] }` using `split_first_chunk`/`split_at_checked`.
    - `tlv.rs`: `TlvTag` (all tags from section 4.8.4 transcribed), `Tlv { tag: TlvTag, value: bytes::Bytes }`, `decode_tlvs(reader) -> Result<Vec<Tlv>, DecodeError>` (bounded by the remaining body; a length exceeding the remaining body is `InvalidTlvLength`), typed accessors for the §R4.4 typed tags.
    - `sequence.rs`: `SequenceNumber` per §R4.7.
    - `error.rs`: `DecodeError` and `EncodeError` (thiserror, `#[non_exhaustive]`).
    - `pdu.rs`: `pub enum Pdu` (`#[non_exhaustive]`) with variants `GenericNack`, plus `Unknown { command_id: u32, body: Bytes }` for valid-length unknown ids; `decode_pdu(frame, max_pdu_len) -> Result<Command, DecodeError>` where `Command { header, pdu }`; `encode_pdu(&Command, &mut BytesMut, EncodeOptions { tlvs_allowed }) -> Result<(), EncodeError>`.
    - `lib.rs`: module declarations and the public facade.
  - MUST NOT: depend on tokio or tracing; index slices; use `as`; log anything.
  Closes: GAP-1, GAP-2
  Parallelization: Wave 1 | Blocked by: 2, 3, 4 | Blocks: 8
  References:
  - §R4.1-§R4.7;
  - `docs/refs/SMPP_v5.txt` (header section 3.2; command_status section 4.7.6; TLV section 4.8);
  - overlay `binary-wire-protocols.md` (`/home/andrico/rust-guidelines/overlays/domains/binary-wire-protocols.md`);
  - `docs/research/lint-trap-spike.md` (q), (e), (f).
  Acceptance criteria:
  - `cargo nextest run -p dsgw-smpp-codec` passes with tests for:
    - header decode of `00000010 80000015 00000000 00000001` (enquire_link_resp, seq 1);
    - `command_length` 15 -> `InvalidCommandLength(15)`; `max_pdu_len + 1` -> `InvalidCommandLength`;
    - a C-Octet string at max-1, max (OK) and max+1 (error);
    - a TLV length overrunning the body -> error;
    - `SequenceNumber` 0x7FFF_FFFF.next() == 1;
    - unknown command id 0x0000_0099 with a valid length decodes to `Pdu::Unknown`.
  QA scenarios:
  - happy: the nextest transcript;
  - failure: proptest "decode never panics" over `vec(any::<u8>(), 0..300)` (part of the test suite) - transcript.
  - Evidence `.omo/evidence/task-7-dinstar-smpp-gw.txt`.
  Commit: Y | feat(codec): SMPP header, status, primitives and TLV framework
  Recommended task executor category: unspecified-high - careful protocol transcription under strict lints.

- [x] 8. `dsgw-smpp-codec` session-management PDUs: bind_* (+resp), outbind, unbind (+resp), enquire_link (+resp), generic_nack, alert_notification
  What to do / Must NOT do:
  - TDD in `crates/dsgw-smpp-codec/src/pdu/session.rs`. Typed bodies and encode/decode for:
    - `BindTransmitter`/`BindReceiver`/`BindTransceiver` (`system_id` C16, `password` C9, `system_type` C13, `interface_version` u8, `addr_ton`, `addr_npi`, `address_range` C41; limits per S5 section 4.1.1);
    - their `*Resp` (`system_id` C16 + optional TLVs, `sc_interface_version`); an empty body is permitted when `command_status != 0` (S5 section 4.1.1.2);
    - `Outbind`, `Unbind`/`UnbindResp`, `EnquireLink`/`EnquireLinkResp`, `GenericNack`, `AlertNotification`.
  - Add the variants to `Pdu`; wire them into `decode_pdu`/`encode_pdu`.
  - Add the helper `bind_resp.tlvs_allowed()` (§R4.1).
  - MUST NOT: accept a password over 8 chars (EncodeError); emit TLVs when `EncodeOptions.tlvs_allowed == false`.
  Closes: GAP-1, GAP-2
  Parallelization: Wave 1 (codec chain) | Blocked by: 7 | Blocks: 9
  References: §R4.1, §R4.6; `docs/refs/SMPP_v5.txt` section 4.1 (session management operations), section 2.11.2 (sc_interface_version).
  Acceptance criteria:
  - Golden tests:
    - `bind_transceiver{system_id:"dsgw", password:"secret", system_type:"", interface_version:0x50, ton 0, npi 0, address_range:""}` with seq 1 encodes to exactly `000000210000000900000000000000016473677700736563726574000050000000` (planner-verified; `command_length` == 33);
    - a bind_transceiver_resp without TLVs decodes with `tlvs_allowed() == false`;
    - with TLV `0210 0001 34` -> `true`.
  - Round-trip proptests for every PDU in this todo.
  QA scenarios:
  - happy: nextest -p dsgw-smpp-codec;
  - failure: a 9-char password -> `EncodeError::FieldTooLong { field: "password", max: 8 }`.
  - Evidence `.omo/evidence/task-8-dinstar-smpp-gw.txt`.
  Commit: Y | feat(codec): SMPP session management PDUs with version negotiation helper
  Recommended task executor category: unspecified-high - exact byte layouts.

- [x] 9. `dsgw-smpp-codec` message PDUs: submit_sm, submit_multi, deliver_sm, data_sm (+ resps)
  What to do / Must NOT do:
  - TDD in `pdu/message.rs`. Full mandatory field sets per S5 sections 4.2-4.3:
    - `service_type` C6;
    - source/dest TON/NPI/addr C21 (deliver_sm/data_sm C21; submit_multi destinations: `number_of_dests` + dest_flag SME/DL entries);
    - `esm_class`, `protocol_id`, `priority_flag`;
    - `schedule_delivery_time`/`validity_period` C17 (kept as validated strings, absolute or relative per section 4.7.23, empty allowed);
    - `registered_delivery`, `replace_if_present_flag`, `data_coding`, `sm_default_msg_id`, `sm_length` + `short_message` (<= 255 octets);
    - TLVs.
  - Responses: `message_id` C65 + TLVs; `submit_multi_resp` with `no_unsuccess` entries.
  - Enforce §R4.6: `short_message` non-empty plus a `message_payload` TLV -> `EncodeError::PayloadConflict`, and the same check on decode (`DecodeError::PayloadConflict`).
  - Add the helpers `esm_class_udhi()` (bit 0x40) and `esm_message_type()` (`& 0x3C`).
  - MUST NOT: interpret text here (bytes only).
  Closes: GAP-1, GAP-2
  Parallelization: Wave 1 (codec chain) | Blocked by: 8 | Blocks: 10
  References: §R4.6, §R4.11-§R4.12; `docs/refs/SMPP_v5.txt` sections 4.2 (submit), 4.3 (deliver/data), 4.7 (field definitions); findings F5 (36-char message_id).
  Acceptance criteria:
  - Golden tests:
    - the Diafaan-observed `submit_sm` (findings F5) `000000420000000400000000000000E200010130303030303030303030300001013536393832333337343834000000000000010000000B7465737420636173612035` decodes (planner-verified) to: seq 0xE2, `service_type` "", source TON 1 NPI 1 "00000000000", dest TON 1 NPI 1 "56982337484", esm_class 0, `registered_delivery` 1, data_coding 0, `short_message` "test casa 5"; it re-encodes identically;
    - its `submit_sm_resp` with the 36-char UUID message_id round-trips;
    - a deliver_sm with esm_class 0x04 reports `esm_message_type() == 0x04`.
  - Round-trip proptests.
  QA scenarios:
  - happy: nextest;
  - failure: `sm_length` 0 + empty `short_message` + no payload decodes fine, but `short_message` "x" + a payload TLV -> `PayloadConflict`.
  - Evidence `.omo/evidence/task-9-dinstar-smpp-gw.txt`.
  Commit: Y | feat(codec): SMPP message submission and delivery PDUs
  Recommended task executor category: unspecified-high.

- [x] 10. `dsgw-smpp-codec` ancillary PDUs: query_sm, cancel_sm, replace_sm, broadcast_sm, query_broadcast_sm, cancel_broadcast_sm (+ resps)
  What to do / Must NOT do:
  - TDD in `pdu/ancillary.rs`, per S5 sections 4.4-4.6 (broadcast operations with mandatory TLVs; `ESME_RMISSINGTLV` semantics are noted in docs, and decode reports `MissingTlv(tag)` when a mandatory TLV is absent).
  - Complete coverage: after this todo every §R4.2 command id has a typed variant.
  - MUST NOT: implement session logic for these (codec only).
  Closes: GAP-1 (v5 superset, D1)
  Parallelization: Wave 1 (codec chain) | Blocked by: 9 | Blocks: 11
  References: §R4.2; `docs/refs/SMPP_v5.txt` sections 4.4-4.6.
  Acceptance criteria:
  - nextest passes;
  - a test enumerates every `KnownCommand` and asserts that `decode_pdu(encode_pdu(sample))` succeeds (the exhaustive list forces new variants to be covered).
  QA scenarios:
  - happy: nextest;
  - failure: a broadcast_sm missing `broadcast_area_identifier` -> `MissingTlv`.
  - Evidence `.omo/evidence/task-10-dinstar-smpp-gw.txt`.
  Commit: Y | feat(codec): SMPP query, cancel, replace and broadcast PDUs
  Recommended task executor category: quick - mechanical once 7-9 exist.

- [x] 11. Codec test obligations: golden-vector corpus, totality properties, fuzz workspace and targets
  What to do / Must NOT do:
  - `crates/dsgw-smpp-codec/tests/golden.rs` with hex fixtures in `crates/dsgw-smpp-codec/tests/fixtures/*.hex`: at least one per PDU type, taken from the spec examples or computed by hand from the spec tables, each documented with its spec section.
  - A proptest `decode_never_panics` over arbitrary bytes, with lengths focused on boundaries (15, 16, 17, 254, 255, 256, max-1, max, max+1).
  - `fuzz/`: a separate cargo workspace (§R1) with targets `decode_pdu` and `decode_tlvs`, seed corpus = the golden fixtures (binary), and lint tables identical to the root (check-lint-policy (c)).
  - A local fuzz smoke: `cargo +$FUZZ_NIGHTLY fuzz run decode_pdu -- -max_total_time=60` exits 0.
  - MUST NOT: run fuzzing in `ci-local.sh` beyond the build check (leg 15).
  Closes: GAP-1, GAP-2, GAP-11
  Parallelization: Wave 1 | Blocked by: 10 | Blocks: 21, 23
  References: overlay binary-wire-protocols "Test obligations"; §R17.1 leg 15; lint-trap spike (o).
  Acceptance criteria:
  - nextest passes;
  - `python3 scripts/check-lint-policy.py` (c) PASS;
  - the 60-second fuzz run transcript shows `Done ... runs` with no crash.
  QA scenarios:
  - happy: fuzz 60s;
  - failure: temporarily break the bound check in `header.rs` (`>=` -> `>`); the golden/boundary tests must fail; revert. (Manual mutation sample.)
  - Evidence `.omo/evidence/task-11-dinstar-smpp-gw.txt`.
  Commit: Y | test(codec): golden vectors, totality properties and fuzz targets
  Recommended task executor category: unspecified-low.

- [x] 12. `dsgw-sms` GSM 03.38 7-bit and UCS-2/UTF-16 codecs
  What to do / Must NOT do:
  - TDD in `crates/dsgw-sms/src/gsm7.rs`:
    - tables exactly per §R5.1 (with `\u{...}` escapes);
    - `fn encodable(&str) -> bool`, `fn septet_len(&str) -> Option<usize>`;
    - `encode_unpacked`/`decode_unpacked`; `pack(septets, fill_bits)`/`unpack(octets, fill_bits, septet_count)` per §R5.2;
    - an unknown extension code decodes as the base-table char.
  - TDD in `ucs2.rs`:
    - `encode_utf16be(&str) -> Vec<u8>`;
    - `decode_utf16be(&[u8]) -> Result<String, Ucs2Error>` (odd length -> error; unpaired surrogate -> error) using `String::from_utf16be` (core section 10);
    - `decode_lossy_for_display` returning `(String, malformed: bool)` per core section 10 ("make lossy decoding visible").
  - Also `latin1` and `ia5` decoders for dc 0x03/0x01.
  - MUST NOT: use `as` casts, `/` or `%` (use shifts/masks plus `checked_*`).
  Closes: GAP-1, GAP-2
  Parallelization: Wave 1 | Blocked by: 2, 3, 4 | Blocks: 13
  References: §R5.1-§R5.2; `docs/refs/ts_123038v190000p.txt` section 6.2.1 and 6.1.2.1; `docs/refs/ts_123040v190000p.txt` section 9.2.3.24 (fill bits); `RUST_GUIDELINES.md` 2813-2862.
  Acceptance criteria:
  - nextest passes, with tests for:
    - every one of the 128 basic codes and 10 extension codes round-trips;
    - `pack("hellohello", 0)` == `E8 32 9B FD 46 97 D9 EC 37` (the classic TS 23.038 example);
    - `@` 0x00 inside a packed buffer is not treated as a terminator;
    - `septet_len("€")` == 2;
    - `decode_utf16be([0xD8,0x3D,0xDE,0x00])` == "😀" (U+1F600);
    - an odd length -> error;
    - `encodable("Привет")` == false.
  - Proptests: unpacked and packed round-trips over strings drawn from the GSM charset.
  QA scenarios:
  - happy: nextest;
  - failure: an unpaired high surrogate `[0xD8,0x00]` -> `Ucs2Error::UnpairedSurrogate`.
  - Evidence `.omo/evidence/task-12-dinstar-smpp-gw.txt`.
  Commit: Y | feat(sms): GSM 03.38 and UTF-16 codecs
  Recommended task executor category: unspecified-high - bit-level correctness under arithmetic lints.

- [x] 13. `dsgw-sms` segmentation, UDH/SAR concatenation and reassembly logic
  What to do / Must NOT do:
  - TDD:
    - `segment.rs`: `plan_segments` per §R5.3-§R5.4, returning `Vec<Segment { user_data: Vec<u8>, udh: Option<Udh> }>` for the encodings Gsm7Unpacked/Gsm7Packed/Ucs2 and the concatenation modes Udh8/Udh16/Sar/Payload/None.
    - `udh.rs`: build/parse a UDH with IEI 0x00 (8-bit ref) and 0x08 (16-bit ref); preserve unknown IEIs on parse.
    - `reassembly.rs`: a pure `PartsSet` (key per §R5.5, total, received parts as raw bytes) with `add(seq, bytes) -> AddOutcome { Complete(Vec<Vec<u8>>), Pending, Duplicate, Invalid }`; `on_timeout() -> Partial { parts, missing: Vec<u8>, total }`. No clock inside: the caller decides the timeout.
  - The reference counter is supplied by the caller.
  - MUST NOT: decode UTF-16 per segment (join the bytes first).
  Closes: GAP-1, GAP-2
  Parallelization: Wave 1 | Blocked by: 12 | Blocks: 14, 28, 29
  References: §R5.3-§R5.5, §R4.11; `docs/refs/ts_123040v190000p.txt` section 9.2.3.24.1 (IEI 0x00) and 9.2.3.24.8 (IEI 0x08); Metis 23-26.
  Acceptance criteria:
  - nextest passes, with tests for:
    - 160 GSM chars -> 1 segment; 161 -> 2 segments (153+8);
    - 70 Cyrillic -> 1; 71 -> 2 (67+4);
    - a 67-unit boundary with an emoji at units 66-67 -> the surrogate pair is moved to the next segment;
    - "€" at septet 153 -> moved to the next segment;
    - a ZWJ family emoji sequence repeated past one segment -> the scalar fallback terminates;
    - `max_segments` exceeded -> `TooLong`;
    - the reassembly of a UTF-16 surrogate pair split across two parts decodes correctly after the join.
  - Proptests: concatenation == input; every segment within capacity; segment count minimal for ASCII.
  QA scenarios:
  - happy: nextest;
  - failure: a part with seq 0 -> `Invalid`, and the caller treats it as single.
  - Evidence `.omo/evidence/task-13-dinstar-smpp-gw.txt`.
  Commit: Y | feat(sms): grapheme-aware segmentation, UDH/SAR and reassembly
  Recommended task executor category: deep-low - several interacting invariants; property tests are the proof.

- [x] 14. `dsgw-sms` addresses, delivery-receipt parser, PII types and Telegram-safe rendering
  What to do / Must NOT do:
  - TDD:
    - `address.rs`: `MsisdnE164` (validated), `Address { ton: u8, npi: u8, value }` with `is_reply_target()`, the national-8 normalisation knob function, `MaskedNumber` (§R11.3), a manual masked `Debug` for both types.
    - `text.rs`: `SmsText` (manual `Debug` `<redacted N chars>`, no `Display`, `expose_for_delivery(&self) -> &str`).
    - `receipt.rs`: `parse_receipt_text(&str) -> Receipt { id: Option<String>, stat: Option<ReceiptStat>, err: Option<String>, ... }` per §R4.12 (tolerant keys, case-insensitive, unknown keys ignored); `ReceiptState` mapping from the stat string and the `message_state` TLV.
    - `render.rs`: `sanitize_for_telegram` and `split_for_telegram(text, max_units = 4000)` per §R5.7.
  - MUST NOT: derive `Debug` on any type holding a number or text; implement `Display` for `SmsText`.
  Closes: GAP-1, GAP-2, GAP-7
  Parallelization: Wave 1 | Blocked by: 2, 4, 13 (same `lib.rs`) | Blocks: 19, 22, 28, 30
  References: §R4.12, §R5.6-§R5.7, §R11.3; `docs/refs/SMPP_v3_4_Issue1_2.txt` Appendix B (receipt format); findings F5, F9 (status vocabulary).
  Acceptance criteria:
  - nextest passes, with tests for:
    - `"id:83dd046d-4125-499b-ae02-346c1f469917 sub:001 dlvrd:000 submit date:1911130219 done date:1911130219 stat:ACCEPTD err:000 text:test"` parses (id = the UUID, state `Accepted`);
    - `"ID:ABC STAT:delivrd"` -> `Delivered`;
    - the masked form of `+79991234512` == `+7********12`;
    - `format!("{:?}", MsisdnE164)` for `+79991234512` equals the masked form `+7********12` (no digit beyond the first and the last two);
    - `format!("{:?}", SmsText::new("secret"))` contains no "secret";
    - a U+202E inside the text is rendered `<U+202E>`;
    - a 9000-unit text splits into 3 chunks, each <= 4000 units, with continuation prefixes.
  QA scenarios:
  - happy: nextest;
  - failure: `MsisdnE164::parse("+0123")` -> error; `"89991234567"` with the knob on -> `+79991234567`, with the knob off -> invalid.
  - Evidence `.omo/evidence/task-14-dinstar-smpp-gw.txt`.
  Commit: Y | feat(sms): addresses, PII-safe types, receipt parser, Telegram rendering
  Recommended task executor category: unspecified-low.

- [x] 15. `dsgw-tls`: the single crypto policy, kx observer and PQ-fallback classifier
  What to do / Must NOT do:
  - TDD:
    - `TlsPolicy { min_tls: Tls12|Tls13, pq_mode: Require|Prefer|Off, roots: Webpki|File(PathBuf)|WebpkiPlusFile(PathBuf), client_auth: Option<(cert_pem_path, key_pem_path)> }`;
    - `client_config(&TlsPolicy, endpoint: &'static str, observer: Arc<dyn KxObserver>) -> Result<Arc<ClientConfig>, TlsError>` per §R9.1-§R9.4, with groups and suites exactly as specified;
    - `ObservedKxGroup` delegating **all** trait methods with the per-impl `#[deny(clippy::missing_trait_methods, ...)]` (§R9.5);
    - `trait KxObserver: Send + Sync { fn completed(&self, endpoint: &str, group: NamedGroup); }`;
    - `fn is_handshake_reset(err: &(dyn core::error::Error + 'static)) -> bool` walking `source()` for `io::ErrorKind::{ConnectionReset, UnexpectedEof}`.
  - Tests use an in-process rustls `ServerConfig` (test-only helper, allowed under `#[cfg(test)]` in this crate only; the source guard (todo 33) permits `ServerConfig` only in `dsgw-tls` tests and `dsgw-testkit`) with a self-signed cert generated at test time:
    - `prefer` client <-> server supporting only X25519 -> handshake OK, observer group X25519;
    - server with X25519MLKEM768 -> group X25519MLKEM768;
    - `require` client <-> X25519-only server -> handshake fails;
    - `min_tls 1.3` client <-> TLS1.2-only server -> fails.
  - Test certificate generation: a pure-Rust generator dev-dependency (`rcgen`, latest; get an owner ruling only if it introduces a duplicate crate).
  - MUST NOT: expose a "danger" or "insecure" verifier; call `ClientConfig::builder()`; enable the `ring` feature anywhere.
  Closes: GAP-6
  Parallelization: Wave 1 | Blocked by: 4, 6 | Blocks: 17, 20, 23
  References: §R9; `docs/research/tls-age-spike.md`; rustls 0.23.49 `crypto/aws_lc_rs/mod.rs` lines 245-275 (kx_group names, defaults); core section 10 "Enforce TLS and certificate validation" (line 2950).
  Acceptance criteria:
  - nextest -p dsgw-tls passes the four handshake scenarios;
  - `cargo tree -e features -p dsgw-tls | grep -c ' ring '` == 0;
  - `cargo deny check bans` passes.
  QA scenarios:
  - happy: the handshake matrix;
  - failure: `require` vs a classical-only server produces `TlsError::Handshake` and no observer call (asserted).
  - Evidence `.omo/evidence/task-15-dinstar-smpp-gw.txt`.
  Commit: Y | feat(tls): unified rustls policy with PQ hybrid groups and negotiated-group observer
  Recommended task executor category: deep-low - security-critical config with trait delegation details.

- [x] 16. `dsgw-harden`: privilege floor (refuse, drop, verify) and Landlock rulesets
  What to do / Must NOT do:
  - TDD. Port the algorithm of `krb-passwd-ui` `crates/portal/src/privileges.rs` (reference copy `/tmp/opencode/refs/krb-passwd-ui/crates/portal/src/privileges.rs`; re-clone `https://github.com/andrico21/krb-passwd-ui` if gone), adapted per §R10.1 and the hardened-linux-daemons overlay:
    - `parse_status(&str) -> Result<Status, PrivilegeError>`;
    - `refuse_privileged_identity()`;
    - `check_gid(allow_gid_zero)`;
    - `drop_privileges() -> DropReport` (caps clear for non-empty sets only, in the order Ambient, Bounding, Inheritable, Effective, Permitted; then NNP, dumpable 0, `RLIMIT_CORE` 0, umask 0o077);
    - `verify(&DropReport)`;
    - `apply_landlock(&LandlockPlan, LandlockMode) -> LandlockOutcome`;
    - `LandlockPlan` builders per subcommand (§R10.2).
  - Fixture tests (BARE_HOST, CONTAINER_DROPPED, ROOT variants of every UID position, GID 0, threads > 1, NNP 0, retained caps, malformed hex, truncated file) per the reference test list, **rewritten** to the §R18 pattern: no `#[allow]` (the reference has one at line 385), no `expect()`.
  - Testing limits (write them in the module docs):
    - the test harness is multi-threaded, so `verify()` on the live process cannot pass `Threads == 1`; the live drop + verify is therefore exercised only in the container smoke (todo 38);
    - here, test the pure functions on fixtures, plus `apply_landlock` in its own test (nextest runs each test in its own process): allow only a `TempDir`, then assert that reading `/etc/hostname` fails with `PermissionDenied` when the reported ABI is enforced (record the outcome either way).
  - MUST NOT: call capability or prctl functions anywhere else in the workspace (source guard in todo 33); use unsafe; spawn threads.
  Closes: GAP-5
  Parallelization: Wave 1 | Blocked by: 4 | Blocks: 24
  References: §R10; overlay `hardened-linux-daemons.md`; reference `privileges.rs` lines 25-31 (order), 165-203 (enforce/verify split), 229-283 (refuse/verify), 384-597 (fixtures); Metis 27-32.
  Acceptance criteria:
  - nextest -p dsgw-harden passes all fixture cases;
  - a test asserts the clear order list equals `[Ambient, Bounding, Inheritable, Effective, Permitted]`;
  - `rg -n 'caps::|prctl|setrlimit|umask' crates --glob '!crates/dsgw-harden/**'` prints nothing.
  QA scenarios:
  - happy: nextest;
  - failure: the ROOT fixture with euid 0 -> `PrivilegeError::RunningAsRoot` naming `effective`.
  - Evidence `.omo/evidence/task-16-dinstar-smpp-gw.txt`.
  Commit: Y | feat(harden): privilege floor and Landlock rulesets
  Recommended task executor category: deep-low - security ordering details from a reference implementation.

- [x] 17. `dsgw-observe` logging: stdout JSON/text, reloadable filter, RFC 5424 syslog sink (UDP/TCP/TLS)
  What to do / Must NOT do:
  - TDD in `crates/dsgw-observe/src/logging.rs` and `syslog.rs`:
    - `init_logging(&LoggingConfig, syslog: Option<SyslogSender>) -> Result<LogHandle, ObserveError>`: registry + reloadable `EnvFilter` + fmt layer (json/text) + optional syslog layer;
    - `LogHandle::reload_filter(&str)`;
    - `format_rfc5424(event_fields, ...) -> Vec<u8>` per §R11.2 (pure, golden-tested);
    - transport framing: UDP (truncate at a char boundary), TCP/TLS octet-counting `"<len> <msg>"` (RFC 6587 section 3.4.1);
    - `SyslogSender` = a bounded channel plus an async task `run_syslog_sender(config, tls: Option<Arc<ClientConfig>>, rx, cancel)` with reconnect backoff and a drop counter.
  - Tests:
    - golden RFC 5424 lines (PRI 30 for daemon.info `<30>1 ...`, BOM present, MSGID mapping);
    - octet-counting frame;
    - UDP truncation keeps valid UTF-8;
    - the channel full -> drop counter increments, and the call returns immediately;
    - TCP/TLS sender against an in-process listener (real time; await the received frame with a bounded timeout).
  - MUST NOT: block the caller of a log event; log message texts (types make it impossible; add a test logging an `SmsText` field and assert the redacted output).
  Closes: GAP-7
  Parallelization: Wave 1 | Blocked by: 4, 15 | Blocks: 18, 24
  References: §R11.1-§R11.3; RFC 5424 sections 6-6.4; RFC 5425 section 4.3; RFC 5426 section 3.2; RFC 6587 section 3.4.1 (`docs/refs/rfc*.txt`); sip2tg `crates/sip2tg-cli/src/logging.rs` (JSON setup pattern).
  Acceptance criteria:
  - nextest -p dsgw-observe passes;
  - the golden test asserts the exact bytes `"<30>1 2026-12-16T10:00:00.000000Z host dinstar-smpp-gw 7 dsgw_core.inbound - \u{FEFF}stored line=personal"` for a fixed clock and pid.
  QA scenarios:
  - happy: nextest;
  - failure: the syslog TCP listener is closed mid-run -> the sender reconnects (observed as a second accepted connection) and the dropped count stays bounded.
  - Evidence `.omo/evidence/task-17-dinstar-smpp-gw.txt`.
  Commit: Y | feat(observe): reloadable structured logging and RFC 5424 syslog sink
  Recommended task executor category: unspecified-high.

- [x] 18. `dsgw-observe` metrics registry
  What to do / Must NOT do:
  - TDD in `metrics.rs`:
    - `Metrics` struct holding every §R11.4 family (prometheus-client), constructor `Metrics::new(version)`, an `encode_text() -> String` method;
    - typed label structs (`#[derive(EncodeLabelSet)]`) with enum label values (no free strings except `line` ids validated by config);
    - `impl dsgw_tls::KxObserver for Metrics` (observe already depends on tls).
  - MUST NOT: add phone numbers or user ids as labels.
  Closes: GAP-8
  Parallelization: Wave 1 | Blocked by: 17 (same crate `lib.rs`) | Blocks: 33
  References: §R11.4; prometheus-client 0.26 docs (`cargo doc -p prometheus-client --open` offline).
  Acceptance criteria: nextest -p dsgw-observe; a test increments each family once and asserts that `encode_text()` contains each metric name.
  QA scenarios:
  - happy: nextest;
  - failure: increment the outbound counters with a fixture line and fixture number in scope, then assert that `encode_text()` contains no `+` followed by a digit.
  - Evidence `.omo/evidence/task-18-dinstar-smpp-gw.txt`.
  Commit: Y | feat(observe): prometheus metrics registry
  Recommended task executor category: quick.

### Wave 2 - stateful libraries and fakes

- [x] 19. `dsgw-store`: encrypted redb store, single-writer actor, typed repositories
  What to do / Must NOT do:
  - TDD, per §R8.1-§R8.7 exactly:
    - `KeyRing::load(path)` (format, 32-byte check, kid range, zeroize on drop, `SecretBox`);
    - HKDF derivation; `blind(domain, bytes)`; `Envelope::seal/open` with AAD binding;
    - `Store::open(data_dir, keyring) -> Result<Store, StoreError>` (instance lock via `File::try_lock`, schema check, table creation);
    - `StoreWriter` actor thread, plus `StoreHandle` (async API, `Clone`).
  - Typed repositories (record structs `#[derive(Serialize, Deserialize)]` with manual `Debug` that redacts; `schema: u16`):
    - `outbound`: `ingest_update(offset, IngestAction, tg_replies)` with `IngestAction::{None, NewOutbound(..), RetryCas { outbound_id, user }}` (atomic per §R6.4: offset + uniqueness on `outbound_by_tg` + rows, or the Retry compare-and-set, all in one txn, so a replayed callback update can never trigger a second retry); `transition(id, from: &[State], to)` (compare-and-set, returns `Transitioned | Conflict`); `record_segment_result`; `startup_scan_submitting() -> Vec<id>`;
    - `inbound`: `record_deliver(...) -> DeliverOutcome { Stored(id) | Duplicate | BacklogFull | Quarantined(id) | ReassemblyPending | ReassemblyComplete(id) | ReceiptStored | Acknowledged }` in ONE txn (§R4.13-§R4.14); receipts go into `pending_dlr` in that same txn;
    - `dlr`: `pending_receipts() -> Vec<(key, receipt)>`, `lookup_msgid(correlation_id) -> Option<(outbound_id, segment)>`, `apply_receipt(key, outbound_id, segment) -> Applied` (one txn: re-read the current `pending_dlr` row, apply it, delete it; a segment that is already final (Delivered/Failed) is never moved back to an intermediate state), `expire_pending_dlr(now)`; `record_deliver` never replaces a stored **final** receipt state (Delivered/Failed) with an intermediate one for the same key;
    - **Every** store operation todos 28-33 and 35 need is defined here (they never edit `dsgw-store`; only todo 34 adds `dsgw-store/src/export.rs`):
      - inbound delivery: `list_inbound(state: Stored, limit)`, `mark_inbound(id, from, to: Delivering | Delivered { tg_ids } | Held | Stored { retry_at })` (CAS), `recover_delivering() -> u32` (Delivering -> Stored at startup), `list_reassembly_expired(now)`, `take_reassembly_partial(key)` (one txn: remove parts, insert the partial inbound row);
      - outbound: `list_outbound_ready(line, now, limit)` (Pending with `not_before <= now`, and Submitting rows with throttle-resume state whose `not_before <= now`, oldest first), `persist_throttle_resume(id, accepted_ids, next_segment, reference, pause_started_at, not_before)`, `record_message_ids(id, segment, message_id)` (also writes `smpp_msgid`), `list_submitted_older_than(now - dlr_wait)`, `list_pending_older_than(now - outbound_pending_ttl)`, `list_throttle_resume_older_than(cutoff)` (compares the persisted `pause_started_at`, not `not_before`), `get_outbound(id) -> Option<OutboundRecord>` (line, destination, chat, message id, state; used by the Retry re-authorization and the startup Unknown reply);
      - Telegram: `drain_tg_outbox(limit)`, `ack_tg_outbox(id)`, `map_tg_message(chat, msg_id, conversation)`, `map_tg_topic(chat, topic_id, conversation)`, `lookup_tg_message`, `lookup_tg_topic`;
      - history: `record_history_if_opted_in(record, policy)` (used by todo 35).
      - All of them are `StoreWriter` commands or read helpers in this crate; the command enum lives only here.
    - `conversations`, `tg_msg_map`, `tg_topic_map`;
    - `rate_counters::check_and_increment(scopes, limits)` (atomic);
    - `meta` (offset, udh refs: `next_udh8_ref()`, `next_udh16_ref()`);
    - `pending_dlr`; `quarantine`; `history`;
    - retention primitives: `sweep(now, policy) -> SweepReport`.
  - Durations and timestamps are `jiff::Timestamp` (UTC), stored as i64 seconds.
  - MUST NOT: hold a read transaction across `.await`; re-initialise on key errors; store any plaintext number or text in a key or an unencrypted value.
  Closes: GAP-1, GAP-2, GAP-6
  Parallelization: Wave 2 | Blocked by: 4, 14 | Blocks: 28-35
  References: §R8; §R6.4; §R7; redb 5 docs (`cargo doc -p redb`); Metis B3, B5, M1, M8, M9, M16, 14, 41; core section 5 (async Drop, line 1239).
  Acceptance criteria: nextest -p dsgw-store with tests for:
  - (a) an envelope moved to another key -> `open` fails (AAD);
  - (b) a wrong keys file -> `StoreError::KeyMismatch` at open (detected via a sealed `meta.key_check` envelope), not re-init;
  - (c) rotation: kid 2 active, kid 1 rows still readable;
  - (d) `ingest_update` with the same (chat, msg) twice -> one outbound row, offset advanced both times;
  - (e) the CAS `Unknown -> Pending` twice concurrently -> exactly one `Transitioned`;
  - (f) the backlog limit -> `BacklogFull` and no row written;
  - (g) dedup within the TTL -> `Duplicate`; after the TTL -> stored;
  - (h) a second `Store::open` on the same dir -> `StoreError::Locked`;
  - (i) a raw-bytes scan of the redb file (read the file after close) contains no fixture phone number or text (encryption proof);
  - (j) the sweep deletes per class.
  QA scenarios:
  - happy: nextest;
  - failure: drop the `StoreHandle` mid-write (abort the task) -> the reopened store has no partial row (txn atomicity).
  - Evidence `.omo/evidence/task-19-dinstar-smpp-gw.txt`.
  Commit: Y | feat(store): encrypted redb store with blind indexes and single-writer actor
  Recommended task executor category: deep-high - correctness argued from transaction and crypto invariants (AAD binding, CAS, atomic ingest) rather than observable in one test.

- [x] 20. `dsgw-telegram`: typed Bot API client, rate limiting, error model, PQ fallback, long polling primitives
  What to do / Must NOT do:
  - TDD:
    - Types (serde, unknown fields ignored, `#[serde(default)]` for optionals): `Update`, `Message`, `Chat`, `User`, `MessageEntity`, `CallbackQuery`, `ChatMemberUpdated`, `ChatMember`, `ForumTopic`, `ReactionType`, `InlineKeyboardMarkup`/`Button`, `ReplyParameters`, `LinkPreviewOptions`, `ResponseParameters`, `ApiResponse<T>`.
    - Methods (only these): `getMe`, `deleteWebhook`, `getUpdates`, `sendMessage`, `setMessageReaction`, `answerCallbackQuery`, `editMessageReplyMarkup`, `createForumTopic`, `getChat`, `getChatMember`, `getChatMemberCount`, `banChatMember`, `unbanChatMember`, `setMyCommands`.
    - Every send omits `parse_mode`.
    - `BotClient::new(config, tls_prefer: Arc<ClientConfig>, tls_off: Arc<ClientConfig>, clock)`:
      - two reqwest clients (`tls_backend_preconfigured`), optional `Proxy::all(url)` from the secret proxy URL;
      - `api_base_url` validation (§R12);
      - `TelegramError { Api { code, description, retry_after, migrate_to_chat_id }, Conflict409, Network(io-kind), Decode }`.
    - Rate limiter: token buckets per chat (1/s private, 20/min group) and global (30/s), with an injected `Clock`.
    - 429 -> wait `retry_after` (via the clock) then retry once per call (bounded).
    - PQ fallback per §R9.6 (via `dsgw_tls::is_handshake_reset` plus "no kx completion" from the observer).
    - `get_updates(offset, timeout, allowed_updates = ["message","edited_message","callback_query","chat_member","my_chat_member"])`.
    - **Every** logged `reqwest::Error` goes through `.without_url()`.
  - Tests against `dsgw_testkit::FakeBotApi` (real loopback, real time, signal-awaited):
    - getUpdates parse;
    - sendMessage JSON body has no `parse_mode` key;
    - 429 `retry_after=3` -> the next request is not before clock+3s (fake clock);
    - 409 -> `Conflict409`, with no internal retry;
    - a network failure (connect to a closed port) -> the error Display/Debug contains no token (assert the absence of the fixture token string);
    - proxy config: a fake HTTP CONNECT proxy in the test records the CONNECT line.
  - MUST NOT: log URLs; implement webhooks; use teloxide/frankenstein.
  Closes: GAP-1, GAP-2, GAP-6
  Parallelization: Wave 2 | Blocked by: 4, 15, 21 | Blocks: 31, 32
  References: §R6.6-§R6.9, §R9.6, §R12 (telegram); Telegram Bot API docs (`https://core.telegram.org/bots/api`, sections getUpdates, sendMessage, setMessageReaction, createForumTopic, banChatMember); Metis 36-39, M10, M11.
  Acceptance criteria: nextest -p dsgw-telegram passes all of the above; `rg -n 'parse_mode' crates/dsgw-telegram/src` prints only the doc comment stating it is never sent.
  QA scenarios:
  - happy: nextest;
  - failure: the fake returns `{"ok":false,"error_code":400,"description":"Bad Request: message thread not found"}` -> a typed error the caller can match (`ApiError::ThreadNotFound`).
  - Evidence `.omo/evidence/task-20-dinstar-smpp-gw.txt`.
  Commit: Y | feat(telegram): typed Bot API client with rate limits, retry_after and PQ fallback
  Recommended task executor category: unspecified-high.

- [x] 21. `dsgw-testkit`: scriptable FakeSmsc and FakeBotApi
  What to do / Must NOT do:
  - `FakeSmsc` (depends on `dsgw-smpp-codec` only):
    - serves one connection over any `AsyncRead + AsyncWrite` (duplex or TCP);
    - a script of steps (`ExpectBind { version, respond_status, tlvs }`, `RespondSubmit { status, message_id, delay }`, `InjectDeliver(pdu)`, `ExpectEnquireLink`, `DropConnection`, `SendUnbind`, ...);
    - records every received PDU; `wait_for(predicate)`.
  - `FakeBotApi` (axum on `127.0.0.1:0`, `serde_json::Value` bodies, **no** dependency on `dsgw-telegram` to avoid a dev-dependency cycle):
    - routes `/bot<token>/<method>`; a scripted updates queue; scripted error responses per method; a request log; `wait_for`.
  - Fixtures module: canonical PDUs (MO UCS-2, MO GSM7, concatenated parts, receipt ACCEPTD/DELIVRD).
  - MUST NOT: be a dependency of any non-test code (only `[dev-dependencies]` and the `dsgw-fakes` bin of todo 38).
  Closes: GAP-11 (test infrastructure for GAP-1/2)
  Parallelization: Wave 2 | Blocked by: 11 | Blocks: 20, 23, 25, 28-33, 38
  References: §R18.5.
  Acceptance criteria: self-tests: a FakeSmsc script with bind + enquire_link driven by a raw codec client over duplex passes; FakeBotApi returns the queued update and logs the request.
  QA scenarios:
  - happy: nextest -p dsgw-testkit;
  - failure: a script step mismatch (expect bind, receive submit) -> `FakeSmsc` returns `ScriptError::Unexpected` and the test sees it.
  - Evidence `.omo/evidence/task-21-dinstar-smpp-gw.txt`.
  Commit: Y | test(testkit): scriptable fake SMSC and fake Bot API
  Recommended task executor category: unspecified-low.

- [x] 22. `dsgw-core` configuration model, validation, isolation and authorization rules
  What to do / Must NOT do:
  - TDD in `crates/dsgw-core/src/config.rs`, `model.rs`, `authz.rs`, `resolve.rs`:
    - config structs exactly per §R12 (`deny_unknown_fields`), with domain newtypes (`LineId`, `PortIndex`, `TgUserId`, `DigitString`, `DurationStr`);
    - `validate(&Config) -> Result<ValidConfig, Vec<ConfigViolation>>` implementing §R6.2 + §R12 (forbidden keys included);
    - `authorize_outbound(&ValidConfig, user, chat, request, counters_view) -> Result<Authorized, Denial>` (§R6.4 order, specific `Denial` variants each with a user-facing message);
    - `resolve_target(&ValidConfig, MessageContext) -> Result<Target { line, conversation_key | new(number) }, Denial>` (§R6.5);
    - `route_inbound(&ValidConfig, line, conversation_owner: Option<TgUserId>) -> Destination` (§R6.3).
  - Write `deploy/config.example.toml` with §R12 content; a test parses and validates it.
  - Add **all** dependencies `dsgw-core` will need in Waves 4-5 to `crates/dsgw-core/Cargo.toml` now (`[dependencies]` first-party: `dsgw-sms`, `dsgw-store`, `dsgw-smpp`, `dsgw-smpp-codec` (the `SubmitSm`/`DeliverSm` types `transport_smpp.rs` builds and reads), `dsgw-telegram`, `dsgw-tls`, `dsgw-observe`; third-party per §R2; `[dev-dependencies]`: `dsgw-testkit` (`FakeSmsc`, `FakeBotApi` for todos 28-32), `serde_json` (the `FakeBotApi` update/response scripts in todos 31-32), `tracing-subscriber` (`fmt`, `registry`; per-test log capture for the audit tests 29(k) and 31(k) via `tracing::subscriber::set_default`), `tempfile`, `proptest`, `tokio` with `test-util`), so todos 28-32 never edit the manifest or `Cargo.lock`. Each normal dependency needs a `use <dep> as _;` in `lib.rs` (core section 9, Cargo `unused_dependencies`), and each dev-dependency a `#[cfg(test)] use <dep> as _;` (so `cargo machete`, leg 9, passes whichever version checks dev-dependencies), until code uses it; remove those lines as the modules start using the crates.
  - Also create the shared seams, so that todos 28-32 never edit the same file:
    - `src/transport.rs` with the `DeviceTransport` trait and the event/error types (§R19): `TransportEvent::{Deliver { raw: RawDeliver, ack: AckHandle }, StateChanged(TransportState)}`, `SubmitError::{Rejected(u32), Throttled, Ambiguous(String), NotBound}`;
    - `src/messenger.rs` with the `Messenger` trait (`deliver(Destination, InboundRender) -> Result<DeliveryIds, DeliverError>`, `react(chat, msg_id, Reaction)`, `reply(chat, msg_id, text, Option<RetryButton>)`, `ensure_topic(chat, name) -> Result<TopicId, DeliverError>`, `notify_paused(Destination)`);
    - `src/paused.rs` with `PausedDestinations` (an `Arc<ArcSwap<HashSet<DestinationKey>>>` wrapper with `is_paused`, `pause`, `resume`): written by the guard (todo 32), read by the delivery worker (todo 28);
    - `src/wake.rs` with `DlrWake` (a newtype over `Arc<tokio::sync::Notify>`): notified by todos 28 and 29, awaited by todo 30;
    - `src/audit.rs` with the audit event helpers of §R11.6 (`audit_send_attempt`, `audit_send_denied`, `audit_submit_result`), used by todos 29 and 31;
    - `src/fakes.rs` (`#[cfg(any(test, feature = "test-fakes"))]`, feature named `test-fakes`, kebab-case) with `FakeTransport` and `FakeMessenger`, recording calls and fully scriptable, including **deferred** submit responses (a submit stays in flight until the test releases it) and an in-flight set the test can inspect (needed by todo 29 test (l));
    - `src/lib.rs` declaring the modules `inbound`, `outbound`, `dlr`, `telegram_ui`, `guard`, `retention`, `transport_smpp`, `paused`, `wake`, `audit`. Each module file holds only its `//!` doc in this todo, and is filled by its owning todo.
  - MUST NOT: perform I/O (pure functions); read env vars here.
  Closes: GAP-3, GAP-4, GAP-1 (isolation)
  Parallelization: Wave 2 | Blocked by: 14 | Blocks: 24, 28-32
  References: §R6, §R12; D4, D5, D7; Metis M6, M17.
  Acceptance criteria: nextest -p dsgw-core passes table tests for:
  - every §R6.2 violation (one test each);
  - two users sharing a chat -> rejected;
  - a shared chat without `default_for_chat` -> rejected;
  - prefixes "91" and "912" -> rejected (prefix ambiguity);
  - `/sms @work` with `may_select_line=false` -> `Denial::LineSelectionDisabled`;
  - a destination prefix not allowed -> `Denial::PrefixNotAllowed`;
  - an empty prefix list -> `Denial::SendingDisabled`;
  - a reply to an alphanumeric sender -> `Denial::NotReplyable`;
  - the example config validates.
  QA scenarios:
  - happy: nextest;
  - failure: a config with key `[gateway] admin_password_file = "..."` -> `ConfigViolation::ForbiddenKey`.
  - Evidence `.omo/evidence/task-22-dinstar-smpp-gw.txt`.
  Commit: Y | feat(core): validated configuration, isolation and authorization rules
  Recommended task executor category: unspecified-high - many rules, all table-testable.

- [x] 23. `dsgw-smpp`: tokio ESME session with negotiation, windowing, timers, reconnect and acknowledgement API
  What to do / Must NOT do:
  - TDD per §R4.1 and §R4.5-§R4.8:
    - `SmppFrameCodec` (tokio-util `Decoder`/`Encoder` wrapping `dsgw-smpp-codec`, with `max_pdu_len`);
    - `trait Connector { async fn connect(&self) -> io::Result<BoxedStream>; }`, with a TCP implementation (`tokio::net::TcpStream`, `TCP_NODELAY`) and a TLS implementation (tokio-rustls with a `dsgw-tls` config);
    - `Session::spawn(config, connector, cancel) -> SessionHandle`;
    - `SessionHandle::{submit(SubmitSm) -> Result<SubmitOk, SubmitError>, events() -> mpsc::Receiver<SessionEvent>, state() -> watch::Receiver<SessionState>}`;
    - `SessionEvent::{Bound { version, tlvs_allowed }, Disconnected { reason }, Deliver { command, ack: Acker }}`; `Acker::{ok, temp_error, status(u32)}` (dropping one sends ESME_RX_T_APPN);
    - one reader task (FramedRead), one writer task (bounded queue 64), a window semaphore, per-request response timeouts, an idle enquire_link timer, the equal-jitter backoff of §R4.8 with an injected `JitterSource`, throttle pause, graceful stop.
  - Every async fn carries a `// cancel-safe:` or `// NOT cancel-safe:` doc line (core section 5). The submit path persists nothing itself, but a cancelled `submit` future resolves to `Ambiguous` via the pending-map cleanup, never "lost".
  - Tests: FakeSmsc over `tokio::io::duplex`, `#[tokio::test(start_paused = true)]`, scenarios:
    - (1) auto version: bind 0x50 rejected `ESME_RBINDFAIL` -> rebind 0x34 OK, `tlvs_allowed=false`;
    - (2) bind 0x50 OK with sc_interface_version 0x34 -> `negotiated_version` 0x34;
    - (3) idle 30s -> enquire_link sent; no response for 60s -> reconnect; with a `JitterSource` fixed at its maximum the first reconnect happens exactly 2s later and the second exactly 4s later (paused time);
    - (4) window=1: a second submit is not written before the first response;
    - (5) a submit response timeout -> `Ambiguous`;
    - (6) a connection drop with 2 in-flight (window 2) -> both `Ambiguous`;
    - (7) `ESME_RTHROTTLED` -> `Throttled`, and the next submit is written only after `throttle_pause`;
    - (8) an injected deliver_sm -> event; `ack.ok()` -> deliver_sm_resp status 0; a dropped Acker -> status 0x64;
    - (9) an unknown command 0x99 from the MC -> generic_nack 0x3 with the same seq;
    - (10) MC unbind -> unbind_resp, then reconnect;
    - (11) cancel -> unbind sent, then close;
    - (12) `command_length` 0x00100011 from the MC -> connection closed, `Disconnected{reason: InvalidCommandLength}`.
  - MUST NOT: auto-retry an ambiguous submit; use `read_exact` in a `select!`; hold a std Mutex across await; send TLVs when `tlvs_allowed` is false (the codec enforces this; the test asserts the bytes).
  Closes: GAP-1, GAP-2, GAP-10
  Parallelization: Wave 2 | Blocked by: 11, 15, 21 | Blocks: 25, 28-30
  References: §R4; §R7.4; core section 5 (lines 1110-1272); Metis B4, M3, 11-13, 16-21, 38.
  Acceptance criteria: nextest -p dsgw-smpp passes scenarios 1-12 deterministically. Run `cargo nextest run -p dsgw-smpp --retries 0` three times in a row and record all three as passing (no flakiness).
  QA scenarios: happy: scenario 8 transcript; failure: scenario 6 transcript. Evidence `.omo/evidence/task-23-dinstar-smpp-gw.txt`.
  Commit: Y | feat(smpp): ESME session with version negotiation, windowing and explicit acknowledgement
  Recommended task executor category: deep-high - concurrent state machine whose correctness (no lost or duplicated submits under cancellation) is argued from invariants.

### Wave 3 - binary skeleton, probe and runbook

- [x] 24. Binary skeleton: CLI, config loading with secrets, `check-config`, and the startup ordering for every subcommand
  What to do / Must NOT do:
  - TDD in `crates/dinstar-smpp-gw/src/`:
    - `cli.rs` (clap derive, §R13);
    - `config_load.rs`: `config` crate with the TOML source + env `DSGW__` overlay (scalars only); secret files read into `secrecy` types with the regular-file, not-world-writable and world-readable-warning checks; returns `(ValidConfig, Secrets, Vec<StartupWarning>)`;
    - `main.rs` implementing §R10.1 steps 1-10 for **every** subcommand (the `run` body is a placeholder that returns `ExitCode::from(1)` with the message "daemon not built yet" until todo 33, and is removed there);
    - the exit codes of §R10.4;
    - pre-logging errors written via `std::io::Write` to stderr;
    - the `check-config` subcommand, output at most one screen (§R12).
  - Split the package into `src/lib.rs` (all logic) and a thin `src/main.rs`. `main()` only calls `dinstar_smpp_gw::cli_main(std::env::args_os(), &RealEnv)`, where `RealEnv` provides the `/proc/self/status` reader, the stdout/stderr writers, and a `Harden` trait object performing the drop, verify and Landlock steps (real: `dsgw-harden`). `TestEnv` provides a recording fake `Harden`, so in-process tests never drop privileges or apply Landlock to the test process. Remove `test = false` from `[[bin]]`. Tests in `tests/cli.rs` call `cli_main(args, &TestEnv { status_fixture, out: Vec<u8>, err: Vec<u8> })`. No process spawning anywhere (the `disallowed-methods` ban applies to tests too).
  - MUST NOT: read any file before `refuse_privileged_identity()`; use `#[tokio::main]`; accept secrets via env/argv.
  Closes: GAP-5, GAP-9, GAP-11
  Parallelization: Wave 3 | Blocked by: 16, 17, 22 | Blocks: 25, 33
  References: §R10, §R12, §R13; overlay hardened-linux-daemons ("Enforce the privilege floor first"); reference `krb-passwd-ui/crates/portal/src/main.rs` lines 2558-2606 (ordering pattern).
  Acceptance criteria: tests:
  - `check-config` on `deploy/config.example.toml` (with temp secret files) -> exit 0;
  - a world-writable secret -> exit 3 with a one-line message;
  - an unknown key -> exit 2, naming the key;
  - `DSGW__GATEWAY__WINDOW=2` overlay applied (shown in the effective config);
  - a password over 8 bytes -> exit 2;
  - `version` prints a semver.
  QA scenarios:
  - happy: the `check-config` transcript (<= 24 lines, `| wc -l`);
  - failure: running as root is not possible on a dev host, so this is covered twice: here by `cli_main` with the ROOT status fixture (exit code 4, stderr line `refusing to run: running as root ...`), and in the container smoke (todo 38).
  - Evidence `.omo/evidence/task-24-dinstar-smpp-gw.txt`.
  Commit: Y | feat(cli): command line, config loading with file secrets and hardened startup order
  Recommended task executor category: unspecified-high.

- [x] 25. Device probe: `probe smpp` and `probe telegram-tls` with structure-preserving redaction
  What to do / Must NOT do:
  - TDD in `crates/dinstar-smpp-gw/src/probe/` per §R14:
    - the probe-config parser (`[[test_destinations]]` required for send tests; max 4 per line);
    - the step runner using `SmppFrameCodec` directly (not the reconnecting session): sequential steps, every PDU recorded;
    - the redaction (§R14) with a per-report random salt;
    - the `observations` computation;
    - the report JSON (0o600, `create_new`);
    - a stdout summary of at most 24 lines;
    - takes the instance lock;
    - `probe telegram-tls` (N handshakes via tokio-rustls through the optional proxy; for the proxy path use reqwest with `tls_backend_preconfigured` and count kx completions per mode).
  - Tests with FakeSmsc over TCP loopback:
    - (a) 0x50 rejected, then 0x34 accepted -> the report shows both attempts;
    - (b) inbound PDUs where `destination_addr` equals the line msisdn -> `dest_addr_matches_line_msisdn = true`; the address is redacted but the equality is visible;
    - (c) `probe-port-0` text kept, other text replaced by its length;
    - (d) send tests refused without test destinations (exit 2 with the message);
    - (e) the summary `lines <= 24`.
  - MUST NOT: send more than 4 SMS per line; send without explicit test destinations; print phone numbers to stdout unmasked.
  Closes: GAP-9, GAP-3
  Parallelization: Wave 3 | Blocked by: 23, 24 | Blocks: 26, 27
  References: §R14, §R9 (telegram-tls); Metis M18; owner brief section 8.
  Acceptance criteria:
  - nextest passes (a)-(e);
  - `jq -e '.bind | length >= 1' report.json` and `jq -e '.observations' report.json` succeed on the test report;
  - the redaction test asserts the fixture number is absent from the report file bytes.
  QA scenarios: happy: test (b) report excerpt in evidence; failure: test (d) transcript. Evidence `.omo/evidence/task-25-dinstar-smpp-gw.txt`.
  Commit: Y | feat(probe): SMPP device probe and Telegram PQ handshake probe
  Recommended task executor category: unspecified-high.

- [x] 26. Owner runbook and probe packaging: `docs/device-runbook.md`, `deploy/probe.example.toml`
  What to do / Must NOT do:
  - Write the runbook per §R14 gates G1-G4, plus G1' (legacy). For each gate:
    - purpose;
    - prerequisites (maintenance window; calls drop on restart);
    - exact web-UI clicks with manual page references (Basic Configuration p.35-36, SMS Routing p.50, Access Rules section);
    - what to note before changing (the current API mode!);
    - how to revert;
    - the command to run;
    - what output to expect (sample summary);
    - where the report file goes and that it contains no clear phone numbers.
  - Include how to build the probe binary without installing Rust on the gateway host: `podman build -f deploy/Containerfile.draft -t dsgw-probe .`, then `podman create` + `podman cp` the static binary, then run it as a non-root user on a host in the gateway LAN, **or** run it as a container with `--network host`.
  - Write `deploy/probe.example.toml`.
  - MUST NOT: instruct the owner to put web-UI credentials anywhere; automate any gateway change.
  Closes: GAP-9
  Parallelization: Wave 3 | Blocked by: 5, 25 | Blocks: 27
  References: §R14; owner brief sections 3, 5, 8; findings F2, F3; manual screenshots (`docs/refs/UC2000-VE...txt` pages 35-37, 50-52).
  Acceptance criteria:
  - `docs/device-runbook.md` has headings `G1`, `G2`, `G3`, `G4`, `G1'`, each with the subsections `Before`, `Steps`, `Expected output`, `Revert`;
  - `typos` and `taplo` pass;
  - the build commands in the runbook succeed when run by the agent (transcript), except steps that need the device.
  QA scenarios: happy: the agent runs the probe-binary build commands; failure: the runbook's "Revert" of G1 is checked to name the exact radio option recorded in "Before". Evidence `.omo/evidence/task-26-dinstar-smpp-gw.txt`.
  Commit: Y | docs(runbook): owner runbook for device probe and gateway changes
  Recommended task executor category: writing.

- [x] 27. OWNER GATE G1/G2: run the probe on the device and record the transport decision (`docs/decisions/0001-device-transport.md`)
  What to do / Must NOT do:
  - STOP and ask the owner, via the question tool, to perform G1 per `docs/device-runbook.md` and to provide the probe report file path. Optionally also G3 (routing rules) and a second probe run with send tests.
  - When the report arrives: verify it parses (`jq`), then write `docs/decisions/0001-device-transport.md` with:
    - the facts table (bind results, sc_interface_version, TRX accepted, inbound fields, dc0 interpretation, concatenation forms seen, receipt correlation, steering result);
    - the decision table per §R14 G2 with the selected outcome;
    - the resulting config values (`interface_version`, `bind`, `inbound_line_resolution`, `inbound_line_tlv`, `dc0_alphabet`, `outbound_gsm7`, `long_message`, `dest_ton`, `dest_npi`, `dest_plus`, per-line `routing_prefix`);
    - which conditional todos (42, 43, 44) become active.
  - Ask the owner to confirm the record (question tool); write "Approved by owner on YYYY-MM-DD" into it.
  - Save the redacted report as `docs/decisions/0001-probe-report.json`, after re-checking that it contains no clear numbers (`rg '\+?[0-9]{9,}'` prints only lengths and hashes).
  - MUST NOT: guess any value the report does not show; mark todos 42-44 active or inactive without the owner-approved record.
  Closes: GAP-9, GAP-10, GAP-3
  Parallelization: Gate | Blocked by: 26 + owner | Blocks: 36, 42, 43, 44
  References: §R14 G1/G2/G3; findings F2-F7; Metis B1, B2.
  Acceptance criteria:
  - the decision record exists with `Approved by owner on 20..-..-..`;
  - `jq -e '.observations' docs/decisions/0001-probe-report.json` succeeds;
  - the number-leak `rg` check is clean.
  QA scenarios: happy: decision record review; failure: the report lacks `inbound[]` (the owner sent no SMS) -> the executor asks the owner to repeat step 4 instead of deciding. Evidence `.omo/evidence/task-27-dinstar-smpp-gw.txt`.
  Commit: Y | docs(decisions): record device transport decision from probe
  Recommended task executor category: deep-low - interpreting evidence against a fixed decision table; owner-in-the-loop.

### Wave 4 - bridge pipelines (parallel; each owns its module file)

- [x] 28. Inbound pipeline and SMPP transport adapter (`dsgw-core/src/inbound.rs`, `transport_smpp.rs`)
  What to do / Must NOT do:
  - TDD:
    - `transport_smpp.rs`: `SmppTransport` implementing `DeviceTransport` over `dsgw_smpp::SessionHandle` (maps `SessionEvent::Deliver` to `TransportEvent::Deliver`, `SubmitError` 1:1, state watch);
    - `inbound.rs`:
      - `InboundPipeline::run(transport_events, store, config_view, messenger, paused: PausedDestinations, dlr_wake: DlrWake, clock, cancel)`;
      - classify each deliver per §R4.12 (receipt -> `record_deliver` stores it in `pending_dlr` before the ack, then `dlr_wake.notify_one()`; MO -> decode per §R4.10 and §R5; SME ack -> ack only; undecodable -> quarantine);
      - resolve the line per decision 0001's method (until todo 36 lands, the config value; tests cover all three methods);
      - call `store.record_deliver` (one txn: dedup, backlog, reassembly, inbox), then ack according to the outcome (§R4.13);
      - `DeliveryWorker`: loads Stored rows, renders (§R6.6, §R5.7), resolves the destination (§R6.3), calls `messenger.deliver` (forum: `ensure_topic` first), records message ids, maps, deletes the body, sets Delivered; retryable errors use backoff 2s..10min via the clock; a destination with `PausedDestinations::is_paused` -> Held;
      - a reassembly timeout ticker (every 30s, injected clock) delivering partials with the missing marker;
      - quarantine notice to the line owner.
  - Tests with `FakeTransport` + `FakeMessenger` + a temp store + paused time:
    - (a) UCS-2 MO -> exactly one deliver call to the owner's destination with the exact header text;
    - (b) a duplicate PDU within the TTL -> one delivery, both acked OK;
    - (c) 3-part concatenated arriving 1,3,2 -> one delivery, complete text;
    - (d) parts 1,2 of 3 then +10min -> partial with `[segments missing: 1/3]`;
    - (e) undecodable -> quarantine row, ack OK, owner notice;
    - (f) the store failing (injected) -> ack temp error 0x64;
    - (g) backlog full -> 0x64, no row;
    - (h) the messenger failing twice, then OK -> delivered once, backoff observed via the clock;
    - (i) an unknown line -> quarantine `unknown-line`, no delivery;
    - (j) two lines, two users: line A's SMS never reaches user B's destination (isolation, D4);
    - (k) a row left in `Delivering` (simulated crash) -> back to `Stored` at startup and delivered once more;
    - (l) dc 0x03 decodes as Latin-1, dc 0x01 as IA5, dc 0x18 (reserved) -> unsupported marker, dc 0xC1 -> GSM7, dc 0xE5 -> UCS-2, dc 0xF4 -> binary marker, dc 0xF0 -> GSM7;
    - (m) esm_class 0x08 (SME ack) -> acked, nothing delivered; esm_class 0x20 -> stored as an EnRoute receipt;
  - MUST NOT: ack before the commit; log text or numbers unmasked.
  Closes: GAP-1, GAP-10
  Parallelization: Wave 4 | Blocked by: 13, 19, 21, 22, 23 | Blocks: 33, 48
  References: §R4.10-§R4.14, §R5.5-§R5.7, §R6.3, §R6.6, §R7.3; Metis B5, M1, M16.
  Acceptance criteria: nextest -p dsgw-core passes (a)-(m).
  QA scenarios: happy (a); failure (f), (g), (k). Evidence `.omo/evidence/task-28-dinstar-smpp-gw.txt`.
  Commit: Y | feat(core): durable inbound pipeline with dedup, reassembly and isolated delivery
  Recommended task executor category: unspecified-high.

- [x] 29. Outbound pipeline with at-most-once semantics (`dsgw-core/src/outbound.rs`)
  What to do / Must NOT do:
  - TDD. `OutboundPipeline::run(store, transport, messenger, config_view, dlr_wake: DlrWake, clock, cancel)`:
    - **Startup:** `startup_scan_submitting()` -> each row to Unknown, plus a reaction and the Retry reply (§R6.7).
    - **Loop** (per line, FIFO by created time, honouring `not_before`):
      - while the transport is not bound: submit nothing, but still apply the two expiry rules below;
      - Pending older than `outbound_pending_ttl` -> Expired;
      - a Submitting row with throttle-resume state whose persisted `pause_started_at` is more than `outbound_pending_ttl` ago while the transport was unbound -> Unknown + the Retry reply (never Expired: part of the message was accepted), via `list_throttle_resume_older_than(now - outbound_pending_ttl)`;
      - plan the segments (§R5.4) with the next concatenation reference from `meta`;
      - persist Submitting (the CAS from Pending) **before** writing the first segment;
      - submit the segments of one message strictly in order (segment k+1 only after segment k's response is recorded; §R7.1); `window` > 1 only overlaps different messages;
      - a definite reject -> Rejected (with the partial-accept text);
      - Throttled on the first segment -> back to Pending with `not_before`; Throttled on segment k > 1 -> stay Submitting, persist (accepted ids, k, reference), resume at segment k with the same reference after `throttle_pause` (§R7.1);
      - Ambiguous -> Unknown (never resubmitted);
      - all OK -> Submitted, with message ids recorded in `smpp_msgid`, plus the U+1F44D reaction; then `dlr_wake.notify_one()` so receipts that arrived early are applied.
    - Addressing per §R4.9 (routing prefix, TON/NPI, plus).
    - Build the `submit_sm` (addressing, data_coding, text, concatenation) and send it with `SmppTransport::submit_pdu`. Replace the refusal in `SmppTransport::submit` and its test. Add a test that decodes the PDU FakeSmsc received.
    - Retry: rows moved back to Pending by the callback (todo 31) get a **new** reference.
  - Tests (FakeTransport scripted, paused time):
    - (a) a happy 1-segment send -> one submit, Submitted, reaction;
    - (b) 3 segments with the session dropping after segment 2 -> exactly 2 submits recorded, state Unknown, Retry reply; nothing more submitted after 1h of paused time;
    - (c) a crash simulation: a store row left in Submitting, restart the pipeline -> Unknown, zero submits;
    - (d) Throttled on a 1-segment message -> resubmitted after `throttle_pause`, exactly once;
    - (e) Rejected on segment 1 -> Rejected, no further segments;
    - (f) `routing_prefix` "91" + `+79991234567` with `dest_plus=false` -> destination_addr "9179991234567", TON 0, NPI 1;
    - (g) not bound for 30min -> Expired with the reply;
    - (h) Retry (state set Pending by the test) -> all segments resent with a different UDH reference.
    - (i) 3 segments: segment 1 OK, segment 2 `ESME_RTHROTTLED` -> segment 1 submitted exactly once in total; segments 2 and 3 once each after the pause; all three carry the same UDH reference;
    - (j) a crash while Submitting with k = 2 persisted (resumable throttle state) -> treated as Unknown at startup like any Submitting row (never resumed automatically after a restart);
    - (k) audit: every terminal submit outcome in (a)-(j) and (m) emits exactly one `sms_submit_result` event with the right `outcome` and a masked destination (captured logs);
    - (l) `window = 2`, two queued messages of 3 segments each: at no time are two segments of the **same** message in flight (FakeTransport records in-flight sets), while segments of the two different messages may overlap;
    - (m) segment 2 of 3 throttled, then the session stays unbound for 30 min (paused time) -> the row is Unknown with the Retry reply, and no further submit happens after a later rebind;
  - MUST NOT: automatically leave Unknown; submit before Submitting is committed.
  Closes: GAP-2, GAP-3
  Parallelization: Wave 4 | Blocked by: 13, 19, 21, 22, 23 | Blocks: 33, 48
  References: §R4.8-§R4.11, §R5.4, §R7.1, §R6.7; D18; Metis B4.
  Acceptance criteria: nextest -p dsgw-core passes (a)-(m).
  QA scenarios: happy (a); failure (b), (c), (i), (l), (m). Evidence `.omo/evidence/task-29-dinstar-smpp-gw.txt`.
  Commit: Y | feat(core): at-most-once outbound pipeline with segment-level ambiguity handling
  Recommended task executor category: deep-high - duplicate-SMS safety argued from state-machine invariants.

- [x] 30. Delivery-receipt correlation and final-state aggregation (`dsgw-core/src/dlr.rs`)
  What to do / Must NOT do:
  - TDD. `DlrProcessor::run(dlr_wake: DlrWake, store, messenger, clock, cancel)` (woken by inbound and outbound, plus a 60s tick):
    - correlate per §R4.12 (`receipted_message_id` TLV first, then text id; case-insensitive);
    - iterate `store.pending_receipts()`; for each whose id is in `smpp_msgid` -> `apply_receipt` (atomic); no match yet -> leave it (it is applied after the outbound pipeline records the id and notifies); `expire_pending_dlr` after 1h;
    - per-segment states -> aggregate (§R7.1);
    - reactions: Delivered U+1F44C; Failed U+1F44E plus a reply with `err` and `network_error_code` if present;
    - intermediate states change nothing visible;
    - a `dlr_wait` ticker -> NoReport.
  - Tests:
    - (a) DELIVRD for a 1-segment message -> Delivered + reaction;
    - (b) ACCEPTD then DELIVRD -> stays Submitted, then Delivered;
    - (c) a 2-segment message: seg1 DELIVRD, seg2 UNDELIV -> Failed;
    - (d) the DLR arrives before its submit_sm_resp is recorded -> applied once the id is recorded;
    - (e) an uppercase id vs a lowercase stored id -> matched;
    - (f) no final receipt for 48h -> NoReport, no reaction change;
    - (g) an unknown id after the 1h TTL -> dropped with a DEBUG log, metric `dsgw_dlr_unmatched_total`.
  - MUST NOT: assume a 10-char numeric id.
  Closes: GAP-2
  Parallelization: Wave 4 | Blocked by: 14, 19, 21, 22 | Blocks: 33, 48
  References: §R4.12, §R7.1-§R7.2; findings F5, F9; Metis M2.
  Acceptance criteria: nextest passes (a)-(g).
  QA scenarios: happy (a); failure (c), (d). Evidence `.omo/evidence/task-30-dinstar-smpp-gw.txt`.
  Commit: Y | feat(core): delivery receipt correlation and aggregation
  Recommended task executor category: unspecified-high.

- [x] 31. Telegram ingestion, commands, rendering, reactions and Retry (`dsgw-core/src/telegram_ui.rs`, `TelegramMessenger`)
  What to do / Must NOT do:
  - TDD:
    - `TelegramMessenger` implementing `Messenger` over `dsgw_telegram::BotClient` (render per §R6.6; topics via `createForumTopic` with "thread not found" -> recreate and remap; reactions with the 400 fallback to a reply; inline Retry keyboard);
    - `UpdateIngest::run(bot, store, config_view, cancel)`:
      - long poll;
      - for each update build the `NewOutbound`/replies through `authz`/`resolve` (todo 22) and call `store.ingest_update` atomically (§R6.4);
      - post-commit: send the queued `tg_outbox` replies;
      - commands `/start`, `/help`, `/sms` (with the `@line` form), `/lines`, `/whoami`;
      - `edited_message` and non-text replies;
      - callback `r:<id>`: owner check, then re-run `authorize_outbound` against the **current** config for that row's line and destination (prefixes, caps; a denial replies with the specific text and emits `sms_send_denied`), then `ingest_update(offset, IngestAction::RetryCas { .. })` (CAS Unknown->Pending in the same txn as the offset; emits `sms_send_attempt` with `retry = true`), then `answerCallbackQuery` and `editMessageReplyMarkup` removing the button;
      - 409 -> ERROR + metric + 60s backoff.
    - `setMyCommands` at startup.
  - Tests with FakeBotApi (real loopback) + a temp store + FakeTransport:
    - (a) `/sms +79991234567 hello` from an allowed user in their direct chat -> one outbound row; the reply message text has no `parse_mode` field in the request JSON;
    - (b) the same update served twice (FakeBotApi re-queues it) -> still one outbound row (B3);
    - (c) a user not in the config -> no row, no reply (silent drop, WARN log masked);
    - (d) a reply-to of an inbound SMS message in direct mode -> targets that conversation;
    - (e) a forum topic message -> that conversation;
    - (f) `/sms @work ...` without `may_select_line` -> the specific denial text;
    - (g) a photo -> "Not sent: only text messages are supported";
    - (h) a Retry click by a non-owner -> `answerCallbackQuery` with "Not allowed" and no state change;
    - (i) a double Retry -> one transition;
    - (j) `/whoami` text;
    - (k) audit: an authorized `/sms` emits exactly one `sms_send_attempt` event and a denied one exactly one `sms_send_denied` event (captured logs), each with the destination masked (`+7********67`) and no message text;
    - (l) a Retry re-authorizes against the current config: after the destination prefix is removed from the user's allowlist (simulated SIGHUP reload of the config view), pressing Retry is denied with the specific reply, emits `sms_send_denied`, and the row stays Unknown; with the prefix allowed, Retry emits `sms_send_attempt` with `retry = true`.
  - MUST NOT: send `parse_mode`; process an update before its ingest txn commits; reply to users not in the config (no information leak).
  Closes: GAP-1, GAP-2, GAP-4, GAP-3
  Parallelization: Wave 4 | Blocked by: 19, 20, 21, 22 | Blocks: 32, 33, 48
  References: §R6.4-§R6.7, §R6.9; Metis B3, M10, M11.
  Acceptance criteria: nextest passes (a)-(l).
  QA scenarios: happy (a), (d); failure (b), (h), (k), (l). Evidence `.omo/evidence/task-31-dinstar-smpp-gw.txt`.
  Commit: Y | feat(core): Telegram ingestion, commands, status reactions and retry
  Recommended task executor category: unspecified-high.

- [x] 32. Membership guard and Telegram startup checks (`dsgw-core/src/guard.rs`)
  What to do / Must NOT do:
  - TDD per §R6.8-§R6.9: `Guard::check_all()` at startup (fatal errors named) and every 10 min; a `chat_member` update handler (kick plus re-check); the `PausedDestinations` registry from todo 22 (`src/paused.rs`) is written here and read by the delivery worker of todo 28; the `dsgw_destination_paused` gauge.
  - Tests with FakeBotApi:
    - (a) forum chat count 3 with no extras -> paused + one notice;
    - (b) the bot lacking `can_restrict_members` -> startup error `MissingBotRight("can_restrict_members", chat)`;
    - (c) a `chat_member` join of a stranger -> ban + unban calls in order, then a re-check;
    - (d) a direct chat where the user blocked the bot (403) -> paused;
    - (e) `getChat` not a forum for a forum destination -> startup error.
  - MUST NOT: post message content into a paused chat.
  Closes: GAP-1 (isolation "even visibility")
  Parallelization: Wave 4 | Blocked by: 20, 21, 22, 31 (`TelegramMessenger`) | Blocks: 33, 48
  References: §R6.8-§R6.9; D4; Metis M10.
  Acceptance criteria: nextest passes (a)-(e).
  QA scenarios: happy: all checks pass on a correct fixture; failure (a), (c). Evidence `.omo/evidence/task-32-dinstar-smpp-gw.txt`.
  Commit: Y | feat(core): Telegram membership guard and startup capability checks
  Recommended task executor category: unspecified-low.

### Wave 5 - daemon assembly, end-to-end proof, backup, retention, device defaults

- [x] 33. `run` daemon: wiring, supervision, health/metrics listener, signals, reload, source guards
  What to do / Must NOT do:
  - TDD in `crates/dinstar-smpp-gw/src/{run,health,signals,supervise}.rs`:
    - replace the placeholder `run` body from todo 24 with a call to the new public post-hardening entry `pub async fn run_daemon(config: ValidConfig, secrets: Secrets, deps: RunDeps) -> Result<(), RunError>` (`RunDeps` carries the clock, the log handle, the `Signals` implementation and optional overrides for tests); `cli_main` calls it after §R10.1 step 10, and the e2e suite (todo 48) calls it directly;
    - build Metrics, TLS configs (Telegram prefer/off, syslog), store, transport (`SmppTransport` with the TCP or TLS connector), BotClient, TelegramMessenger, the pipelines (28-32), and the health server;
    - supervision: every task returns `Result`; the first error cancels the root token, logs it and exits 1 (Podman restarts);
    - a heartbeat for `/healthz`;
    - readiness per §R11.5;
    - signals per §R10.3 (SIGHUP reload via `ArcSwap` and `LogHandle::reload_filter`; a WARN listing the keys that need a restart);
    - graceful shutdown order: stop ingest, stop outbound intake, drain, unbind, store flush.
  - The health server is axum on its own listener with tower-http `SetResponseHeaderLayer`s for every http-services overlay header, no `Server` header, and a generic 404 fallback.
  - The `healthcheck` subcommand per §R11.5.
  - Source-guard tests `tests/source_guards.rs` (they read the source tree):
    - `main.rs` has no `tokio::main` and its first statement calls `cli_main`;
    - in `lib.rs`, `cli_main` calls `refuse_privileged_identity` before any file open;
    - `ClientConfig` and `ServerConfig` constructors appear only in `crates/dsgw-tls/src/**` and in test code of `dsgw-tls`/`dsgw-testkit`;
    - `caps::`, `prctl`, `setrlimit`, `umask` appear only in `dsgw-harden`;
    - `parse_mode` appears only in the dsgw-telegram doc comment.
  - `tests/architecture.rs`: the first-party dependency edges per §R1, parsed from `crates/*/Cargo.toml` with the `toml` crate (no `cargo metadata`, no process spawning).
  - MUST NOT: make SMPP bound state part of readiness; block on shutdown longer than `shutdown_grace` + 5s.
  Closes: GAP-8, GAP-5, GAP-7, GAP-6
  Parallelization: Wave 5 | Blocked by: 16, 17, 18, 24, 28-32 | Blocks: 48, 34-41
  References: §R10, §R11, §R13; overlay http-services (headers table); Metis M15, 30.
  Acceptance criteria: tests:
  - `curl -si http://127.0.0.1:<port>/healthz` (via a raw tokio client in the test) has status 200 and every overlay header, with no `server` header;
  - `/nope` -> 404 generic body;
  - `/readyz` -> 503 before the first getUpdates, 200 after;
  - `/metrics` contains `dsgw_build_info`;
  - SIGHUP: signal delivery is abstracted behind a `Signals` trait (real: `tokio::signal::unix`; test: a channel-backed fake). The test writes a new `logging.filter` into the temp config file, emits `Hup` through the fake, and asserts the new filter is active and a WARN lists one changed non-reloadable key (no real signals are raised in tests);
  - shutdown: cancel the token -> unbind observed at FakeSmsc and the process future completes within the grace period (paused time);
  - source guards and architecture pass.
  QA scenarios: happy: the health transcript; failure: delete one header layer temporarily -> the header test fails (record), then restore. Evidence `.omo/evidence/task-33-dinstar-smpp-gw.txt`.
  Commit: Y | feat(daemon): wire pipelines, health and metrics listener, signals and source guards
  Recommended task executor category: unspecified-high.

- [x] 48. End-to-end suite (T2): the whole daemon in-process against FakeSmsc and FakeBotApi, plus the PII log audit
  What to do / Must NOT do:
  - `crates/dinstar-smpp-gw/tests/e2e.rs`: start the daemon in-process through the **post-hardening** entry `dinstar_smpp_gw::run_daemon(ValidConfig, Secrets, RunDeps)` (created by todo 33; `cli_main` is never called here, so no privilege drop or Landlock touches the test process) ( temp data_dir, temp secret files, config pointing to FakeSmsc on TCP loopback and FakeBotApi on loopback) with a capturing log writer. Real time; every wait is a `wait_for` with a 10s hang-guard timeout.
  - Scenarios:
    - (1) inbound UCS-2 Cyrillic + emoji SMS -> exactly one sendMessage to the owner's DM with the §R6.6 text;
    - (2) a reply in Telegram -> a submit_sm to FakeSmsc with UDH/UCS-2 bytes matching the expected segmentation, then submit_sm_resp -> a 👍 reaction request; a DLR DELIVRD -> a 👌 reaction;
    - (3) FakeSmsc drops the connection after receiving the submit and before responding -> Unknown + Retry button; restart the daemon on the same data_dir -> zero new submit_sm; press Retry (callback update) -> resubmitted once;
    - (4) the same Telegram update re-served -> one submit;
    - (5) isolation: two lines, two users, forum + direct -> each SMS reaches only its owner's destination; FakeBotApi request log shows no cross-delivery;
    - (6) a 3-part MO across reconnects -> delivered once, complete;
    - (7) Telegram 429 `retry_after=1` on sendMessage -> delivered after the wait, one message;
    - (8) the forum chat gains a stranger -> delivery paused, nothing sent into it, kick requested;
    - (9) SIGTERM equivalent (cancel) during an in-flight submit -> Unknown after restart, never resent.
  - PII audit: after all scenarios, scan the captured logs (stdout JSON) and the redb file bytes for every fixture phone number (all formats: `+7999...`, `7999...`, `8999...`) and every fixture text -> zero matches.
  - MUST NOT: use sleeps; share state between scenarios (fresh data_dir each).
  Closes: GAP-1, GAP-2, GAP-4, GAP-7
  Parallelization: Wave 5 | Blocked by: 33 | Blocks: 47, F1-F4
  References: §R6-§R8, §R11.3, §R18; D4, D18; Metis B3, B4, QA directives.
  Acceptance criteria: `cargo nextest run -p dinstar-smpp-gw --test e2e` passes three consecutive times (record all three).
  QA scenarios: happy (1), (2); failure (3), (9). Evidence `.omo/evidence/task-48-dinstar-smpp-gw.txt`.
  Commit: Y | test(e2e): in-process end-to-end bridge scenarios and PII audit
  Recommended task executor category: deep-low - integration debugging across all crates.

- [x] 34. Export and import: age-encrypted logical backups with post-quantum recipients
  What to do / Must NOT do:
  - TDD in `dsgw-store/src/export.rs` + bin subcommands, per §R8.8 and the outcome of `docs/research/tls-age-spike.md`: recipients parsed as `age::pq::Recipient` (`age1pq...`) or `age::x25519::Recipient` (`age1...`); export under one read txn streamed to `age::Encryptor::with_recipients(...).wrap_output(file)`; import into an empty data_dir only, decrypting with an identity file (`AGE-SECRET-KEY-PQ-1...` or `AGE-SECRET-KEY-1...`) read via `age::IdentityFile`.
  - Landlock rulesets for both (§R10.2).
  - Tests:
    - (a) round-trip: populate the store, export to a PQ recipient, import into a new dir with the PQ identity, then compare all decrypted records;
    - (b) an export file contains no fixture plaintext (byte scan);
    - (c) import into a non-empty dir -> refused, exit 2;
    - (d) a wrong identity -> exit 3, nothing written;
    - (e) the output path already exists -> refused (`create_new`).
  - MUST NOT: copy the live redb file; write the export unencrypted at any point (no temp plaintext).
  Closes: GAP-6
  Parallelization: Wave 5 | Blocked by: 6, 19, 33 | Blocks: 38
  References: §R8.8; age 0.13 (`age::pq`, `age::x25519`, `Encryptor::with_recipients`, `Decryptor`); `docs/research/tls-age-spike.md`.
  Acceptance criteria: nextest passes (a)-(e).
  QA scenarios: happy (a); failure (d). Evidence `.omo/evidence/task-34-dinstar-smpp-gw.txt`.
  Commit: Y | feat(store): age-encrypted export and import with post-quantum recipients
  Recommended task executor category: unspecified-low.

- [x] 35. Retention sweeper and history opt-in (`dsgw-core/src/retention.rs`)
  What to do / Must NOT do:
  - TDD: `RetentionSweeper::run(store, config_view, clock, cancel)`, at startup and every 15 min, applying §R8.7 classes and `[[retention.history]]` rules (written on final states by todos 28/29/30 through the store call `record_history_if_opted_in` defined in todo 19; this todo adds the calls to the three pipelines' final-state code paths, touching their files minimally).
  - Tests (paused time):
    - (a) a delivered inbound body is gone, metadata exists until 7d, then gone;
    - (b) an Unknown outbound body is kept until 7d, then the row becomes final-NoRetry and the body is deleted;
    - (c) conversation maps expire after 30d of inactivity (a reply after expiry is treated as a new conversation and requires `/sms`);
    - (d) a history rule for line "work", 90d: work-line messages are kept 90d, other lines not at all;
    - (e) SIGHUP-reloaded retention values apply at the next sweep.
  - MUST NOT: delete Unknown bodies before the TTL (Retry needs them).
  Closes: GAP-6 (privacy), GAP-1/2 support (D10)
  Parallelization: Wave 5 | Blocked by: 19, 28-30, 33 | Blocks: 38
  References: §R8.7; D10; Metis M8.
  Acceptance criteria: nextest passes (a)-(e).
  QA scenarios: happy (a); failure (b). Evidence `.omo/evidence/task-35-dinstar-smpp-gw.txt`.
  Commit: Y | feat(core): retention sweeper with opt-in history
  Recommended task executor category: unspecified-low.

- [x] 36. Apply the probe-informed device defaults and golden PDUs from the real device
  What to do / Must NOT do:
  - From `docs/decisions/0001-device-transport.md` (owner-approved):
    - update the defaults in `dsgw-core/src/config.rs` and `deploy/config.example.toml` (`interface_version`, `dc0_alphabet`, `outbound_gsm7`, `long_message`, `dest_ton`, `dest_npi`, `dest_plus`, `inbound_line_resolution`, and `inbound_line_tlv` if any);
    - add golden decode tests built from `docs/decisions/0001-probe-report.json` structural data (the redacted PDUs re-synthesised with fixture numbers, keeping the observed TLV tags, esm_class, data_coding and field layout) in `dsgw-smpp-codec/tests/fixtures/dinstar-*.hex` and `dsgw-core` inbound tests.
  - If the decision selected Legacy, this todo only records "SMPP defaults unchanged; see todos 43-44" in the decision file and adds the probe's SMPP observations as golden tests anyway.
  - MUST NOT: change a default without a cited report field.
  Closes: GAP-3, GAP-9, GAP-10
  Parallelization: Wave 5 | Blocked by: 27, 33 | Blocks: 38
  References: §R14 G2/G3; decision 0001.
  Acceptance criteria: nextest passes; `check-config deploy/config.example.toml` exits 0; every changed default has a `# from probe report: <field>` comment.
  QA scenarios: happy: new golden tests pass; failure: change one golden byte -> its test fails (record), then revert. Evidence `.omo/evidence/task-36-dinstar-smpp-gw.txt`.
  Commit: Y | feat(config): adopt device-verified SMPP defaults
  Recommended task executor category: quick.

### Wave 6 - container, seccomp, deployment, CI, documentation

- [x] 37. Production Containerfile (static musl, distroless, digest-pinned, auditable)
  What to do / Must NOT do:
  - Finalise `deploy/Containerfile` from `deploy/Containerfile.draft` (todo 5) per §R16.1:
    - an `ARG TARGETARCH` mapping to `x86_64|aarch64-unknown-linux-musl`;
    - `cargo auditable build --release --locked`;
    - a static assertion step (`readelf -d` shows no `NEEDED`; fail otherwise);
    - `ARG DSGW_GIT_SHA`;
    - both FROMs digest-pinned with tag comments;
    - `USER 65532:65532`.
  - Delete `Containerfile.draft`.
  - Add `.containerignore` (target/, docs/refs/, .omo/, .git/, `*.pem`, `secrets/`).
  - MUST NOT: copy any secret or config into the image; include a shell.
  Closes: GAP-12
  Parallelization: Wave 6 | Blocked by: 5, 33 | Blocks: 38, 40
  References: §R16.1; `docs/research/build-spike.md`; sip2tg `deploy/Dockerfile` (multi-stage pattern; it uses distroless/cc, this project uses distroless/static).
  Acceptance criteria:
  - `podman build -f deploy/Containerfile -t dsgw:test .` exits 0;
  - `podman run --rm --user 65532:65532 --read-only --cap-drop=all --security-opt no-new-privileges dsgw:test version` prints the version;
  - `podman image inspect dsgw:test --format '{{.Config.User}}'` == `65532:65532`;
  - `podman run --rm --entrypoint /bin/sh dsgw:test` fails (no shell).
  QA scenarios: happy: the build + version transcript; failure: `--user 0` with `check-config` -> exit 4 with `refusing to run: running as root`. Evidence `.omo/evidence/task-37-dinstar-smpp-gw.txt`.
  Commit: Y | build(container): static distroless image with pinned digests
  Recommended task executor category: unspecified-low.

- [x] 38. Seccomp allowlist profile and container smoke test (T3)
  What to do / Must NOT do:
  - Add the bin `dsgw-fakes` to `dsgw-testkit`. It runs FakeSmsc (TCP), FakeBotApi (HTTP) and a syslog listener (TCP and TLS with a self-signed CA written to a temp dir) on host loopback, executes the scenario `smoke`, and exits 0 only if every assertion holds. The scenario steps:
    - inbound SMS -> sendMessage seen;
    - Telegram reply -> submit_sm seen -> DLR -> reaction;
    - connection drop -> rebind observed;
    - SIGHUP (`podman kill --signal HUP`) -> the new log filter is in effect (a DEBUG line appears);
    - syslog TCP and TLS frames received;
    - the health endpoint answers.
  - `scripts/container-smoke.sh`:
    - build the image; create Podman secrets (random test token/password/keys), a temp config and a named volume;
    - start `dsgw-fakes` natively;
    - run the container with `--network host --user 65532:65532 --read-only --cap-drop=all --security-opt no-new-privileges --security-opt seccomp=deploy/seccomp.json`;
    - run `podman healthcheck run` (with `HealthCmd`), plus `podman run ... healthcheck`, `podman run ... export --out /var/lib/dinstar-smpp-gw/smoke.age`, and `podman run --user 0 ... check-config` (expect exit 4);
    - `podman stop` -> expect exit 0 within 40s;
    - grep the container logs for `Operation not permitted|EPERM|SIGSYS|Bad system call` -> must be empty;
    - clean up the secrets, volume and containers on exit (`trap`).
  - Build `deploy/seccomp.json` by:
    - (1) running the native static binary under `strace -f -qq -c -o target/strace-smoke.txt` (strace is available at `~/.local/bin/strace`) through the same `smoke` scenario plus `healthcheck`, `export`, `check-config` and SIGTERM;
    - (2) the allowlist = the observed syscalls ∪ the runtime-essential set (`rt_sigreturn`, `exit`, `exit_group`, `restart_syscall`, `futex`, `sched_yield`, `nanosleep`, `clock_nanosleep`, `getrandom`, `mmap`, `munmap`, `mprotect`, `madvise`, `brk`, `clone` without namespace flags, `set_robust_list`, `rseq`, `sigaltstack`, `execve`) ∩ the syscalls allowed by `/usr/share/containers/seccomp.json`;
    - (3) `defaultAction` `SCMP_ACT_ERRNO`, never-allow list per §R16.2, arches x86_64/aarch64 (`SCMP_ARCH_X86_64`, `SCMP_ARCH_AARCH64`); `clone3` gets an explicit rule `SCMP_ACT_ERRNO` with `errnoRet: 38` (ENOSYS), because seccomp cannot inspect `clone3` flags (they are behind a pointer) and libc then falls back to the argument-filtered `clone` (the musl build uses `clone` for threads anyway);
    - (4) iterate: if the smoke shows EPERM, add the syscall only if it is not on the never-allow list; record every addition with its reason in `deploy/seccomp.md`.
  - Add leg 16 of `ci-local.sh` (`--container`).
  - MUST NOT: use `unconfined` or `SCMP_ACT_ALLOW` as the default; allow anything on the never-allow list; disable SELinux labels (`:Z` is kept).
  Closes: GAP-5, GAP-12
  Parallelization: Wave 6 | Blocked by: 21, 33-37 | Blocks: 39, 40
  References: §R16.2; overlay hardened-linux-daemons (seccomp section); Metis M14; `/usr/share/containers/seccomp.json`.
  Acceptance criteria:
  - `scripts/container-smoke.sh` exits 0 and prints `SMOKE PASS`;
  - `jq -e '.defaultAction == "SCMP_ACT_ERRNO"' deploy/seccomp.json`;
  - `jq -r '.syscalls[] | select(.action == "SCMP_ACT_ALLOW") | .names[]' deploy/seccomp.json | grep -E '^(ptrace|bpf|mount|unshare|setns|keyctl|userfaultfd|perf_event_open|clone3)$'` prints nothing;
  - `jq -e '[.syscalls[] | select(.names | index("clone3")) | .errnoRet] == [38]' deploy/seccomp.json`.
  QA scenarios: happy: the smoke transcript; failure: remove `epoll_pwait` (or whichever event syscall strace showed) from the profile -> the smoke fails with EPERM in the logs (record), then restore. Evidence `.omo/evidence/task-38-dinstar-smpp-gw.txt`.
  Commit: Y | build(seccomp): allowlist profile verified by container smoke test
  Recommended task executor category: deep-low - empirical syscall discovery with an objective pass/fail.

- [x] 39. Rootless Podman Quadlet units and deployment example
  What to do / Must NOT do:
  - Write `deploy/quadlet/dinstar-smpp-gw.container` and `deploy/quadlet/dinstar-smpp-gw-data.volume` exactly per §R16.3. Write `deploy/quadlet/README.md` with the install commands for `~/.config/containers/systemd/`:
    - `podman secret create` for each secret, from files;
    - the storage keys file generated as `printf '1 %s\n' "$(head -c 32 /dev/urandom | base64)"`;
    - `systemctl --user daemon-reload`, `systemctl --user start dinstar-smpp-gw`, `loginctl enable-linger`.
  - Validate with `/usr/libexec/podman/quadlet -dryrun -user` (Podman 5.7.0 here). The rendered unit must contain `--read-only`, `--cap-drop=all`, `--security-opt=no-new-privileges`, `--security-opt=seccomp=` and the secrets.
  - MUST NOT: publish the health port beyond 127.0.0.1; use `--privileged` or `--network host` in production units.
  Closes: GAP-12, GAP-5
  Parallelization: Wave 6 | Blocked by: 38 | Blocks: 41
  References: §R16.3; Podman 5.7 `podman-systemd.unit(5)` (`man podman-systemd.unit` locally).
  Acceptance criteria: `QUADLET_UNIT_DIRS=deploy/quadlet /usr/libexec/podman/quadlet -dryrun -user` exits 0, and its output contains each required flag (grep assertions recorded).
  QA scenarios: happy: the dryrun transcript; failure: an invalid key (`ReadOnlyy=true`) makes the dryrun report an error (record), then revert. Evidence `.omo/evidence/task-39-dinstar-smpp-gw.txt`.
  Commit: Y | deploy(quadlet): rootless hardened Podman units
  Recommended task executor category: quick.

- [x] 40. GitHub Actions workflows (SHA-pinned), Dependabot with cooldown, workflow linting
  What to do / Must NOT do:
  - Write `.github/workflows/ci.yml`, `scheduled.yml`, `release.yml` and `.github/dependabot.yml` per §R17.2 and §R16.4.
    - Re-verify every action SHA with `gh api repos/<o>/<r>/releases/latest` + the tag ref (dereference annotated tags) before writing; update any newer one and record it in the evidence.
    - Every job sets `permissions` minimally and `timeout-minutes`; every checkout has `persist-credentials: false`; no `pull_request_target`.
    - Release: matrix `{ amd64: ubuntu-24.04, arm64: ubuntu-24.04-arm }`, `buildah bud --platform linux/<arch>`, push by digest, `podman manifest create/add/push`, `cosign sign --yes <image>@<digest>`, `cargo cyclonedx --format json` + `cosign attest --type cyclonedx`, `gh release create` with the SBOM.
  - Run `zizmor .github/workflows` and `actionlint` locally (installed by todo 2); both must be clean.
  - MUST NOT: use tags instead of SHAs; use `secrets.GITHUB_TOKEN` with write scopes outside release; run heavy jobs on PRs.
  Closes: GAP-11, GAP-12
  Parallelization: Wave 6 | Blocked by: 2, 37, 38 | Blocks: 47
  References: §R17.2, §R16.4; core section 12 (Required CI Tools; YAML version quoting, line 3413).
  Acceptance criteria:
  - `zizmor .github/workflows` exits 0;
  - `actionlint` exits 0;
  - `rg -n 'uses: [^@]+@v' .github` prints nothing (no tag pins);
  - `scripts/ci-local.sh` leg 14 PASS.
  QA scenarios: happy: the lint transcripts; failure: replace one SHA with `@v7` -> the `rg` check catches it (record), then revert. Evidence `.omo/evidence/task-40-dinstar-smpp-gw.txt`.
  Commit: Y | ci(github): pinned workflows for gate, scheduled checks and signed releases
  Recommended task executor category: unspecified-low.

- [x] 41. Documentation set
  What to do / Must NOT do:
  - Write:
    - `README.md`: what it is, the day-1 features, the security model summary, the PQ applicability summary, the privacy note (Telegram stores delivered texts; SMS content passes through the Telegram cloud), a quick start pointing to the runbook and Quadlet, and the licence;
    - `docs/architecture.md`: crates, flows, state machines (from §R1, §R4, §R6, §R7, as diagrams in text);
    - `docs/configuration.md`: every key of §R12 with type, default, reloadable yes/no, validation;
    - `docs/operations.md`: deploy, secrets, key generation and rotation via export/import, backup/restore, logs/syslog, metrics and suggested alerts (`dsgw_destination_paused`, `dsgw_inbound_backlog_full_total`, `dsgw_tls_pq_fallback_total`, `dsgw_smpp_session_state`), the dedup trade-off, repository settings (secret scanning, push protection, branch protection);
    - `docs/security.md`: threat model, hardening layers, crypto policy and where PQ does/doesn't apply (§R9.7), SMPP plaintext and network isolation, owner constraints;
    - `docs/future-channels.md` and `docs/ha.md` per §R19.
  - Create `docs/research/README.md` indexing the research files and stating the precedence of §R0.
  - MUST NOT: restate unverified claims as facts (mark them "unverified"); include real numbers or tokens.
  Closes: GAP-13, GAP-7, GAP-9
  Parallelization: Wave 6 | Blocked by: 33-39 | Blocks: 47
  References: §R0-§R19; owner brief; findings.
  Acceptance criteria:
  - every §R12 key appears in `docs/configuration.md` (a script compares the keys of `deploy/config.example.toml` with the doc);
  - `typos` and the markdown link check (`lychee` is not required; use a small Python link checker for relative links in `scripts/check-doc-links.py`) pass.
  QA scenarios: happy: the key-coverage script passes; failure: remove one key from the doc -> the script fails (record), then revert. Evidence `.omo/evidence/task-41-dinstar-smpp-gw.txt`.
  Commit: Y | docs: architecture, configuration, operations, security and future seams
  Recommended task executor category: writing.

### Conditional - active only per owner-approved decision 0001

- [x] 42. (CONDITIONAL: decision 0001 = Legacy) Legacy TCP API capture probe, owner gate G1', and codec crate `dsgw-dinstar-legacy` (skipped per decision 0001)
  What to do / Must NOT do:
  - If decision 0001 is not Legacy: mark this todo `[x]` with the note "skipped per decision 0001" and do nothing else.
  - Otherwise:
    - add `probe legacy --listen <addr> --duration <dur> --out <file>` (accept the gateway connection from `allowed_peers`, answer keepalive and receive frames per F6, record every frame with structure-preserving redaction, summary <= 24 lines);
    - STOP and ask the owner to perform G1' (switch the API mode to "Old Version", set the server address/port/user/password per the runbook, restart) and run the capture;
    - from the capture, fix the authentication frame layout in the decision record (owner confirms);
    - TDD the codec crate `crates/dsgw-dinstar-legacy` (sans-IO, binary-wire-protocols overlay: header, all frame types of F6 + the captured authentication frame, golden vectors from the capture re-synthesised with fixture numbers, proptests, a fuzz target `decode_legacy_frame`).
  - MUST NOT: guess the authentication frame layout.
  Closes: GAP-10
  Parallelization: Conditional | Blocked by: 27 | Blocks: 43
  References: §R15; findings F6; overlay binary-wire-protocols.
  Acceptance criteria: nextest -p dsgw-dinstar-legacy passes; the fuzz target builds; the decision record has the auth frame section `Approved by owner on ...`.
  QA scenarios: happy: decoding the captured frames; failure: a truncated frame -> `DecodeError`. Evidence `.omo/evidence/task-42-dinstar-smpp-gw.txt`.
  Commit: Y | feat(legacy): Dinstar legacy TCP API codec from captured frames
  Recommended task executor category: deep-low.

- [x] 43. (CONDITIONAL: decision 0001 = Legacy) Legacy transport implementing `DeviceTransport` (skipped per decision 0001)
  What to do / Must NOT do:
  - If not Legacy: mark `[x]` with "skipped per decision 0001".
  - Otherwise, TDD `dsgw-core/src/transport_legacy.rs`:
    - a TCP server on `gateway.legacy.listen` (port >= 1024, peer allowlist), authentication check, keepalive;
    - mapping per §R15; acknowledgement rules per §R4.13; ambiguity -> Unknown;
    - port status -> metric and `/lines`.
  - Config `[gateway.legacy]` (`listen`, `allowed_peers`, `user_id`, `password_file`) with validation; `gateway.transport = "legacy"` now valid.
  - The Quadlet gets `PublishPort=<lan-ip>:<port>:<port>`, documented. The seccomp smoke gets a legacy scenario. The e2e suite gets a legacy variant of scenarios 1, 2, 3 and 5.
  - MUST NOT: keep the SMPP transport enabled at the same time (the device mode is exclusive).
  Closes: GAP-10
  Parallelization: Conditional | Blocked by: 42 | Blocks: 47
  References: §R15, §R4.13, §R7; Metis B1.
  Acceptance criteria: nextest passes, including the legacy e2e variants; `scripts/container-smoke.sh` passes with `SMOKE_TRANSPORT=legacy`.
  QA scenarios: happy: inbound with an explicit port routed to the correct line; failure: a connection from a non-allowlisted peer -> closed, WARN logged, no frame processed. Evidence `.omo/evidence/task-43-dinstar-smpp-gw.txt`.
  Commit: Y | feat(core): legacy Dinstar transport selected by device probe
  Recommended task executor category: unspecified-high.

- [x] 44. (CONDITIONAL: decision 0001 says TRX rejected) Transmitter + receiver session pair (skipped per decision 0001)
  What to do / Must NOT do:
  - If TRX was accepted: mark `[x]` with "skipped per decision 0001".
  - Otherwise: `dsgw-smpp/src/pair.rs` runs two sessions (TX for submits, RX for delivers) behind the same `SessionHandle` API. The state is bound only when both are bound; losing either -> in-flight submits Ambiguous. Config `bind = "transmitter+receiver"` becomes valid.
  - MUST NOT: change the single-session semantics.
  Closes: GAP-10
  Parallelization: Conditional | Blocked by: 27 | Blocks: 47
  References: §R4.8; S5 section 2.3 (bind types).
  Acceptance criteria: nextest -p dsgw-smpp passes the pair scenarios (bind both, the RX drop causes rebind of RX only, a TX drop -> Ambiguous).
  QA scenarios: happy: bind both; failure: TX drop. Evidence `.omo/evidence/task-44-dinstar-smpp-gw.txt`.
  Commit: Y | feat(smpp): transmitter/receiver session pair
  Recommended task executor category: unspecified-high.

### Wave 7 - guidelines, toolchain, final gate

- [ ] 45. OWNER GATE: overlay review in `andrico21/rust-guidelines`, then pin the pointer
  What to do / Must NOT do:
  - STOP and ask the owner (question tool) to review the uncommitted overlay drafts on branch `dinstar-smpp-gw-overlays` in `/home/andrico/rust-guidelines`:
    - `overlays/domains/binary-wire-protocols.md`;
    - `overlays/domains/hardened-linux-daemons.md`;
    - `overlays/projects/dinstar-smpp-gw.md`;
    - the `README.md` rows.
  - The owner commits and pushes (or asks the agent to). After the owner confirms the commit SHA:
    - update `RUST_GUIDELINES.md` in this repo (the pinned commit, the load order, the "pending review" note removed);
    - update the pin used by `scripts/check-lint-policy.py`;
    - update the project overlay's "The project" facts to what the repository now verifiably contains (paths, crate list, CI legs), on a follow-up branch in the guidelines repo for the owner.
  - If the core at the new commit changed the lint profile, re-sync the root lint tables (they must equal the core).
  - MUST NOT: push to the guidelines repo without the owner's explicit request.
  Closes: GAP-14
  Parallelization: Wave 7 (can run any time after 2 once the owner acts) | Blocked by: owner | Blocks: 47
  References: D16; `/home/andrico/rust-guidelines/README.md` ("How a project points agents at it", "Keep project overlays factual").
  Acceptance criteria: `RUST_GUIDELINES.md` names a commit SHA that contains `overlays/projects/dinstar-smpp-gw.md` (`git -C /home/andrico/rust-guidelines cat-file -e <sha>:overlays/projects/dinstar-smpp-gw.md`); `check-lint-policy.py` PASS.
  QA scenarios: happy: the pointer check; failure: a wrong SHA -> the cat-file check fails (record). Evidence `.omo/evidence/task-45-dinstar-smpp-gw.txt`.
  Commit: Y | docs(guidelines): pin overlays commit
  Recommended task executor category: quick.

- [x] 46. Toolchain bump to Rust 1.101 (on or after 2026-12-24, once 1.101 is the stable release)
  What to do / Must NOT do:
  - Precondition: `rustup update stable && rustc +stable --version` shows `1.101.x`. If not yet, leave the todo open (do not block other todos).
  - Then:
    - set `rust-version = "1.101"`;
    - delete every `dead_code_pub_in_binary` expectation (and its register entries) per core section 9;
    - re-run the completeness check (`check-lint-policy.py` (e)). If new lints appear that the pinned core profile does not yet list, STOP and ask the owner to update the guidelines repository first (lints are added there, never locally);
    - run the full `scripts/ci-local.sh`.
  - MUST NOT: add lints locally that are not in the core profile; keep a now-unfulfilled expectation.
  Closes: GAP-15
  Parallelization: Wave 7 (date-gated) | Blocked by: date >= 2026-12-24 | Blocks: 47 (if it lands before)
  References: D15; `RUST_GUIDELINES.md` lines 2078-2083 (WATCH 1.101), 1670-1671, 3479-3486.
  Acceptance criteria: `grep -rn dead_code_pub_in_binary crates` prints nothing; `scripts/ci-local.sh` exits 0 on 1.101.
  QA scenarios: happy: the gate transcript on 1.101; failure: leave one expectation in place -> `unfulfilled_lint_expectations` fails the build (record), then remove it. Evidence `.omo/evidence/task-46-dinstar-smpp-gw.txt`.
  Commit: Y | chore(toolchain): move to Rust 1.101 and drop 1.100 expectations
  Recommended task executor category: quick.

- [ ] 47. Final full gate and evidence bundle
  What to do / Must NOT do:
  - Run, in order, and save the transcripts:
    - `scripts/ci-local.sh --ci --container`;
    - `cargo +$FUZZ_NIGHTLY fuzz run decode_pdu -- -max_total_time=300` and the same for `decode_tlvs` (and `decode_legacy_frame` if built);
    - `cargo mutants -p dsgw-smpp-codec -p dsgw-sms --timeout 300` (record survivors; every survivor in a length/bound/terminator check gets a new test in this todo);
    - `cargo llvm-cov nextest --workspace --summary-only` (record coverage, informational).
  - If a GitHub remote exists (the owner created it): push only on the owner's explicit instruction, then record the CI run URL and status.
  - Write `.omo/evidence/final-summary.md` mapping every IS row to its evidence files.
  - MUST NOT: mark complete with any failing leg; skip the container leg.
  Closes: all GAP rows (proof)
  Parallelization: Wave 7 | Blocked by: all active todos (1-41, 48, active conditional 42-44, 45; 46 if already landed) | Blocks: F1-F4
  References: §Verification strategy; §R17.
  Acceptance criteria: all commands exit 0 (mutants: zero surviving mutants in codec bound checks); `final-summary.md` has one row per IS-1..IS-15.
  QA scenarios: happy: the full transcript; failure: N/A (this is the gate; any failure re-opens the responsible todo). Evidence `.omo/evidence/task-47-dinstar-smpp-gw.txt`.
  Commit: Y | test: final gate evidence
  Recommended task executor category: unspecified-high.

## Final verification wave
> Runs in parallel after ALL todos. ALL must APPROVE. Surface results and wait for the user's explicit okay before declaring complete.
- [ ] F1. Plan compliance audit
  Reviewer checks every todo's acceptance criteria against its evidence file, every Must NOT have line against the tree (`rg` checks: `#[allow`, `tokio::main`, `parse_mode`, `Command::new`, `ClientConfig::builder()`, `unsafe`), §R3.6 register completeness, and that decision 0001 governed todos 36 and 42-44. Recommended task executor category: unspecified-high.
- [ ] F2. Code quality review
  An independent review (oracle) against the core guidelines plus the four overlays: cancel-safety annotations on every async fn, no `Debug` leaks of PII, no arithmetic/`as` workarounds, error types `#[non_exhaustive]`, no dead code, no duplicated logic across crates. Recommended task executor category: unspecified-high.
- [ ] F3. Real manual QA
  The agent runs `scripts/container-smoke.sh` and the e2e suite once more on a clean checkout (`git clone` to a temp dir, `scripts/install-tools.sh`, `scripts/ci-local.sh --ci --container`). If the owner has completed G1, the agent also asks the owner to run `probe smpp` against the device once more with the final binary and compares the report with decision 0001. Recommended task executor category: unspecified-high.
- [ ] F4. Ideal-state fidelity
  Walk IS-1..IS-15 one by one against the delivered behaviour and evidence (the `## Success criteria` table). Any shortfall becomes a new `- [ ] N.` todo, not a note. Recommended task executor category: unspecified-high.

## Commit strategy
- **Who commits.** Commits are made by the executing worker during `$ulw-execute`, which only the owner starts. The planner commits nothing.
- **Granularity.** One Conventional Commit per todo (`type(scope): summary`, scopes as in each todo's Commit line). Implementation and tests go in the same commit. No squashing across todos, no history rewriting. Branch `main` (local) until the owner creates the GitHub remote; afterwards, one PR per wave.
- **Pre-commit gate.** Before each commit: `scripts/ci-local.sh --quick` is green. Wave-end commits require the full `scripts/ci-local.sh` (and the container leg from Wave 6 on).
- **Never committed:**
  - secrets and test secrets (generated at test time into temp dirs);
  - `docs/refs/` contents, `.omo/run-continuation/`, `.codegraph/`;
  - the probe report, unless it has passed the todo 27 leak check.
- **Lockfile and dependency hygiene.** `Cargo.lock` is committed, and lockfile diffs are reviewed in the same commit as manifest changes. A new crate also needs `cargo vet` certify/exemption and `cargo deny` in the same commit.
- **Pushing.** Pushes and PRs happen only on the owner's explicit instruction.
- **Guidelines repository.** The overlays in `andrico21/rust-guidelines` are committed by the owner (todo 45), never by the worker unless explicitly asked.

## Success criteria
> One row per IS row. The plan is complete only when every IS row has a delivering todo and a proving QA scenario; F4 checks the delivered behavior against these rows 1:1, and a shortfall becomes new `- [ ] N.` rows, never a note.
| IS | Delivering todo(s) | Proving QA scenario | Evidence |
| --- | --- | --- | --- |
| IS-1 | 7-14, 19, 21, 23, 27, 28, 32, 33, 36, 48 (42-44 if active) | e2e (1), (5), (6), (8); inbound (a)-(j); container smoke inbound step | `.omo/evidence/task-48-dinstar-smpp-gw.txt`, task-28, task-38 |
| IS-2 | 9, 13, 19, 23, 29, 30, 31, 48 | e2e (2), (3), (4), (9); outbound (b), (c); ingest (b) | task-48, task-29, task-31 |
| IS-3 | 22, 25, 27, 29, 36 | outbound (f); authz `/sms @line` denial; probe steering result in decision 0001 (G3) | task-29, task-22, task-27 |
| IS-4 | 22, 29, 31, 19 | authz table tests; ingest (c), (f); rate counter atomicity; audit tests ingest (k) and outbound (k) | task-22, task-29, task-31, task-19 |
| IS-5 | 16, 24, 37, 38, 39 | fixture tests; `--user 0` exit 4 in container; smoke under seccomp with no EPERM; Quadlet dryrun flags | task-16, task-38, task-39 |
| IS-6 | 6, 15, 17, 19, 20, 34 | TLS handshake matrix; kx observer metric; encryption byte-scan; age PQ round-trip | task-15, task-19, task-34, task-6 |
| IS-7 | 14, 17, 18, 33, 48 | RFC 5424 golden; SIGHUP reload test; PII log audit | task-17, task-33, task-48 |
| IS-8 | 18, 33, 37, 39 | health headers test; `/readyz` semantics; `podman healthcheck run` | task-33, task-38 |
| IS-9 | 25, 26, 27 | probe tests (a)-(e); summary <= 24 lines; owner-approved decision record | task-25, task-26, task-27 |
| IS-10 | 22, 28, 42, 43, 44 | `DeviceTransport` fakes; legacy e2e variants if active | task-28, task-43 |
| IS-11 | 1, 2, 4, 11, 40, 47 | `check-lint-policy.py` negative tests; `ci-local.sh` full; zizmor/actionlint | task-2, task-47 |
| IS-12 | 5, 37, 38, 39, 40 | podman build/run; smoke; release workflow lint | task-37, task-38, task-40 |
| IS-13 | 22, 41 | traits with fakes used by tests; `docs/future-channels.md`, `docs/ha.md` exist | task-22, task-41 |
| IS-14 | 45 | the pointer SHA contains the project overlay | task-45 |
| IS-15 | 46 | gate green on 1.101 with no `dead_code_pub_in_binary` | task-46 |
