# References

Primary specifications and project sources, per plan §R0. The fetched files
land in `docs/refs/` (gitignored; PDFs and extracted texts are not committed
for licensing reasons) via `scripts/fetch-refs.sh`, which verifies the
SHA-256 checksums below.

## Primary specifications (fetched by `scripts/fetch-refs.sh`)

| Source | URL | SHA-256 | Purpose |
| --- | --- | --- | --- |
| SMPP v5.0 (`SMPP_v5.pdf`) | <https://smpp.org/SMPP_v5.pdf> | `42c0f77c05fd6f6f4ca2e4802825021c946315b312cea457ea14a1254ad0ba42` | Normative SMPP v5.0 specification: PDU/TLV codec (`dsgw-smpp-codec`), ESME session, bind/negotiation, window and delivery-receipt semantics. |
| SMPP v3.4 Issue 1.2 (`SMPP_v3_4_Issue1_2.pdf`) | <https://smpp.org/SMPP_v3_4_Issue1_2.pdf> | `c29f4d7461ddca08fd58db1f716610a2b3f36f9c0f2620bf4f5ea9b698f0912b` | Source of the delivery-receipt format (Appendix B) used by the DLR text parser in `dsgw-sms`. |
| 3GPP TS 23.038 v19.0.0 (`ts_123038v190000p.pdf`) | <https://www.etsi.org/deliver/etsi_ts/123000_123099/123038/19.00.00_60/ts_123038v190000p.pdf> | `68c74cd0ef9233e4347e73104f1626ea9a1528b458afc4b129090bf8b4c40bc6` | GSM 03.38 default alphabet and character encoding: 7-bit packing, UCS-2 handling, escape/extension tables for `dsgw-sms`. |
| 3GPP TS 23.040 v19.0.0 (`ts_123040v190000p.pdf`) | <https://www.etsi.org/deliver/etsi_ts/123000_123099/123040/19.00.00_60/ts_123040v190000p.pdf> | `5c467e4bfe8dbaf020f384cd407a208b3d38d96d640ef5cf6a8a100f29791eeb` | SMS TPDU, segmentation and User Data Header (UDH/SAR) rules for long-message assembly in `dsgw-sms`. |
| Dinstar UC2000-VE/VF/VG User Manual V3.3 | <https://dinstar.ar/wp-content/uploads/2024/01/UC2000-VEVFVG_GSM-_LTE_VoIP_Gateway_User_Manual.pdf> | `e32ecb01557998a2b3aa18c2b8bc24692b226a3c38a2d6bff928539246a81e4b` | Device documentation: SMPP settings, SMS routing prefixes, the legacy TCP API, and the runbook steps for gateway changes (gates G1-G4). |

### IETF RFCs

Fetched from `https://www.rfc-editor.org/rfc/rfc<N>.txt` (no checksums
pinned; the rfc-editor.org texts are versioned by the RFC itself).

| RFC | URL | Purpose |
| --- | --- | --- |
| RFC 3629 | <https://www.rfc-editor.org/rfc/rfc3629.txt> | UTF-8: canonical encoding for logs, Telegram text and storage. |
| RFC 2781 | <https://www.rfc-editor.org/rfc/rfc2781.txt> | UTF-16, big-endian: UCS-2 handling in `dsgw-sms`. |
| RFC 3966 | <https://www.rfc-editor.org/rfc/rfc3966.txt> | `tel:` URI grammar: phone-number normalization (`MsisdnE164`). |
| RFC 5424 | <https://www.rfc-editor.org/rfc/rfc5424.txt> | syslog protocol: the RFC 5424 syslog sink in `dsgw-observe`. |
| RFC 5425 | <https://www.rfc-editor.org/rfc/rfc5425.txt> | syslog transport mapping over TLS. |
| RFC 5426 | <https://www.rfc-editor.org/rfc/rfc5426.txt> | syslog transport mapping over UDP. |
| RFC 6587 | <https://www.rfc-editor.org/rfc/rfc6587.txt> | octet-counting framing for syslog over TCP. |
| RFC 9325 | <https://www.rfc-editor.org/rfc/rfc9325.txt> | TLS 1.3 deployment best practices for `dsgw-tls`. |
| RFC 9846 | <https://www.rfc-editor.org/rfc/rfc9846.txt> | TLS 1.3 post-quantum hybrid key agreement (X25519MLKEM768). |
| RFC 10024 | <https://www.rfc-editor.org/rfc/rfc10024.txt> | Hybrid ML-KEM groups: the PQ crypto policy groups. |
| RFC 9457 | <https://www.rfc-editor.org/rfc/rfc9457.txt> | Problem details for HTTP: future REST API design notes. |

## Project sources (not fetched)

| Source | Location | Purpose |
| --- | --- | --- |
| Owner brief | `docs/research/dinstar-uc2000-ve-4g-brief.md` | Authoritative for owner constraints. |
| Owner decisions D1-D19 | `.omo/drafts/dinstar-smpp-gw.md` ("Decisions") | Recorded decisions honoured by the plan. |
| Work plan | `.omo/plans/dinstar-smpp-gw.md` | Normative design (§R) and todos. |
| Planner digest | `docs/research/dinstar-smpp-findings.md` | Device findings F1-F9. |
| Hindsight bank | `opencode::dinstar-smpp-gw` | Recall of all of the above. |
| Rust guidelines | `andrico21/rust-guidelines` @ `96f21355dcb71de39a830c360865962a26a75831` + branch `dinstar-smpp-gw-overlays` | Lint profile and domain overlays (load order: core → binary-wire-protocols → hardened-linux-daemons → http-services → dinstar-smpp-gw). |

`docs/research/agent-raw/**` is never evidence.