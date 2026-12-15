# Dinstar UC2000-VE/VF/VG: SMPP and SIM-port findings (primary-source digest)

Compiled by the planner on 2026-12-16 from primary sources. The owner brief
(`dinstar-uc2000-ve-4g-brief.md`) stays authoritative for owner constraints.

Sources (local copies under `/tmp/opencode/refs/`, also retained in Hindsight bank
`opencode::dinstar-smpp-gw`):

- [M] UC2000-VE/VF/VG GSM/LTE VoIP Gateway User Manual V3.3 (2018-08, firmware
  02/04.23.13.01+), 134 pages. Page numbers below are PDF page indices.
- [S5] SMPP v5.0 specification (SMS Forum), 166 pages.
- [S34] SMPP v3.4 specification Issue 1.2, 169 pages.
- [DWG] "DWG SMS API" v1.4 (Dinstar, author "nate", 2014), text mirrored at
  <https://www.yumpu.com/en/document/view/40652479/dwg-sms-api> (the "Old Version" TCP API).
- [DF] Diafaan SMS Server forum, "Ignore Dinstar DWG2000 SMPP ACCEPTD DLR" (2019-11-13),
  <https://www.diafaan.com/support-forum/using-diafaan-sms-server/ignore-dinstar-dwg2000-smpp-acceptd-dlr/>.

## F1. The gateway is an SMPP server only (confirmed)

[M] p.36-37: "Configured SMPP listener port and the user password, and then restart the
equipment. GSM gateway is smpp server, it can connect with smpp client." There is no
SMPP-client (outbind or gateway-initiated bind) mode in the manual. The bridge is an
**ESME that binds to the gateway**.

## F2. API mode is a single exclusive selector (confirmed for firmware 23.13)

[M] p.36 screenshot "Basic Configuration": `API: ( ) Disable (o) Old Version ( ) New Version
( ) SMPP`, plus `API Server Address`, `API Server Port`, `API User ID`, `API User Password`,
`Sms Report Filter`. Radio buttons, so **SMPP, the HTTP API ("New Version", which carries the
push events) and the legacy TCP API ("Old Version") are mutually exclusive** on this
firmware. Consequence: "SMPP for sending + HTTP push for receiving" is not available unless
newer firmware changed this. The device probe must confirm on the owner's firmware.

## F3. SIM-port selection for SMPP submit_sm: SMS Routing rules (confirmed UI, behaviour unverified)

[M] p.50 screenshot "SMS Routing Rule": columns `Source` (`SMPP` | `API`),
`Destination Number`, `Destination Port` (`port-N` | `port-group-N` | `Any`),
`Digits to be Deleted`, `Prefix to Add`. "You can set sms routing if you use gateway as sms
terminal." Dinstar's own routing FAQ (UC2000 "traffic distribution") shows destination
number **prefix** matching.

Design consequence (prefix steering): per SIM line the bridge prepends a configured routing
prefix (digits) to `destination_addr`; a gateway rule `Source=SMPP, Destination Number=<prefix>,
Destination Port=port-N, Digits to be Deleted=<len(prefix)>` strips it and sends via port N.
**Unverified:** pattern syntax of `Destination Number`, whether a leading `+` survives, and
whether stripping happens before the SMSC sees the number. The probe tests this.

## F4. SIM-port identity on inbound deliver_sm: UNKNOWN

Nothing in [M] says how the receiving port is signalled over SMPP. Candidates the probe must
check: `destination_addr` (SIM MSISDN or port number), a vendor TLV (tag range
0x1400-0x3FFF), `service_type`, or nothing. If nothing identifies the port, the owner
requirement "do not mix messages of different lines" cannot be met over SMPP, and the
legacy TCP API (F6) becomes the Dinstar transport.

## F5. Observed DWG SMPP behaviour [DF]

- `submit_sm` with `source_addr` `+00000000000` was accepted (source is ignored/overridden by
  the SIM).
- `submit_sm_resp.message_id` is a 36-char UUID string (`83dd046d-4125-499b-ae02-346c1f469917`).
- The gateway sends a delivery receipt `deliver_sm` with stat `ACCEPTD` (intermediate, the
  carrier gave no DLR). Receipts must be state-mapped, not treated as final delivery.

## F6. Legacy "Old Version" TCP API [DWG] (gateway = TCP client, bridge = TCP server)

- The **gateway connects out** to the configured `API Server Address:Port` and sends
  `API User ID` + `API User Password` (separate credentials, not the web UI ones: allowed by
  the owner constraint). This is the only Dinstar mode in which the gateway is the client.
- Frame: header = `Length` (4 octets, body length, big-endian) + `ID` (16 octets: MAC 8 octets
  (last 2 unused) + Time 4 octets + Serial-No 4 octets) + `Type` (2 octets) + `Flag`
  (2 octets, unused); then body.
- Types: 0x00 keepalive (server sends first, gateway echoes), 0x01 send SMS request
  (server->gw; body `Port` 1 octet, 255 = any; `Encoding` 0 ASCII / 1 Unicode; `Type` 0 SMS;
  `Count of Number` <= 100; numbers 24 octets each; `Content Length` 2 octets <= 670 chars;
  content), 0x02 response, 0x03 send SMS result (per number: port, result 0 ok / 1 fail /
  2 timeout / 3 bad request / 4 port unavailable / 5 partial / 255 other; slice counts),
  0x04 response, 0x05 receive SMS (number 24 octets, type, **port** 1 octet, timestamp 15
  octets `YYYYMMDDhhmmss`, time zone, encoding, content length, content), 0x06 response,
  0x07 status (per-port: 0 works, 1 no SIM, 2 not registered, 3 unavailable), 0x08
  response, 0x09-0x0C USSD send/receive.
- Port is explicit both ways, SIM status events exist, USSD is available. Poorly documented
  (one 2014 document); the auth handshake details beyond "gateway sends user ID and password,
  server replies success" must be captured by the probe.

## F7. SMPP version: v5.0 vs v3.4

- [S5] §2.11: v5.0 is an enhancement of v3.4; bind `interface_version` is 0x34 for v3.4 and
  0x50 for v5.0. An MC supporting v3.4+ "should return the SMPP version it supports in the
  sc_interface_version parameter of the bind response"; if absent, the ESME must assume the
  MC does not support TLVs. An ESME must not send TLVs to an MC of an older version.
- [S5] §2.10: SMPP defines no native encryption; recommended: leased line, TLS transport,
  VPN, or secure tunnel. IANA port 2775 for SMPP over TCP ([S5] p.1447 line ref).
- [S5] §2.6/2.7: windowing and the `congestion_state` TLV (v5.0) for flow control.
- No Dinstar document states which version the gateway implements. Probe: bind with 0x50,
  record `sc_interface_version`; if the bind fails, retry with 0x34.

## F8. Port range

[M] screenshots show ports 0-7 on an 8-port unit; the HTTP API documents port indices 0-31.
The UC2000-VE-4G has fewer ports; the owner's unit has two SIMs in use. Model: port index
`0..=31`, validated against the configured line list.

## F9. Hints from `Senthan/dinstar-sms-api` (owner-suggested, reviewed 2026-12-16)

Source: <https://github.com/Senthan/dinstar-sms-api>, HEAD `72ee253` (2019-01-24), TypeScript,
one real file `src/jobs-queue/repository/postgres/sms/sms.repository.ts`. It drives the
**HTTP "New Version" API only**; no SMPP, no push events, no legacy TCP API. Under the owner
constraint (no web-UI credentials outside the gateway) none of its code paths are usable, but it
confirms several device behaviours:

- `POST /api/send_sms` body `{text, encoding, param:[{number, user_id}], port:[...]}`;
  `encoding` value `"gsm-7bit"` is accepted (alongside the documented `"unicode"`); the reply
  `error_code` `202` means "accepted, proceeding".
- `POST /api/query_sms_result` with `{user_id:[...]}` (the client batches up to 32 ids) returns
  `error_code` `200` and `result[].status` in `SENDING | SENT_OK | DELIVERED | FAILED`. The
  gateway's own delivery vocabulary therefore distinguishes "sent to SMSC" from "delivered";
  the SMPP DLR mapping (F5: `ACCEPTD` intermediate) must keep the same distinction.
- `POST /api/query_incoming_sms` with `{flag:"unread"}`, polled every 5 s. This is the lossy
  pattern the owner brief warns about (reading marks messages read; a failed forward loses the
  SMS).
- Port list `[0..7, 16..23]` on a 32-port unit: **port indices need not be contiguous**, so the
  bridge must model lines by explicit configured port index, never by position.
- Credentials are put in the URL userinfo (`http://user:pass@host`), i.e. HTTP Basic over
  plaintext HTTP was accepted by that firmware, despite the manual naming Digest.

Anti-patterns in that repository that this project's plan explicitly guards against:
a committed RSA private key (file `tech`, copied into the image by the `Dockerfile`),
hard-coded device credentials (`admin`/`admin`) in source, credentials in URLs, plaintext HTTP,
fire-and-forget requests whose errors are only printed, and lossy `flag=unread` polling.
(Guards: secrets only from files; secret scanning in CI; no credentials in URLs or logs; the
Bot API token URL is never logged, `reqwest::Error::without_url()`; durable inbox before
acknowledging.)
