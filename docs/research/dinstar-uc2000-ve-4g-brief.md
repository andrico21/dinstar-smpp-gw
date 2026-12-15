# Brief: Dinstar UC2000-VE-4G - SMS <-> Telegram integration

> **Provenance:** supplied by the project owner on 2026-12-15. This brief is
> **authoritative** for owner constraints (section 3 and section 8). Where any
> agent-generated research under `docs/research/` disagrees with it, this file wins.

Input for a planning agent. Facts are marked **confirmed** (from Dinstar docs), **inferred** (reasoned, not verified on the device) or **open** (needs answer before or during planning).

## 1. Context

- Device: Dinstar UC2000-VE-4G GSM/LTE VoIP gateway. Covered by the "UC2000-VE/VF/VG GSM/LTE VoIP Gateway User Manual" (V3.3, 2018).
- Two SIMs are in use, each serving a different purpose. Voice/SIP configuration is already in place and is **out of scope** for this plan.
- Goal: integrate SMS with Telegram (receive and send).

## 2. Mechanisms on the device (confirmed from docs)

| Mechanism | Direction | Auth | Notes |
|---|---|---|---|
| HTTP/JSON API ("new-version API") | client -> gateway | HTTP digest, **same credentials as web UI** | Enable in `Mobile Configuration -> Basic Configuration`. Firmware 1102+. |
| Push events | gateway -> your HTTP server | **None** (no signature, only `sn` in body) | Part of the HTTP API feature set. |
| SMPP | client binds to gateway (gateway = SMPP server) | **Separate** listener port + password, set in Basic Configuration, **needs device restart** | Manual lists send, receive, delivery reports. |
| Old-version API (TCP) | gateway connects out to your server | **Separate** User ID + API password | Legacy, poorly documented. |
| Email <-> SMS (POP3/IMAP/SMTP) | both | mailbox credentials | Fixed message format. Not recommended. |

### HTTP API reference (confirmed)

Listed for completeness; sending through it is excluded by the constraint in section 3.

```
POST /api/send_sms                 {"text","param":[{"number","user_id"}],"port":[n],"encoding","request_status_report"}
POST /api/query_sms_result
POST /api/query_sms_deliver_status
GET  /api/query_sms_in_queue
GET  /api/query_incoming_sms?flag=unread|read|all&port=..&incoming_sms_id=..
POST /api/send_ussd                {"port":[n],"command":"send","text":"*100#"}
GET  /api/query_ussd_reply?port=..
GET  /api/get_port_info?info_type=imsi,number,reg,signal,...
POST /api/get_cdr
GET  /api/stop_sms?task_id=..
```

- Ports are integers 0-31 (zero-based).
- Default encoding `unicode` (UCS2, 70 chars/segment); long messages auto-concatenated. Fine for Cyrillic.

### Push events (confirmed)

Types: `sms`, `sms_result`, `sms_deliver_status`, `ussd`, `register` (SIM up/down), `missed_call`. Example:

```json
{
  "sn": "da00-0030-1901-2817",
  "sms": [
    {
      "incoming_sms_id": 1,
      "port": 1,
      "number": "6717",
      "smsc": "+7...",
      "timestamp": "2016-07-12 15:46:18",
      "text": "test"
    }
  ]
}
```

## 3. Owner constraint (hard)

**Web UI credentials must not be stored anywhere outside the gateway.**

Consequences:

- **Receive:** unaffected. Push needs no gateway credentials. SMPP deliver_sm is also an option.
- **Send:** HTTP API is excluded. Preferred: **SMPP** (own credentials). Fallback: old-version TCP API.
- USSD (balance checks), `get_port_info`, CDR are HTTP-API-only as far as known -> unavailable under this constraint unless the owner decides otherwise.
- Side benefit of SMPP: rotating the web UI password does not break the integration.

## 4. Key risk to resolve first

The two SIMs serve different purposes, so **the sender SIM must be selectable deterministically**. HTTP API does this explicitly (`"port":[n]`). For SMPP on this firmware it is **unclear**; likely controlled via `SMS Routing` (manual section 4.8.3). Must be tested on the device before committing to SMPP. If SMPP cannot pick the SIM, the owner must decide between relaxing the credential constraint or another approach.

## 5. Security notes

- Every credential on this device is effectively device-wide; no scoped tokens or API keys.
- `Tools -> Access control` can restrict web pages for a non-default user; whether it affects `/api/*` is undocumented.
- Main protection = network isolation: `Security Center -> Access Rules` to allow SMPP (and API, if ever used) only from the bridge host, plus upstream firewall.
- Push receiver must be reachable only from the gateway (internal network), since push is unauthenticated.

## 6. Draft bridge design (discussed, not decided)

- Small service (Rust suggested in discussion: axum for HTTP, `rusmpp` for SMPP; not confirmed by owner).
- Gateway -> Telegram: push (or SMPP deliver_sm) -> Telegram `sendMessage`, tagged with SIM port.
- Telegram -> gateway: bot webhook/commands -> SMPP submit_sm with SIM selection.
- Also forward `missed_call` and `register` up/down push events.
- Reliability:
  - Dedupe push by (`sn`, `incoming_sms_id`).
  - If polling is ever used, keep own cursor on `incoming_sms_id` and query with `flag=all`. Do NOT rely on `flag=unread`: reading marks messages as read, so a failed Telegram delivery loses the SMS.

## 7. Open questions for the plan

1. Gateway firmware version.
2. Which port indices hold each SIM.
3. Does SMPP on this firmware allow selecting the sending SIM? How (SMS Routing, source address, other)?
4. Where is the push URL configured in this firmware, and can push and SMPP run simultaneously?
5. Where will the bridge service run? Network path to the gateway and to the Telegram Bot API (site may be in Russia).

## 8. Planning constraints from the owner

- Do not store web UI credentials outside the gateway.
- Do not add new components/services or rename existing jobs, labels, interfaces or configs without asking the owner first; check what the current setup depends on before changing it.
- Do not disturb the existing voice/SIP configuration. Enabling SMPP requires a device restart, which drops active calls: plan it as a maintenance window.
- When asking the owner to run diagnostics, keep requested output to one terminal screen or have it written to a file.

## 9. Sources

- [UC2000-VE/VF/VG GSM/LTE VoIP Gateway User Manual](https://www.dinstar.com/WEB/files/15278/2018-09-06/UC2000-VE&VF&VG_GSM%20_LTE_VoIP_Gateway_User_Manual.pdf)
- [Dinstar GSM Gateway HTTP API (new-version API)](https://www.dinstar.com/WEB/files/13151/2018-06-05/Dinstar%20GSM%20Gateway%20HTTP%20API-v202011.pdf)
- [Dinstar support tools page](https://www.dinstar.com/tools/)
