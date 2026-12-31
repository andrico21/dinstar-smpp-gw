# Decision 0001: device transport (SMPP vs legacy)

Plan §R14 G2 (todo 27). The device probe (`probe smpp`) ran against the
real gateway; this record turns its report into the transport decision,
the resulting config values and the conditional-todo activation.

- Probe report: `docs/decisions/0001-probe-report.json` (redacted; no
  clear phone numbers, `rg '\+?[0-9]{9,}'` clean).
- Run: `probe smpp --config probe-device/config.toml --probe-config
  probe-device/probe-short.toml --out /tmp/probe-report-device.json
  --wait-inbound 10s` on 2026-12-24, gateway `192.168.60.232:2775`.
- Binary: release build of `dinstar-smpp-gw` (HEAD + the probe
  close-tolerance fix; the probe survives a device that closes the
  connection before a response).

## Amendment of 2026-12-30: several SIMs

The first record chose `only-line` because the probe config had one line. That
was wrong: the gateway holds two SIMs and may hold 16. Four more probe runs,
together with the owner, gave these facts:

| Fact | Value |
|---|---|
| Without routing rules | the gateway spread our SMS over both SIMs |
| One rule per SIM (prefix `00000` / `00001`, delete 5, add `+`) | each SMS left from the SIM of its rule, both were delivered |
| A number without `+` | failed every time, also from the web page of the gateway |
| `ESME_ROK` for a `submit_sm` | accepted, **not** delivered: SMS answered with it failed later |
| `Destination Address in Deliver_sm` = `Address of SME` (default) | `destination_addr` empty on both ports, no TLV: the SIM is unknown |
| `Destination Address in Deliver_sm` = `Port` | `destination_addr` is the port, TON 2 NPI 1; four of four SMS right |
| `data_coding` | 0 (one octet per character) and 8 (UCS-2) |
| Long inbound SMS | UDH with 8-bit reference, the parts in any order |
| Receipts | `esm_class` 4, the id of the `submit_sm_resp`, within seconds |

**Selected: SMPP, `inbound_line_resolution = "port"`, one `routing_prefix` per
line, `dest_plus = false`.** The gateway needs the settings of gate G3 in
`docs/device-runbook.md`. The legacy transport (todos 42-43) stays inactive.

Since 2026-12-31 the config has one `[sim.<name>]` block per SIM instead of
`[[lines]]`, `[[telegram.users]]` and `[[telegram.destinations]]`.
`inbound_line_resolution` is now `sim_identity`, `inbound_line_tlv` is
`sim_identity_tlv`. This record keeps the old names.

Open: `SMPP States Config` of the gateway reports a *sent* message as
`DELIVRD` and one *received by peer* as `ACCEPTD`. Until a real receipt shows
the order, `Delivered` may mean only that the network took the SMS.

Where the sections below differ, this amendment counts.

## Facts (from the report)

| Fact | Value | Report field |
|---|---|---|
| Bind attempt | `bind_transceiver`, `interface_version` 0x50 | `bind[0].command`, `bind[0].interface_version_sent` |
| Bind status | 0 (`ESME_ROK`, accepted) | `bind[0].status` |
| `sc_interface_version` | absent (no TLV) | `bind[0].sc_interface_version = null` |
| `system_id` | `DWG` | `bind[0].system_id` |
| TLV support negotiated | no | `bind[0].tlvs_allowed = false` |
| TRX accepted | yes (first attempt) | `bind[0].status` |
| `enquire_link` RTT | 202, 199, 206 ms (3 samples) | `enquire_link_rtt_ms` |
| Inbound PDUs | none (owner sent no SMS in the window) | `inbound[] = []` |
| `destination_addr == line msisdn` | not observed | `observations.dest_addr_matches_line_msisdn = false` |
| Vendor TLVs (0x1400-0x3FFF) | not observed | `observations.vendor_tlvs_present = false` |
| `data_coding` 0 seen | not observed | `observations.dc0_seen = false` |
| UDH / SAR / payload seen | not observed | `observations.udh_seen`, `sar_seen`, `payload_seen` |
| Receipt correlation | not observed | `observations.receipt_id_matches_submit_id = false` |
| Send tests | 4/4 accepted (`ESME_ROK`) | `sends[].status = 0` |
| `message_id` form | 36-char UUID strings | `sends[].message_id` |
| Destination addressing | 12-octet address, TON 1 NPI 1 | `sends[].destination = "<12, 1/1, …>"` |
| Steering result | not determined (no `SMS Routing` rule yet; G3 pending) | — |

Notes:

- The device accepted `bind_transceiver` 0x50 on the first attempt and
  returned no `sc_interface_version` TLV: per S5 §2.11 the peer is
  treated as v3.4 and the bridge sends no TLVs (the codec's
  `tlvs_allowed` gate).
- The device closed the connection during the inbound wait on earlier
  runs (strace: 4 unsolicited 53-byte PDUs, then FIN); the close-tolerance
  fix records the outcome instead of aborting. The 10 s inbound window of
  this run captured no PDUs, so the inbound fields stay "not observed".
- The four `submit_sm` tests (ucs2-short, gsm7-short, ucs2-long-udh8,
  ucs2-long-payload) were all accepted with `ESME_ROK` and 36-char UUID
  `message_id`s: the device accepts UCS-2, GSM-7, UDH and `message_payload`
  submissions.

## Decision table (§R14 G2)

| Condition | Report says | Selected |
|---|---|---|
| (a) inbound PDUs carry a SIM-identity field (`destination_addr == msisdn` or a vendor TLV) | not observed (no inbound) | no |
| (b) only one line is configured | yes (one `[[lines]]` entry) | **yes** |
| (c) otherwise → Legacy | — | no |
| TRX accepted? | yes (first attempt) | todo 44 inactive |

**Selected outcome: SMPP**, `inbound_line_resolution = "only-line"` (replaced
by `"port"`, see the amendment).

## Resulting config values

| Key | Value | Source |
|---|---|---|
| `interface_version` | `auto` | bind 0x50 accepted; `auto` negotiates 5.0 → 3.4 and the device answered 0x50 first |
| `bind` | `transceiver` | TRX accepted on the first attempt |
| `inbound_line_resolution` | `port` | amendment of 2026-12-30 |
| `inbound_line_tlv` | unset | not `tlv` |
| `dc0_alphabet` | `gsm7-unpacked` | default; no inbound `data_coding` observed (`dc0_seen = false`) |
| `outbound_gsm7` | `false` | default; GSM-7 outbound needs `dc0_alphabet` probe-confirmed, which it is not |
| `long_message` | `udh8` | default; UDH accepted by the device (`ucs2-long-udh8` send OK) |
| `dest_ton` | `0` | default; steering not determined (G3 pending) |
| `dest_npi` | `1` | default |
| `dest_plus` | `false` | default |
| `routing_prefix` (per line) | `000` and the port in two digits | amendment of 2026-12-30 |

## Conditional todos

| Todo | Condition | Status |
|---|---|---|
| 42 (legacy codec) | decision = Legacy | **inactive** (SMPP) |
| 43 (legacy transport) | decision = Legacy | **inactive** (SMPP) |
| 44 (TX+RX pair) | TRX rejected | **inactive** (TRX accepted) |

Todo 36 (device defaults) is active: every value above is either the
example-config default or the report-observed bind result; the golden
fixtures come from `0001-probe-report.json` structural data.

## Open items (owner gates, not decided here)

- G3 (routing rules): the steering combination (`dest_ton`/`dest_npi`/
  `dest_plus`/prefix-to-add) is undetermined; the probe's send tests used
  the default addressing (12-octet destination, TON 1 NPI 1).
- A second probe run with the owner sending `probe-port-<n>` SMS during
  the inbound wait would fill `inbound[]` (dc0, UDH, SAR, payload,
  receipt correlation) and could change `inbound_line_resolution` from
  `only-line` to `destination-addr` or `tlv`.

## Approval

Approved by owner on 2026-12-24.

## Todo 36

SMPP defaults unchanged: every value of the table above was already the
default. Golden PDUs: `crates/dsgw-smpp-codec/tests/fixtures/dinstar-*.hex`.
The probe saw no inbound PDU (`inbound[]` is empty), so there are no
inbound fixtures from the device; a second probe run (open item above)
would provide them.