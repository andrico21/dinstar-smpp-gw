# Device runbook: Dinstar UC2000-VE-4G owner gates

Plan §R14 (todo 26). The owner acts in the gateway web UI; the executor
prepares, stops and asks. Nothing is automated.

Every gate below has the same shape: **Before** (what to note and what to
have ready), **Steps** (the exact web-UI clicks, with manual page
references), **Expected output** (what the probe prints and where the
report goes), **Revert** (how to undo the change).

Manual references: UC2000-VE/VF/VG GSM/LTE VoIP Gateway User Manual V3.3
(2018-08). Page numbers are the manual's printed page numbers.

- Basic Configuration: manual section 4.7.1, pages 35-37.
- SMS Routing: manual section 4.8.3, page 50.
- Access Rules: manual section 4.6.1, page 34.
- Restart: manual section 4.12.11, page 121 (also `*111#` from a phone,
  section 3.2).

## Building the probe binary without Rust on the gateway host

The probe is a static musl binary; build it in a container and copy it out.
No Rust toolchain is needed on the gateway host.

```sh
# 1. Build the static binary (the Containerfile.draft builder stage).
podman build -f deploy/Containerfile.draft -t dsgw-probe .

# 2. Copy the binary out of the image.
podman create --name dsgw-probe-extract dsgw-probe
podman cp dsgw-probe-extract:/usr/local/bin/dinstar-smpp-gw ./dinstar-smpp-gw
podman rm dsgw-probe-extract

# 3. Run it as a non-root user on a host in the gateway LAN.
./dinstar-smpp-gw probe smpp \
  --config /etc/dinstar-smpp-gw/config.toml \
  --probe-config deploy/probe.example.toml \
  --out /tmp/probe-report.json \
  --wait-inbound 10m

# Or run it as a container with the host network (the gateway is on the LAN).
podman run --rm --network host \
  -v "$PWD/config.toml:/etc/dinstar-smpp-gw/config.toml:ro,Z" \
  -v "$PWD/probe.example.toml:/etc/dinstar-smpp-gw/probe.toml:ro,Z" \
  -v /tmp:/out:Z \
  dsgw-probe \
  probe smpp --config /etc/dinstar-smpp-gw/config.toml \
    --probe-config /etc/dinstar-smpp-gw/probe.toml \
    --out /out/probe-report.json --wait-inbound 10m
```

The report file is JSON, mode `0o600`, and contains **no clear phone
numbers**: every address is replaced by `<len, ton/npi, sha256-8 salted>`
(the salt is per report, so equality inside one report stays visible).

## G1 - Enable SMPP

**Purpose.** The gateway is an SMPP server only (manual pages 36-37:
"Configured SMPP listener port and the user password, and then restart the
equipment"). SMPP, the HTTP API ("New Version") and the legacy TCP API
("Old Version") are **mutually exclusive** radio buttons on this firmware
(finding F2). Enabling SMPP is the owner decision that turns the gateway
into an SMPP server the bridge binds to.

**Before.**

- Maintenance window: the restart drops active calls (owner brief section
  8).
- **Note the current API mode** (the radio button selected today):
  `Disable`, `Old Version`, `New Version` or `SMPP`. This is the value the
  **Revert** below restores.
- Have the bridge host's IP address ready (for G4).
- The SMPP password is at most 8 characters (S5 section 4.7.18).

**Steps.**

1. Log in to the gateway web UI.
2. Open **Mobile Configuration -> Basic Configuration** (manual section
   4.7.1, pages 35-37).
3. In the **Introduction to API** group, select the **SMPP** radio button.
4. Set the **SMPP listener port** (the port the bridge connects to; the
   example config uses `2775`).
5. Set the **SMPP user password** (at most 8 characters).
6. Save the configuration.
7. Restart the device: **Tools -> Restart** (manual section 4.12.11, page
   121), or dial `*111#` from a phone (section 3.2).

**Expected output.**

After the restart, run the probe. The example file sends nothing: its
`send_tests` are switched off until G3.

```sh
./dinstar-smpp-gw probe smpp \
  --config /etc/dinstar-smpp-gw/config.toml \
  --probe-config deploy/probe.example.toml \
  --out /tmp/probe-report.json \
  --wait-inbound 10m
```

The probe binds (`bind_transceiver` 0x50, then 0x34), sends three
`enquire_link`s, waits for the owner to send an SMS with text
`probe-port-<n>` to each SIM port, then unbinds. The stdout summary is at
most 24 lines:

```
probe smpp
bind attempts: 2
  bind_transceiver v0x50 status 0x0000000d sc_iv None tlvs false
  bind_transceiver v0x34 status 0x00000000 sc_iv Some(0x34) tlvs true
enquire_link RTT: 3 sample(s)
inbound PDUs: 2
sends: 0
receipts: 0
observations: tlvs=true dest_match=true vendor=false dc0=true udh=false sar=false payload=false receipt_match=false
```

The report file (`/tmp/probe-report.json`) contains `bind[]`,
`enquire_link_rtt_ms[]`, `inbound[]`, `sends[]`, `receipts[]` and
`observations`, with no clear phone numbers. When something fails, `error`
or `wait_error` names the reason. An existing report is never overwritten:
delete it or choose another name before you run the probe again.

**Revert.**

Re-select the API mode noted in **Before** (`Disable`, `Old Version`,
`New Version` or `SMPP`), save, and restart the device. The gateway
returns to the mode it had before G1.

## G2 - Transport decision

**Purpose.** From the probe report, decide the device transport: SMPP or
the legacy TCP API (finding F4: nothing in the manual says how the
receiving port is signalled over SMPP).

**Before.**

- The G1 probe report (`/tmp/probe-report.json`) exists and parses.
- The owner has read the decision table below.

**Steps.**

The executor writes `docs/decisions/0001-device-transport.md` from the
report. The decision table (plan §R14 G2):

| Condition | Transport | `inbound_line_resolution` | Conditional todos |
|---|---|---|---|
| (a) inbound PDUs carry a field that distinguishes the SIM (`destination_addr == msisdn` or a vendor TLV) | **SMPP** | that method | 42-43 skipped |
| (b) only one line is configured | **SMPP** | `only-line` | 42-43 skipped |
| (c) otherwise | **Legacy** | - | 42-43 become active; the owner decides G1' |

TRX accepted? If not, todo 44 becomes active.

The owner confirms the decision record (approval recorded in the file).

**Expected output.**

`docs/decisions/0001-device-transport.md` exists with the facts table, the
decision table and the resulting config values;
`docs/decisions/0001-probe-report.json` is the redacted report.

**Revert.**

The decision record is a document: revert by editing it (or by re-running
the probe after a gateway change and rewriting the record).

## G3 - Routing rules

**Purpose.** Per SIM line, one `SMS Routing` rule steers the probe's
`submit_sm` to the right SIM port (manual section 4.8.3, page 50; finding
F3). Only for SMPP with more than one line.

**Before.**

- G1 done (SMPP enabled).
- The per-line routing prefixes decided (the bridge prepends them to
  `destination_addr`).
- **Note the current routing rules** (the existing `SMS Routing` entries).

**Steps.**

1. Open **Mobile Configuration -> SMS Routing** (manual section 4.8.3,
   page 50).
2. Click **Add**.
3. Set **Source** = `SMPP`.
4. Set **Destination Number** = the line's routing prefix (digits).
5. Set **Destination Port** = `port-<n>` (the SIM port for that line).
6. Set **Digits to be Deleted** = the length of the prefix.
7. Set **Prefix to Add** = `""` or `"+"` (the owner's choice; the probe
   records which combination delivered).
8. Save.

Then run the probe **with send tests**. Copy `deploy/probe.example.toml` to
`probe-send.toml`, remove the `#` before `send_tests` and
`[[test_destinations]]` with its two keys, and enter **your own** number:
the probe sends real SMS to it. The default list is two short tests, one
SMS each; the §R14 budget is at most 4 SMS per line, so adding a long
test (two requests for UDH8, one for the payload TLV) still fits.

```sh
./dinstar-smpp-gw probe smpp \
  --config /etc/dinstar-smpp-gw/config.toml \
  --probe-config probe-send.toml \
  --out /tmp/probe-report-send.json \
  --wait-inbound 10m
```

**Expected output.**

The report's `sends[]` shows every part with the number form and the
TON/NPI that were really sent, its `status` and the `message_id`;
`receipts[]` shows the delivery receipts. The number form follows
`gateway.dest_ton`, `dest_npi`, `dest_plus` and the `routing_prefix` of the
line. To try another combination, change the config and run the probe again
with a new `--out` file. A combination works when the SMS arrives on the
phone and its receipt says `Delivered`.

**Revert.**

Remove the added `SMS Routing` rule(s) (or restore the noted existing
rules), save.

## G4 - Access rule

**Purpose.** Allow the SMPP port only from the bridge host's IP
(manual section 4.6.1, page 34; owner brief section 5: "Main protection =
network isolation").

**Before.**

- The bridge host's IP address.
- **Note the current Access Rules** (the existing entries).

**Steps.**

1. Open **Security Center -> Access Rules** (manual section 4.6.1, page
   34).
2. Click **Add**.
3. Set the rule to accept the SMPP port from the bridge host's IP.
4. Save.

**Expected output.**

The gateway accepts SMPP connections only from the bridge host. The probe
(G1) still binds and works.

**Revert.**

Remove the added Access Rule (or restore the noted existing rules), save.

## G1' - Switch API mode to Old Version (legacy)

**Purpose.** The fallback when decision 0001 is **Legacy** (finding F6:
the gateway connects out to the bridge as a TCP client). G1' turns SMPP
off entirely (Metis B1).

**Before.**

- Decision 0001 = Legacy (G2).
- Maintenance window: the restart drops active calls.
- **Note the current API mode** (the radio button selected today).

**Steps.**

1. Open **Mobile Configuration -> Basic Configuration** (manual section
   4.7.1, pages 35-37).
2. In the **Introduction to API** group, select the **Old Version** radio
   button.
3. Set the **API Server Address** and **API Server Port** (the bridge
   host's address and the legacy listen port).
4. Set the **API User ID** and **API User Password** (separate
   credentials, not the web UI ones).
5. Save the configuration.
6. Restart the device: **Tools -> Restart** (manual section 4.12.11, page
   121), or dial `*111#` from a phone.

**Expected output.**

The gateway connects out to the bridge's legacy listener and sends
`API User ID` + `API User Password`. The legacy transport (todo 42-43)
takes over from SMPP.

**Revert.**

Re-select the API mode noted in **Before** (usually `SMPP` after G1),
save, and restart the device.