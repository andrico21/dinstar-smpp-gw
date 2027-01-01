# Configuration

The program reads one TOML file, by default `/etc/dinstar-smpp-gw/config.toml`. Start from `deploy/config.example.toml` and check your version:

```sh
dinstar-smpp-gw check-config --config config.toml
```

The answer ends with two lists: what to enter on the pages of the gateway, and which Telegram user gets the SMS of which SIM.

Exit code 0 means valid, 2 invalid, 3 a problem with a secret file. With `--out <file>`, the whole result goes to a file.

- **Every key is required** unless the table says "optional". An unknown key is an error.
- **Secrets** are never in this file. A key marked "secret" names a file. It must be a regular file that is not readable or writable for everyone.
- **Durations** are texts such as `"30s"`, `"10m"`, `"48h"`, `"7d"`.
- **Environment.** `DSGW__<SECTION>__<KEY>` overrides a single value, for example `DSGW__GATEWAY__PORT=2776`.
- **Reload.** SIGHUP reads the file again, also when an editor has replaced it. Only keys marked "yes" change then. For the others the log says "restart required", and the old value stays. A new or removed SIM needs a restart too. A file with an error changes nothing.

The column "Example" shows the value in `deploy/config.example.toml`. The test `every_setting_is_documented` compares this page with that file.

## `[instance]`

| Key | Type or values | Example | Reload | Rules and meaning |
| --- | --- | --- | --- | --- |
| `data_dir` | path | `"/var/lib/dinstar-smpp-gw"` | no | not empty; created with mode 0700 when missing. Holds the store and the lock |
| `worker_threads` | number | `2` | no | at least 1 |
| `landlock` | `off`, `best-effort`, `required` | `"best-effort"` | no | `required` stops when the kernel cannot enforce all rules |

## `[logging]`

| Key | Type or values | Example | Reload | Rules and meaning |
| --- | --- | --- | --- | --- |
| `format` | `json`, `text` | `"json"` | no |  |
| `filter` | text | `"info"` | yes | not empty; syntax of `tracing` filters. The environment variable `RUST_LOG` wins at the start |
| `pii` | `masked`, `hashed` | `"masked"` | yes | how phone numbers appear: `+7********12` or a short hash |

## `[logging.syslog]`

| Key | Type or values | Example | Reload | Rules and meaning |
| --- | --- | --- | --- | --- |
| `enabled` | true/false | `false` | no | the section `[logging.syslog]` may be missing |
| `transport` | `udp`, `tcp`, `tls` | `"tls"` | no | `tls` needs `[logging.syslog.tls]` |
| `address` | host:port | `"logs.example.net:6514"` | no | not empty |
| `facility` | text | `"daemon"` | no | a syslog facility in lower case, for example `daemon`, `user`, `auth` |
| `max_message_len` | number | `2048` | no | at least 1; longer messages are cut with `udp` |
| `hostname` | text | `"bridge-1"` | no | optional; default: the name in `/etc/hostname` |

## `[logging.syslog.tls]`

| Key | Type or values | Example | Reload | Rules and meaning |
| --- | --- | --- | --- | --- |
| `server_name` | text | `"logs.example.net"` | no | not empty; the name in the certificate of the server |
| `roots` | `webpki`, `file`, `webpki+file` | `"webpki"` | no | which certificate authorities count; the last two need `ca_file` |
| `ca_file` | path | `"/run/secrets/syslog_ca"` | no | optional |
| `client_cert_file` | path | `"/run/secrets/syslog_cert"` | no | optional; only together with `client_key_file` |
| `client_key_file` | path | `"/run/secrets/syslog_key"` | no | optional; only together with `client_cert_file` |
| `min_tls` | `1.2`, `1.3` | `"1.3"` | no |  |
| `pq_mode` | `prefer`, `require`, `off` | `"prefer"` | no | see [security.md](security.md#encryption) |

## `[health]`

| Key | Type or values | Example | Reload | Rules and meaning |
| --- | --- | --- | --- | --- |
| `listen` | address:port | `"0.0.0.0:9464"` | no | port 1024 or higher |

## `[crypto]`

| Key | Type or values | Example | Reload | Rules and meaning |
| --- | --- | --- | --- | --- |
| `storage_keys_file` | path | `"/run/secrets/dsgw_storage_keys"` | no | secret; lines `<number> <base64 of 32 bytes>`, the first one is used for writing |
| `export_recipients` | list of text | `["age1pq..."]` | no | at least one `age1pq...` key; `check-config` and the start warn when a key is not valid, and `export` then writes no backup |

## `[gateway]`

| Key | Type or values | Example | Reload | Rules and meaning |
| --- | --- | --- | --- | --- |
| `transport` | `smpp` | `"smpp"` | no | `legacy` is refused: not built |
| `host` | IP address | `"192.0.2.10"` | no | a name is refused |
| `port` | number | `2775` | no | not 0 |
| `system_id` | text | `"dsgw"` | no | 1 to 15 characters |
| `password_file` | path | `"/run/secrets/dsgw_smpp_password"` | no | secret; at most 8 ASCII characters |
| `system_type` | text | `""` | no | may be empty, at most 15 characters |
| `interface_version` | `auto`, `3.4`, `5.0` | `"auto"` | no | `auto` tries 5.0 first, then 3.4 |
| `bind` | `transceiver` | `"transceiver"` | no | the other modes are refused: not built |
| `window` | number | `1` | no | 1 to 16; how many SMS may wait for an answer at the same time |
| `bind_timeout` | duration | `"15s"` | no | not longer than `response_timeout` |
| `response_timeout` | duration | `"60s"` | no | after this time without an answer, an SMS is "Outcome unknown" |
| `enquire_link_interval` | duration | `"30s"` | no | not longer than `response_timeout` |
| `reconnect_min` | duration | `"2s"` | no | not longer than `reconnect_max` |
| `reconnect_max` | duration | `"120s"` | no |  |
| `throttle_pause` | duration | `"10s"` | no | not longer than `response_timeout` |
| `shutdown_grace` | duration | `"10s"` | no | not longer than `response_timeout` |
| `max_pdu_len` | number | `66560` | no | 1024 to 16777215 |
| `dest_ton` | number | `0` | no | type of number of the recipient; 0 = unknown |
| `dest_npi` | number | `1` | no | numbering plan of the recipient; 1 = ISDN |
| `dest_plus` | true/false | `false` | no | `true` sends `+7999...`, `false` sends `7999...` |
| `source_addr` | text | `""` | no | at most 21 characters; the device is expected to replace it |
| `source_ton` | number | `0` | no |  |
| `source_npi` | number | `0` | no |  |
| `dc0_alphabet` | `gsm7-unpacked`, `gsm7-packed`, `latin1` | `"gsm7-unpacked"` | no | how an SMS with `data_coding` 0 is read |
| `outbound_gsm7` | true/false | `false` | no | `true` sends short alphabets as GSM 7-bit; otherwise everything is UCS-2 |
| `long_message` | `udh8`, `udh16`, `sar`, `payload` | `"udh8"` | no | how a long SMS is split. `sar` and `payload` need a gateway that allows TLVs; ours did not |
| `registered_delivery` | true/false | `true` | no | asks for receipts |
| `sim_identity` | `port`, `imsi`, `only-line`, `destination-addr`, `tlv` | `"port"` | no | how the gateway names the SIM of an inbound SMS; it must say the same as `Destination Address in Deliver_sm` on the page of the gateway. `port`: the port of the SIM, see [G3](device-runbook.md#g3---one-rule-per-sim); an unknown port goes to quarantine. `imsi`: the number of the SIM card, and every line needs `imsi`; **never tried on a real gateway**. After a swap of two SIM cards the inbound SMS follow the card, but the outbound ones still follow `routing_prefix`; so `port` is safer. `only-line` needs exactly one line **and** one SIM in the gateway; `destination-addr` needs `msisdn` on every line; `tlv` needs `sim_identity_tlv` |
| `sim_identity_tlv` | number | `5121` | no | optional; the tag that carries the line |

## `[gateway.tls]`

| Key | Type or values | Example | Reload | Rules and meaning |
| --- | --- | --- | --- | --- |
| `enabled` | true/false | `false` | no | optional section; the Dinstar gateway has no documented TLS |

## `[sim.personal]`

One block for each SIM, with everything about it in one place. `personal` is a
name of your choice: 1 to 32 characters `a-z`, `0-9`, `-`. It is also the name
in `/sms @personal ...` and in the stored data, so do not change it later.

| Key | Type or values | Example | Reload | Rules and meaning |
| --- | --- | --- | --- | --- |
| `port` | number | `0` | no | 0 to 31; unique; the port of the SIM in the gateway |
| `routing_prefix` | digits | `"00000"` | no | 0 to 8 digits; no prefix may be the start of another one; exactly the prefix of the SMS Routing rule for this port, see [G3](device-runbook.md#g3---one-rule-per-sim); not with `dest_plus` |
| `allowlist_to` | list | `["+7"]` | yes | who may get SMS from this SIM: `+` and 0 to 15 digits, the start of the number; `"+"` allows every number, an empty list none |
| `label` | text | `"Personal SIM"` | no | optional; not empty; shown in Telegram; without it the name of the block |
| `msisdn` | phone number | `"+79990000001"` | no | optional; `+` and digits; unique |
| `imsi` | digits | `"001010123456789"` | no | optional; 6 to 15 digits; unique; needed with `sim_identity = "imsi"` |
| `can_send` | true/false | `true` | no | optional; `false` only receives |
| `daily_sms` | number | `200` | yes | optional; at least 1; SMS per day, see [the day of the daily caps](#the-day-of-the-daily-caps) |
| `national_prefix_8_to_plus7` | true/false | `false` | no | optional; reads `8` and ten digits as a Russian number |

## `[sim.personal.telegram]`

| Key | Type or values | Example | Reload | Rules and meaning |
| --- | --- | --- | --- | --- |
| `user` | Telegram user id | `111111111` | no | who gets the SMS of this SIM and may answer |
| `chat` | chat id | `-1001234567890` | no | optional; a group with topics, a negative number; without it the private chat of the user with the bot. Different users never share a chat |
| `default` | true/false | `true` | no | optional; when several SIMs of the user share one chat, exactly one of them needs `true`: `/sms` without a name uses it |
| `extra_members` | list of user ids | `[222222222]` | no | optional; who else may be in the group |

### Several SIMs

```toml
[sim.personal]
port = 0
routing_prefix = "00000"
allowlist_to = ["+7", "+971"]
[sim.personal.telegram]
user = 111111111

[sim.work]
port = 1
routing_prefix = "00001"
allowlist_to = ["+7"]
[sim.work.telegram]
user = 222222222
```

The SMS of port 0 go to the first user and those of port 1 to the second one,
and each of them sends from their own SIM.

## `[sim.personal.history]`

The text of an SMS is deleted after the delivery. This optional block keeps the
texts of one SIM, encrypted; a SIM without it keeps none.

| Key | Type or values | Example | Reload | Rules and meaning |
| --- | --- | --- | --- | --- |
| `enabled` | true/false | `true` | yes | `false` saves no new texts; those already saved stay until `keep_days` |
| `keep_days` | number | `90` | yes | 1 to 3650; older texts are deleted |
| `allowlist` | list | `["+7999"]` | yes | optional; save only these; without it or with an empty list everybody |
| `denylist` | list | `["+79990000002", "900", "MyBank"]` | yes | optional; never save these, even when `allowlist` names them |

An entry with `+` is the start of a phone number, as in `allowlist_to`. Every
other entry is the whole sender, a service number or a name; upper and lower
case are the same. A new entry in `denylist` does not delete what is already
saved. **Without the whole block, or after a new name for the SIM, the saved
texts are deleted within 15 minutes.**

## `[telegram]`

| Key | Type or values | Example | Reload | Rules and meaning |
| --- | --- | --- | --- | --- |
| `bot_token_file` | path | `"/run/secrets/dsgw_telegram_bot_token"` | no | secret |
| `api_base_url` | URL | `"https://api.telegram.org"` | no | `https`; `http` only for the own machine |
| `proxy_url_file` | path | `"/run/secrets/dsgw_telegram_proxy"` | no | optional; secret; `http`, `https`, `socks5` or `socks5h` |
| `poll_timeout` | duration | `"50s"` | no | not longer than `pq_fallback_cooldown` |
| `display_time_zone` | text | `"UTC"` | no | not empty, for example `UTC` or `Europe/Berlin` |
| `pq_mode` | `prefer`, `require`, `off` | `"prefer"` | no | see [security.md](security.md#encryption) |
| `pq_fallback_cooldown` | duration | `"1h"` | no |  |
| `min_tls` | `1.2`, `1.3` | `"1.3"` | no |  |

## `[limits]`

| Key | Type or values | Example | Reload | Rules and meaning |
| --- | --- | --- | --- | --- |
| `max_segments` | number | `6` | no | 1 to 255; parts of one outgoing SMS |
| `inbound_backlog_max` | number | `10000` | no | at least 1; above it, the gateway is asked to try again later |
| `outbound_pending_ttl` | duration | `"30m"` | no | not longer than `dlr_wait` |
| `dlr_wait` | duration | `"48h"` | no | how long a final receipt is awaited |
| `reassembly_timeout` | duration | `"10m"` | no | not longer than `dedup_ttl` |
| `dedup_ttl` | duration | `"10m"` | no | the same SMS within this time is shown once |
| `sms_per_minute` | number | `5` | yes | at least 1; for each Telegram user |
| `sms_per_day` | number | `50` | yes | at least 1; for each Telegram user, from all of their SIMs together, see [the day of the daily caps](#the-day-of-the-daily-caps) |
| `daily_cap_time_zone` | text | `"UTC"` | no | an IANA name such as `Europe/Moscow`; `UTC` when missing |

### The day of the daily caps

`daily_sms` and `sms_per_day` start again at midnight in
`daily_cap_time_zone`. The setting changes nothing else: logs and stored times
stay in UTC, and the times in Telegram follow `display_time_zone`. The time
zone rules are part of the program, so a new rule needs a new version.

- **Days with a clock change** are one day, with 23 or 25 hours.
- **After a change of the time zone** the running day goes on until the first
  midnight in the new time zone at or after its old end. This one day is up to
  25 hours longer, and what was sent before still counts. The caps never start
  again early.
- **When the clock was wrong** and is set back, the counters stay as well.
  They start again at the latest three days later.
- **A backup** contains the running day and its counters.

## `[retention]`

| Key | Type or values | Example | Reload | Rules and meaning |
| --- | --- | --- | --- | --- |
| `metadata_ttl` | duration | `"7d"` | yes | not longer than `conversation_ttl` |
| `unknown_body_ttl` | duration | `"7d"` | yes | not longer than `metadata_ttl`; how long the text of an "Outcome unknown" stays for a Retry |
| `conversation_ttl` | duration | `"30d"` | yes | after the last message |
| `quarantine_ttl` | duration | `"7d"` | yes | not longer than `conversation_ttl` |
