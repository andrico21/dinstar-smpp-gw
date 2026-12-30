# Architecture

## Crates

| Crate | Task | Uses (own crates) |
| --- | --- | --- |
| `dsgw-smpp-codec` | SMPP v5.0 PDUs and TLVs, without I/O | - |
| `dsgw-sms` | alphabets, splitting and joining of long SMS, receipt texts, phone numbers | - |
| `dsgw-tls` | the only place that builds a TLS client configuration | - |
| `dsgw-harden` | privileges, Landlock | - |
| `dsgw-observe` | logging, syslog, metrics | `dsgw-tls` |
| `dsgw-store` | the encrypted store, backup and restore | `dsgw-sms` |
| `dsgw-telegram` | the part of the Bot API that is used | `dsgw-tls` |
| `dsgw-smpp` | the SMPP session: bind, window, timers, reconnect | `dsgw-smpp-codec`, `dsgw-tls` |
| `dsgw-core` | rules, routing, the pipelines, the Telegram dialogue | all of the above |
| `dsgw-testkit` | fakes for tests and the bin `dsgw-fakes` | `dsgw-smpp-codec` |
| `xtask` | checks for developers and CI: `cargo xtask lint-policy`; not part of the daemon | none |
| `dinstar-smpp-gw` | the program: command line, start, supervision, health | all |

A test (`crates/dinstar-smpp-gw/tests/architecture.rs`) keeps the dependencies inside this table. `fuzz/` is a workspace of its own.

## Inbound SMS

```text
gateway --deliver_sm--> session --> store (one write) --> deliver_sm_resp
                                      |
                          line -> conversation -> owner -> chat
                                      |
                                 Telegram --> delivered, text deleted
```

1. The SMS is written to the store. Only then is it confirmed. If the write fails, the gateway gets a temporary error and keeps the SMS.
2. A long SMS waits until all parts are there, at most `limits.reassembly_timeout`; then it is delivered with a note about the missing parts.
3. The line decides the owner, the owner and the line decide the chat. An SMS whose line is not clear is set aside and delivered to nobody.
4. After the delivery, the text is deleted in the same write that marks it delivered.

## Outbound SMS

```text
Telegram --update--> rules --> store: Pending --> Submitting --> submit_sm
                                                     |
        Submitted <-- all parts accepted ------------+
        Rejected  <-- the gateway refused a part ----+
        Unknown   <-- no answer, or a crash ---------+
```

The update offset and the new SMS are one write, so an update is never handled twice. `Submitting` is written before the first byte goes out: after a crash such an SMS becomes `Unknown`, never `Pending`.

| State | Meaning | Reaction |
| --- | --- | --- |
| `Pending` | waits for its turn or for a connection | none |
| `Submitting` | parts are being sent, strictly in order | none |
| `Submitted` | the gateway accepted all parts | U+1F44D |
| `Accepted`, `EnRoute`, `ReportUnknown` | intermediate receipts | no change |
| `Delivered` | every part has a receipt "delivered" | U+1F44C |
| `Failed`, `Rejected` | a receipt or the gateway says no | U+1F44E and a reply |
| `Expired` | no connection within `limits.outbound_pending_ttl`, nothing was sent | U+1F44E and a reply |
| `Unknown` | the outcome is not known; only your Retry sends again | U+1F914 and a reply |
| `NoReport` | no final receipt within `limits.dlr_wait` | no change |

When the gateway asks to slow down, the program pauses for `gateway.throttle_pause`. Parts that were accepted are not sent again.

## Receipts

A receipt is stored under its message id before it is confirmed. It may arrive before the answer to the SMS itself; both orders work.

## SMPP session

```text
Disconnected -> Connecting -> Binding -> Bound -> Unbinding -> Disconnected
```

Each error leads back to `Disconnected`, followed by a wait between `gateway.reconnect_min` and `gateway.reconnect_max` that grows and is partly random.

## Start and stop

The order is fixed: refuse root, read the configuration and the secrets, drop privileges, check that they are gone, apply Landlock, start logging, open the store, check the bot and the chats, connect to the gateway. When one part of the program fails, all of it stops and the process ends with an error code; systemd starts it again.
