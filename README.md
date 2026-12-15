# dinstar-smpp-gw

A hardened bridge between a Dinstar UC2000-VE-4G gateway and Telegram: SMS received on
the gateway's SIM lines are delivered to per-user Telegram chats, and replies or
`/sms` commands are sent back out through the conversation's SIM line, at most once.
See `docs/` for the architecture, configuration, operations, security and device
runbook.

Licence: MIT OR Apache-2.0.
