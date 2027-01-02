# dinstar-smpp-gw

A hardened bridge between a Dinstar UC2000-VE-4G gateway and Telegram. SMS that arrive on the SIM lines of the gateway go to the Telegram chat of the line's owner. Replies and `/sms` commands go back out through the SIM line of the conversation, at most once.

**State.** Everything here is tested against fakes of the gateway and of the Bot API, also as the real container (`scripts/container-smoke.sh`). Since January 1, 2027 it also runs with one real gateway, two SIMs and a real bot, see [decision 0001](docs/decisions/0001-device-transport.md) for the device. Long-term experience is still missing.

## What it does

- Inbound: an SMS is stored, encrypted, before it is confirmed to the gateway. It is then delivered to Telegram, and again after a crash if needed.
- Outbound: every SMS is written down before it is sent. When the outcome is unclear, you are told "Outcome unknown" and get a Retry button; nothing is sent again by itself.
- A new SMS starts with `/sms <number> <text>`. `/sms` alone, as the menu of Telegram sends it, makes the bot ask for both; your reply to that question is sent. In a topic just write: the message goes to the contact of the topic.
- Long SMS in both directions, GSM 7-bit and UCS-2 texts, delivery receipts as reactions on your message.
- One owner per line. Users, chats, allowed number prefixes and rates are fixed in the configuration. A Telegram forum gets one topic per conversation.
- Encrypted backup and restore, metrics, health checks, syslog.

## Security in short

- The process refuses to run as root, drops every capability, and limits its file access with Landlock: `best-effort` continues on a kernel without Landlock, `required` stops unless the rules are fully enforced. The container is read-only, has no shell and may use about 90 system calls.
- Texts, full phone numbers and the bot token never appear in logs or metrics.
- The store is encrypted with XChaCha20-Poly1305, backups with a post-quantum `age` key.
- TLS connections offer the hybrid X25519MLKEM768 key exchange first. **The SMPP connection to the gateway is not encrypted**: keep it in a network of its own.

More in [docs/security.md](docs/security.md).

## Privacy

Telegram stores the messages the bot delivers, and every SMS passes through the Telegram cloud in a form Telegram can read. If that is not acceptable for a line, do not connect that line.

## Quick start

1. Prepare the gateway and probe it: [docs/device-runbook.md](docs/device-runbook.md).
2. Write the configuration: [docs/configuration.md](docs/configuration.md), starting from `deploy/config.example.toml`.
3. Run it with rootless Podman and systemd: [deploy/quadlet/README.md](deploy/quadlet/README.md). Or run the program directly, also on ARM and MIPS: [docs/operations.md](docs/operations.md#without-a-container).

## Secrets

The password of the gateway, the token of the bot and the storage keys belong in files, and the program reads them only from there. This is recommended over environment variables for three reasons: `podman inspect` shows a variable, every child process inherits it, and it ends up in error reports. A file can be limited to one user. The program refuses a secret file that everyone can read or write.

## Documents

| Document | Content |
| --- | --- |
| [docs/architecture.md](docs/architecture.md) | crates, flows, states |
| [docs/configuration.md](docs/configuration.md) | every setting |
| [docs/operations.md](docs/operations.md) | secrets, backup, logs, metrics, known trade-offs |
| [docs/security.md](docs/security.md) | threats, layers of protection, encryption |
| [docs/device-runbook.md](docs/device-runbook.md) | steps on the gateway |
| [docs/future-channels.md](docs/future-channels.md), [docs/ha.md](docs/ha.md) | ideas, nothing of it is built |
| [docs/research/README.md](docs/research/README.md) | the research behind the plan |

## Development

`scripts/install-tools.sh` installs the tools, `scripts/ci-local.sh --ci` runs all checks, `scripts/container-smoke.sh` tests the image.

Licence: MIT OR Apache-2.0.
