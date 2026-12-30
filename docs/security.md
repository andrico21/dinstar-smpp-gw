# Security

## What is protected against what

| Threat | Protection |
| --- | --- |
| A stranger writes to the bot | only configured users in configured chats are heard; everything else is ignored or refused, and no text is logged |
| A user sends through another owner's SIM | each line has one owner; the check runs before anything is stored |
| Mass or premium SMS through a stolen Telegram account | `allowed_destination_prefixes`, limits per minute, per day and per line |
| A stranger joins the forum | delivery pauses and the bot removes the stranger. Between the joining and the check, a message may already have been posted |
| Private data in logs | texts are never logged; numbers are masked or hashed; tests search the whole log for them |
| A copied disk | the store is encrypted. The keys file is not: keep it apart from the backups |
| A bug in the program | no privileges, Landlock, read-only container, no shell, seccomp |
| A hostile gateway or network peer | strict length limits, fuzzed decoders; a peer that lies about lengths is disconnected |

Not protected: someone with root on the host, the owner of the Telegram account, Telegram itself, and the mobile network.

## Layers

1. **Privileges.** The process refuses UID 0, and GID 0 unless `instance.allow_gid_zero` is set. It drops all capabilities, sets `no_new_privs`, forbids core dumps and then reads its own status to verify all that. Exit code 4 means that this check failed.
2. **Landlock.** Each command may open only the files it needs. `best-effort` continues on a kernel without Landlock; `required` stops unless the rules are fully enforced.
3. **Container.** Read-only, all capabilities dropped, user 65532, no shell, a list of allowed system calls ([deploy/seccomp.md](../deploy/seccomp.md)). The images are pinned by digest and the binary is static.
4. **Supply chain.** `cargo deny`, `cargo audit` and `cargo vet` run in the gate. About 220 crates are exempt in `cargo vet` without a review; that is a starting point, not a proof.

## Encryption

| Where | What | Post-quantum |
| --- | --- | --- |
| Telegram | TLS 1.3 (1.2 only with `min_tls = "1.2"`) | X25519MLKEM768 first, see below |
| Syslog over TLS | the same policy, client certificate possible | the same |
| Store | XChaCha20-Poly1305 with 256-bit keys, bound to table and row | symmetric 256-bit keys are not broken by known quantum attacks |
| Backup | `age` with an `age1pq` key (ML-KEM-768 and X25519) | yes |
| **SMPP to the gateway** | **none: plain TCP** | no |

Certificates are always checked. There is no switch to turn that off.

`pq_mode` is `prefer`, `require` or `off`. With `prefer`, the Telegram client uses the classical key exchange for `pq_fallback_cooldown` after three connections in a row were reset during the handshake. An attacker on the path can force this by resetting connections. `pq_mode = "require"` never falls back; then a network that cannot handle the larger handshake stops the delivery.

## The network of the gateway

The device has no documented TLS for SMPP. The SMPP password and all SMS cross the network in clear text.

- Put the gateway and the daemon into a network of their own, or connect them through a tunnel such as WireGuard.
- Allow the SMPP port on the gateway for the address of the daemon only (gate G4 in the [runbook](device-runbook.md)).
- Do not use the SMPP password anywhere else.

## Rules of the owner

- The program never calls the web interface or the HTTP API of the gateway. Configuration keys that look like it are refused.
- Changes on the gateway are made by hand, with the runbook.
- The health port is published on `127.0.0.1` only. The metrics contain no numbers and no user ids, but they do show how much traffic there is.
