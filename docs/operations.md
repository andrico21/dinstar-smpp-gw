# Operations

The commands assume the setup of [deploy/quadlet/README.md](../deploy/quadlet/README.md): rootless Podman, the unit `dinstar-smpp-gw`, the volume `dinstar-smpp-gw-data`.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | ended as asked |
| 1 | an error while running, for example Telegram could not be reached at the start |
| 2 | the configuration is invalid, or a command cannot do what was asked |
| 3 | a secret or the storage key is missing, wrong or open for others |
| 4 | the process has rights it must not have |
| 5 | another process uses the data directory |
| 64 | wrong command line |

## Secrets

| Podman secret | Content |
| --- | --- |
| `dsgw_telegram_bot_token` | the token of the bot |
| `dsgw_smpp_password` | the SMPP password, at most 8 ASCII characters |
| `dsgw_storage_keys` | the key of the store |

To change the token or the password: `podman secret rm <name>`, `podman secret create <name> <file>`, then restart the unit. The storage key cannot be changed like this, see [below](#changing-the-storage-key). A daemon with the wrong storage key ends with exit code 3 and changes nothing.

## Backup and restore

Backups are encrypted for the public keys in `crypto.export_recipients`. Only the private key opens them. To set this up once:

1. Create the pair. It needs `age` 1.3 or newer; many distributions have an older one, so take it from a container. Best do it on another machine, because whoever has the private key can read every backup:

   ```sh
   umask 077
   podman run --rm docker.io/library/alpine:3.25 \
     sh -c 'apk add -q --no-cache age && age-keygen -pq' > backup.key
   ```

2. Put the public key into `config.toml`. It is the long line after `# public key:` and has almost 2000 characters, all of them needed:

   ```sh
   key="$(sed -n 's/^# public key: //p' backup.key)"
   sed -i "s|^export_recipients = .*|export_recipients = [\"$key\"]|" ~/.config/dinstar-smpp-gw/config.toml
   ```

3. Keep `backup.key` in a safe place outside the gateway, for example in a password manager, and delete it here. Without it no backup can be read.

`check-config` and the start warn when a key is not valid. A backup does not need the storage key: the restored store is encrypted with the storage key of its new place.

A backup needs the data directory for itself, so the daemon stops for a moment:

```sh
systemctl --user stop dinstar-smpp-gw
IMAGE=ghcr.io/andrico21/dinstar-smpp-gw:0.1.0   # the image of the unit

dsgw() {
  local volume=$1 key=$2; shift 2
  podman run --rm --network none --read-only --cap-drop=all \
    --security-opt=no-new-privileges \
    --security-opt seccomp="$HOME/.config/dinstar-smpp-gw/seccomp.json" \
    -v "$volume:/var/lib/dinstar-smpp-gw:Z" \
    -v "$HOME/.config/dinstar-smpp-gw:/etc/dinstar-smpp-gw:ro,Z" \
    --secret dsgw_telegram_bot_token,target=/run/secrets/dsgw_telegram_bot_token,uid=65532,gid=65532,mode=0400 \
    --secret dsgw_smpp_password,target=/run/secrets/dsgw_smpp_password,uid=65532,gid=65532,mode=0400 \
    --secret "$key,target=/run/secrets/dsgw_storage_keys,uid=65532,gid=65532,mode=0400" \
    "$@"
}

name="backup-$(date +%F).age"
dsgw dinstar-smpp-gw-data dsgw_storage_keys "$IMAGE" export --out "/var/lib/dinstar-smpp-gw/$name"
podman unshare cat "$(podman volume inspect dinstar-smpp-gw-data --format '{{.Mountpoint}}')/$name" > "$name"
podman unshare rm "$(podman volume inspect dinstar-smpp-gw-data --format '{{.Mountpoint}}')/$name"
systemctl --user start dinstar-smpp-gw
```

A restore works only into an empty data directory:

```sh
podman secret create dsgw_backup_key backup.key
chmod 0644 "$name"   # it is encrypted; the user in the container has to read it
dsgw dinstar-smpp-gw-new dsgw_storage_keys \
  -v "$PWD/$name:/backup.age:ro,Z" \
  --secret dsgw_backup_key,target=/run/secrets/backup_key,uid=65532,gid=65532,mode=0400 \
  "$IMAGE" import --input /backup.age --private-key-file /run/secrets/backup_key
podman secret rm dsgw_backup_key
```

Then set `VolumeName=dinstar-smpp-gw-new` in `dinstar-smpp-gw-data.volume`, run `systemctl --user daemon-reload` and start the unit.

**A restored store is older than the world.** SMS that were waiting to be sent are not sent: you get "Outcome unknown" with a Retry button. A `/sms` that Telegram still offers can be handled a second time if it was handled after the backup. Look at what was sent since the backup before you press Retry.

## Reading the saved texts

`history` shows the texts that `[sim.<name>.history]` keeps, one SMS in a line, with the time in UTC. It writes them to the screen and never to the log.

From a backup, on any machine, with the private key of the pair above. No configuration is needed and the daemon keeps running:

```sh
dinstar-smpp-gw history --input backup.age --private-key-file backup.key
```

From the stored data, with the storage key. The daemon has the store for itself, so it stops for a moment; `dsgw` is the function from [Backup and restore](#backup-and-restore):

```sh
systemctl --user stop dinstar-smpp-gw
dsgw dinstar-smpp-gw-data dsgw_storage_keys "$IMAGE" history --sim port-0
systemctl --user start dinstar-smpp-gw
```

| Option | Meaning |
| --- | --- |
| `--sim port-0` | only this SIM |
| `--number +7999` | only this other side: `+` and the start of a number, or the whole sender such as `900` or `MyBank` |
| `--since 2026-12-01` | from this day on |
| `--until 2026-12-31` | up to and with this day |

Control characters in a text are shown as escapes such as `\n`: a stranger wrote it.

## Changing the storage key

1. Make a backup as above.
2. Create a second secret with a new key: `printf '1 %s\n' "$(head -c 32 /dev/urandom | base64)"`.
3. Restore into a new volume, with the name of the new secret instead of `dsgw_storage_keys`.
4. Set the new volume and the new secret in the unit files, then start the daemon.
5. Delete the old volume when everything works.

Putting a new key in front of the old one in the same file is not enough: the program refuses to start with exit code 3.

## Logs

The daemon writes one line per event to its standard output; `journalctl --user -u dinstar-smpp-gw` shows them. Texts never appear. Numbers are masked, or hashed with `pii = "hashed"`.

The target `dsgw_core::audit` records each attempt to send, each refusal and each result. A filter that hides it leads to a warning at the start.

Syslog can be switched on in addition. When the server is away, up to 4096 lines wait; after that, lines are dropped and counted. **Known weakness:** a wrong certificate of the syslog server is logged only at the level `debug`. Watch `dsgw_syslog_dropped_total`, or look for the first lines on the server after the setup.

## Health and metrics

| Address | Answer |
| --- | --- |
| `/healthz` | 200 while the process works |
| `/readyz` | 200 when the store is open and Telegram answered within two minutes, otherwise 503. The connection to the gateway is not part of it |
| `/metrics` | Prometheus text format |

Suggested alerts:

| Condition | Meaning |
| --- | --- |
| `dsgw_smpp_session_state` is not 3 for 5 minutes | no connection to the gateway: no SMS in either direction |
| `dsgw_destination_paused` is 1 | a chat is paused: unexpected members, missing rights of the bot, or the bot is blocked. SMS wait |
| `dsgw_inbound_backlog_full_total` grows | too many SMS wait for Telegram; the gateway is asked to keep new ones |
| `dsgw_tls_pq_fallback_total` grows | connections to Telegram were reset; the classical key exchange is used for a while |
| `dsgw_store_errors_total` grows | the disk or the store has a problem |
| `dsgw_syslog_dropped_total` grows | log lines are lost on the way to the syslog server |

`dsgw_smpp_session_state`: 0 disconnected, 1 connecting, 2 binding, 3 bound, 4 unbinding.

## Known trade-offs

- **The same SMS twice within 10 minutes is shown once.** The gateway may repeat an SMS whose confirmation was lost, and such a copy looks exactly like a second SMS with the same text from the same sender. `limits.dedup_ttl` sets the time.
- **A Telegram message can appear twice** after a crash at the wrong moment. The program prefers that to a lost SMS.
- **An outgoing SMS is never repeated by itself.** If the connection breaks before the gateway answers, you decide with the Retry button.
- **A reload needs the folder.** Many editors replace a file when they save it. The container therefore mounts the folder of `config.toml`. With only the file mounted, or with the file directly in `/`, the daemon keeps the old settings; then restart.
- **Telegram is needed at the start.** Without it the daemon ends, and systemd tries again every 10 seconds. SMS wait on the gateway in the meantime (unverified how many it keeps, and for how long).

## On a router

The image exists for five processors: `linux/amd64`, `linux/arm64`, `linux/arm/v7`, `linux/mipsle` and `linux/mips`. Podman and Docker take the right one by themselves. The router needs one of the two, and a kernel with seccomp. The Quadlet unit needs systemd; most routers do not have it, so start the container there with a command:

```sh
podman run --detach --name dinstar-smpp-gw --restart on-failure \
  --user 65532:65532 --read-only --cap-drop=all \
  --security-opt no-new-privileges \
  --security-opt seccomp=/mnt/usb/dinstar-smpp-gw/seccomp.json \
  --volume dinstar-smpp-gw-data:/var/lib/dinstar-smpp-gw \
  --volume /mnt/usb/dinstar-smpp-gw/config:/etc/dinstar-smpp-gw:ro \
  --secret dsgw_telegram_bot_token,target=/run/secrets/dsgw_telegram_bot_token,uid=65532,gid=65532,mode=0400 \
  --secret dsgw_smpp_password,target=/run/secrets/dsgw_smpp_password,uid=65532,gid=65532,mode=0400 \
  --secret dsgw_storage_keys,target=/run/secrets/dsgw_storage_keys,uid=65532,gid=65532,mode=0400 \
  --publish 127.0.0.1:9464:9464 --memory=256m --pids-limit=128 \
  ghcr.io/andrico21/dinstar-smpp-gw:0.1.0
```

- Secrets and configuration are made as in [deploy/quadlet/README.md](../deploy/quadlet/README.md).
- The `--secret` flags are Podman's. Docker's `run` has no `--secret`: on Docker, mount the three secret files with `--volume` instead.
- The data is written with every SMS. Keep the storage of the containers on a USB drive or a disk, not on the flash memory of the router.
- `landlock` needs Linux 5.13 or newer. With `best-effort` the program also runs on an older kernel and logs a warning.
- A router has no clock battery. Let it set its time before the container starts, otherwise Telegram's certificate counts as not yet valid.
- [deploy/seccomp.md](../deploy/seccomp.md) says what was tried on which processor. No real router was tried.
- Until the first release, build the image on a PC: `scripts/build-target.sh` and `deploy/Containerfile.prebuilt`, whose first lines show the commands. `podman save` and `podman load` carry it to the router.

## Without a container

Each release has one archive for each Linux target. `scripts/build-target.sh <target>` builds the same archive from the repository into `dist/`; it needs rootless Podman on an x86_64 host.

| Target | For | Tried |
| --- | --- | --- |
| `x86_64-unknown-linux-musl` | any Linux on a PC or server | yes |
| `x86_64-unknown-linux-gnu` | the same, with glibc 2.36 or newer | yes |
| `aarch64-unknown-linux-musl` | 64-bit ARM: newer routers, Raspberry Pi | emulator |
| `armv7-unknown-linux-musleabihf` | 32-bit ARM | emulator |
| `armv7-unknown-linux-gnueabihf` | 32-bit ARM, with glibc 2.36 or newer | emulator |
| `mipsel-unknown-linux-musl` | many home routers, for example MT7621 | emulator |
| `mips-unknown-linux-musl` | older Atheros routers | emulator |

"Emulator" means: `scripts/container-smoke.sh` passed with QEMU on a PC, without seccomp and without the check for a single thread, because QEMU adds a thread. No such device was tried.

- The program refuses to run as root. Give it a user of its own, and a data folder that belongs to this user, mode 0700.
- The paths in `config.toml` are the ones of the container. Set `data_dir` and the three secret files to paths of the device, and `health.listen` to `127.0.0.1:9464`.
- The seccomp profile belongs to the container. Without it only Landlock protects the files, and it needs Linux 5.13 or newer. The start logs whether it works.
- The data folder is written with every SMS. Put it on a USB drive or a disk, not on the flash memory of a router.
- macOS and Windows are not supported: the protection of the process uses functions that only Linux has.

## Settings of the GitHub repository

Made by hand, by the owner:

- secret scanning and push protection: on;
- protection of the branch `main`: changes only through pull requests, the check `gate` required. A pull request that changes only Markdown files does not start `gate`, so GitHub would wait for it for ever: merge such a change as an administrator, or do not make the check required;
- the secret `RUST_GUIDELINES_TOKEN`: a fine-grained token that can only read the private repository with the guidelines. The checks of Dependabot need it a second time, under "Dependabot secrets".
