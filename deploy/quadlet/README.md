# Running the daemon with rootless Podman and systemd

The two unit files here are Quadlet files: Podman 5 turns them into systemd user units. They were checked with Podman 5.7.0.

## Before the first start

1. The image. No image is published before the first release. Until then build it from the repository and set `Image=localhost/dinstar-smpp-gw:0.1.0` in the unit:

   ```sh
   podman build -f deploy/Containerfile \
     --build-arg DSGW_GIT_SHA="$(git rev-parse --short=12 HEAD)" \
     -t localhost/dinstar-smpp-gw:0.1.0 .
   ```

2. The configuration and the seccomp profile:

   ```sh
   mkdir -p ~/.config/dinstar-smpp-gw ~/.config/containers/systemd
   cp deploy/config.example.toml ~/.config/dinstar-smpp-gw/config.toml
   cp deploy/seccomp.json ~/.config/dinstar-smpp-gw/seccomp.json
   chmod 0755 ~/.config/dinstar-smpp-gw
   chmod 0644 ~/.config/dinstar-smpp-gw/config.toml
   ```

   Edit `config.toml`. It holds no secrets. The daemon runs as another user inside the container, so the file has to be readable for everyone, and so has its folder, which the container mounts read-only. The seccomp profile lives there too and the container sees it at `/etc/dinstar-smpp-gw/seccomp.json`; the daemon reads only `config.toml`. The directory `~/.config` keeps other users of the host out. Keep `listen = "0.0.0.0:9464"`: the port is published on `127.0.0.1` of the host only.

3. The secrets. Each one goes into a file that only you can read, and from there into a Podman secret. `read` keeps the password and the token out of the history of your shell:

   ```sh
   umask 077
   printf '1 %s\n' "$(head -c 32 /dev/urandom | base64)" > storage_keys
   read -rsp 'SMPP password: ' value
   printf '%s\n' "$value" > smpp_password
   read -rsp 'Token of the bot: ' value
   printf '%s\n' "$value" > telegram_bot_token
   unset value
   podman secret create dsgw_storage_keys storage_keys
   podman secret create dsgw_smpp_password smpp_password
   podman secret create dsgw_telegram_bot_token telegram_bot_token
   ```

   The SMPP password has at most 8 ASCII characters.

   **Now copy `storage_keys` to a safe place, apart from the backups.** Without it the stored data cannot be read. Only then delete the files:

   ```sh
   rm storage_keys smpp_password telegram_bot_token
   ```

## Install and start

```sh
cp deploy/quadlet/dinstar-smpp-gw.container deploy/quadlet/dinstar-smpp-gw-data.volume \
  ~/.config/containers/systemd/
systemctl --user daemon-reload
systemctl --user start dinstar-smpp-gw
loginctl enable-linger
```

`enable-linger` keeps the daemon running when you are logged out and starts it at boot. The start returns when the health check is good.

## Daily use

| Task | Command |
| --- | --- |
| State | `systemctl --user status dinstar-smpp-gw` |
| Log | `journalctl --user -u dinstar-smpp-gw` |
| Health | `curl http://127.0.0.1:9464/healthz` |
| Load a changed configuration | `systemctl --user reload dinstar-smpp-gw` |
| Stop | `systemctl --user stop dinstar-smpp-gw` |

An editor that replaces `config.toml` with a new file is fine: the container mounts the folder, so the reload finds the new file. Only with a mount of the file alone does the reload keep the old settings; then restart: `systemctl --user restart dinstar-smpp-gw`.

When Telegram cannot be reached at the start, the daemon ends and systemd starts it again every 10 seconds.

## Checking the units

```sh
QUADLET_UNIT_DIRS="$PWD/deploy/quadlet" /usr/libexec/podman/quadlet -dryrun -user
```

It prints the units and ends with exit code 0. Never publish the health port beyond `127.0.0.1`, and never add `--privileged` or `Network=host`.
