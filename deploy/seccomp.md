# The seccomp profile of the container

`deploy/seccomp.json` lists the system calls the daemon may use. Every other call fails with `EPERM`. The plan sections are §R16.2 and todo 38.

## How the list was made

1. The static binary of the production image ran natively under `strace -ff` through the whole scenario of `scripts/container-smoke.sh`: inbound SMS, reply, receipt, reconnect, SIGHUP and SIGTERM, with syslog over TCP and over TLS and with `landlock = "required"`. After it came `healthcheck`, `check-config`, `export`, `import`, `probe smpp`, `probe telegram-tls` and `version`. This gave 60 names on x86_64 (kernel 6.18, 2026-12-30).
2. The calls below were added by hand.
3. Every name is also allowed by Podman's default profile (`/usr/share/containers/seccomp.json`), so this profile only takes away.

## Added by hand

| Calls | Reason |
| --- | --- |
| `rt_sigreturn`, `exit`, `exit_group`, `restart_syscall`, `futex`, `sched_yield`, `nanosleep`, `clock_nanosleep`, `getrandom`, `mmap`, `munmap`, `mprotect`, `madvise`, `brk`, `set_robust_list`, `rseq`, `sigaltstack`, `execve` | the runtime set that todo 38 names; 12 of these 18 were observed by strace too |
| `mremap`, `lseek`, `readv`, `access`, `statx`, `mkdir`, `rename`, `unlink` | the standard library and the store use them on paths the scenario does not take, such as a growing buffer or a new data directory |
| `clock_gettime`, `gettimeofday` | the fallback when the vDSO is not available |
| `sendmsg`, `recvmsg` | socket calls the DNS resolver of a libc may use |
| `tkill`, `tgkill` | the abort after a panic |
| `close_range` | the container runtime may close its files after the profile is active |
| `openat`, `newfstatat`, `ppoll`, `dup3`, `pipe2`, `faccessat`, `unlinkat`, `renameat`, `renameat2`, `mkdirat`, `fchmodat` | aarch64 does not have the older calls that x86_64 uses |

The profile holds 92 names: the 48 that only strace observed and the 44 added here. 12 of the added names, all in the first row, were observed too, so the strace run gave 48 + 12 = 60 names.

## Other processors

The list above belongs to x86_64 and aarch64. `archMap` names five processors, and a container gets the rules of its own only. 32-bit ARM and MIPS have other system calls for the same work, so some rules are only for them (`includes`):

| Calls | Processors | How they were found |
| --- | --- | --- |
| `mmap2` (never executable), `fcntl64`, `ftruncate64`, `clock_gettime64` | ARM, MIPS | seen in the run |
| `futex_time64`, `clock_nanosleep_time64`, `ppoll_time64`, `fstat64`, `stat64`, `fstatat64`, `_llseek`, `send`, `recv`, `sigreturn` | ARM, MIPS | added by hand: the 32-bit forms of calls in the list above |
| `set_tls` | ARM | sets the thread pointer at the start |
| `set_thread_area` | MIPS | the same, seen in the run |
| `ioctl` | MIPS | the three operations above have other numbers there; `RNDGETENTCNT` asks whether the kernel has enough random data |

Podman calls little-endian MIPS `mipsel`; Go and the names of images say `mipsle`. Each rule for it has both: with the wrong name the rule is ignored without a message and the program crashes at its start.

How it was tried on 2027-01-02:

- ARMv7 and little-endian MIPS: a complete virtual machine with its own kernel and Podman ran the scenario of `scripts/container-smoke.sh` over TCP, with this profile and `landlock = "required"`. Without the extra rules the program crashes there.
- aarch64 and big-endian MIPS: the system calls of the same scenario were recorded with QEMU and compared with the profile; none would be refused. No kernel has enforced the profile there.
- No real device of these processors was tried.

## Special rules

- `clone` is allowed only without a `CLONE_NEW*` flag: the mask is `0x7E020080`. The mask now covers `CLONE_NEWTIME` (0x80) too, so the rule rejects every `CLONE_NEW*` flag.
- `clone3` fails with `ENOSYS` (38), because a filter cannot look at its flags. A libc then uses `clone`.
- `socket` opens only TCP and UDP over IPv4 and IPv6, and `socketpair` only a Unix pair, which the runtime uses for signals. Netlink, raw, packet and vsock sockets and new Unix sockets fail.
- `mmap` and `mprotect` never make memory executable, so injected code cannot run. The program is static: no library is mapped.
- `prctl` has six operations: `PR_SET_DUMPABLE` (4), `PR_SET_NAME` (15), `PR_CAPBSET_READ` (23), `PR_CAPBSET_DROP` (24), `PR_SET_NO_NEW_PRIVS` (38) and `PR_CAP_AMBIENT` (47). The program drops its rights with them and names its threads.
- `ioctl` has three: `TCGETS` (0x5401) and `TIOCGWINSZ` (0x5413) ask whether the output is a terminal, `FIONBIO` (0x5421) makes a socket non-blocking.
- `execve` is needed for the start of the container only. Afterwards the daemon starts no program: clippy forbids the process functions in all crates.
- Never add: `ptrace`, `process_vm_*`, `kexec_*`, `*mount*`, `pivot_root`, `bpf`, `perf_event_open`, `keyctl`, `add_key`, `request_key`, `init_module`, `finit_module`, `delete_module`, `userfaultfd`, `unshare`, `setns`, `execveat`.

## How to check a change

`scripts/container-smoke.sh` has to end with `SMOKE PASS`. When a call is missing, the log of the daemon shows `Operation not permitted`. Without `epoll_pwait`, for example, the daemon ends at its start and the script fails; that was tried.

A profile with `SCMP_ACT_LOG` is not used: a rootless user cannot read the audit log, and `strace` gives the same list.
