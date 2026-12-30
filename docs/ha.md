# High availability

Not built. Today exactly one process works on a data directory: `instance.lock` is held for its whole life, and a second process ends with exit code 5.

What a second machine would need:

- **One active process.** The plan expects one SMPP bind per account on the device (unverified), and Telegram allows only one `getUpdates` reader per bot. So one side is active and one is waiting.
- **An election.** Today the file lock decides. A trait in its place (the plan calls it `LeaderGate`; it does not exist yet) could also ask a Kubernetes Lease or a PostgreSQL advisory lock.
- **The same store.** The store is a local file. Without replication, a takeover loses the SMS that were not delivered yet and the memory of what was sent. That must be solved first: a takeover with an old store could send an SMS twice.

Until then: systemd restarts the process, and the [backup](operations.md#backup-and-restore) covers a lost disk.
