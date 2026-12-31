//! Integration test: the `history` subcommand shows the saved texts.
//!
//! Part of [dinstar-smpp-gw](https://github.com/andrico21/dinstar-smpp-gw).

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    extern crate alloc;

    use alloc::sync::Arc;
    use core::error::Error;
    use std::{
        ffi::OsString,
        fs,
        os::unix::fs::PermissionsExt as _,
        path::{Path, PathBuf},
        process::ExitCode,
        sync::PoisonError,
    };

    use age::{pq::Identity, secrecy::ExposeSecret as _};
    use dinstar_smpp_gw::{TestEnv, cli_main};
    use dsgw_store::{
        Command, HistoryDirection, HistoryPolicy, HistoryRecord, KeyRing, SCHEMA_VERSION, Store,
        export_to,
    };
    use jiff::Timestamp;
    use tempfile::TempDir;
    use uuid::Uuid;

    /// The status of a normal user.
    const STATUS: &str = "\
Name:\tdinstar-smpp-gw
Uid:\t1000\t1000\t1000\t1000
Gid:\t1000\t1000\t1000\t1000
Threads:\t1
CapInh:\t0000000000000000
CapPrm:\t0000000000000000
CapEff:\t0000000000000000
CapBnd:\t000001ffffffffff
CapAmb:\t0000000000000000
NoNewPrivs:\t1
";

    /// The storage key line of these tests.
    const STORAGE_KEYS: &str = "1 qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqo=";

    /// The two texts as the command prints them.
    const FIRST: &str = "2026-12-30T23:59:59Z port-0 from +79990000001: one\\n\\u{1b}[2Jtwo\n";
    /// The second one.
    const SECOND: &str = "2026-12-31T00:00:00Z port-1 to MyBank: three\n";

    /// The history table definition (the facade does not export it).
    const HISTORY_TABLE: redb::TableDefinition<'_, Uuid, &[u8]> =
        redb::TableDefinition::new("history");

    /// Runs the command and returns its exit code, stdout and stderr.
    fn run(args: &[&str]) -> (ExitCode, String, String) {
        let env = TestEnv::new(STATUS);
        let code = cli_main(
            ["dinstar-smpp-gw", "history"]
                .iter()
                .chain(args)
                .map(OsString::from),
            &env,
        );
        (
            code,
            String::from_utf8_lossy(&env.stdout_bytes()).into_owned(),
            String::from_utf8_lossy(&env.stderr_bytes()).into_owned(),
        )
    }

    /// Writes the example config with its secrets and an existing data dir.
    fn config_in(folder: &Path) -> Result<PathBuf, Box<dyn Error>> {
        let example = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../deploy/config.example.toml"
        );
        let mut text = fs::read_to_string(example)?;
        for (name, content) in [
            ("dsgw_smpp_password", "secret"),
            ("dsgw_telegram_bot_token", "42:test-token"),
            ("dsgw_storage_keys", STORAGE_KEYS),
        ] {
            let file = folder.join(name);
            fs::write(&file, content)?;
            fs::set_permissions(&file, fs::Permissions::from_mode(0o600))?;
            text = text.replace(&format!("/run/secrets/{name}"), &file.display().to_string());
        }
        let data = folder.join("data");
        fs::create_dir_all(&data)?;
        text = text.replace("/var/lib/dinstar-smpp-gw", &data.display().to_string());
        let config = folder.join("config.toml");
        fs::write(&config, text)?;
        Ok(config)
    }

    /// Saves the two texts and makes a backup of them.
    async fn fill(store: &Store, folder: &Path) -> Result<(), Box<dyn Error>> {
        let handle = store.handle();
        for (time, line, remote, text, direction) in [
            (
                "2026-12-31T00:00:00Z",
                "port-1",
                "MyBank",
                "three",
                HistoryDirection::Outbound,
            ),
            (
                "2026-12-30T23:59:59.9Z",
                "port-0",
                "+79990000001",
                "one\n\u{1b}[2Jtwo",
                HistoryDirection::Inbound,
            ),
        ] {
            let _done = handle
                .send(Command::RecordHistoryIfOptedIn {
                    record: HistoryRecord {
                        schema: SCHEMA_VERSION,
                        id: Uuid::now_v7(),
                        line: line.to_owned(),
                        remote: remote.to_owned(),
                        text: text.to_owned(),
                        direction,
                        created_at: time.parse::<Timestamp>()?,
                    },
                    policy: HistoryPolicy {
                        line: String::new(),
                        enabled: true,
                        allowlist: Vec::new(),
                        denylist: Vec::new(),
                        keep_days: 90,
                    },
                })
                .await?;
        }
        let identity = Identity::generate();
        fs::write(
            folder.join("backup.key"),
            identity.to_string().expose_secret(),
        )?;
        let _report = export_to(
            store,
            &[identity.to_public().to_string()],
            &folder.join("backup.age"),
        )?;
        Ok(())
    }

    /// Saves one more row of the history table that is no record at all,
    /// so that the store cannot open it.
    fn add_unreadable(store: &Store) -> Result<(), Box<dyn Error>> {
        let id = Uuid::now_v7();
        let handle = store.handle();
        let db = handle.db();
        let txn = db
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .begin_write()?;
        {
            let mut table = txn.open_table(HISTORY_TABLE)?;
            drop(table.insert(id, b"garbage".as_slice())?);
        }
        txn.commit()?;
        Ok(())
    }

    /// Pins the output for the store and for a backup, the filters, and
    /// that a running daemon keeps its store for itself.
    #[tokio::test]
    async fn saved_texts_are_shown() -> Result<(), Box<dyn Error>> {
        let dir = TempDir::new()?;
        let config = config_in(dir.path())?.display().to_string();
        let store = Store::open(
            &dir.path().join("data"),
            Arc::new(KeyRing::parse(STORAGE_KEYS)?),
        )?;
        fill(&store, dir.path()).await?;
        let from_store = ["--config", config.as_str()];
        let (code, out, _err) = run(&from_store);
        assert_eq!(code, ExitCode::from(5_u8), "the store is in use");
        assert_eq!(out, "", "nothing is shown");
        drop(store);

        let backup = dir.path().join("backup.age").display().to_string();
        let identity = dir.path().join("backup.key").display().to_string();
        let from_backup = ["--input", &backup, "--private-key-file", &identity];
        for source in [from_store.as_slice(), from_backup.as_slice()] {
            for (filter, wanted) in [
                (vec![], format!("{FIRST}{SECOND}")),
                (vec!["--sim", "port-1"], SECOND.to_owned()),
                (vec!["--number", "+7999"], FIRST.to_owned()),
                (vec!["--number", "MyBank"], SECOND.to_owned()),
                (vec!["--since", "2026-12-31"], SECOND.to_owned()),
                (vec!["--until", "2026-12-30"], FIRST.to_owned()),
                (vec!["--sim", "other"], String::new()),
            ] {
                let args = [source, filter.as_slice()].concat();
                let (exit, shown, err) = run(&args);
                assert_eq!(exit, ExitCode::SUCCESS, "{args:?}: {err}");
                assert_eq!(shown, wanted, "{args:?}");
                assert_eq!(err, format!("{} SMS\n", wanted.lines().count()));
            }
        }
        Ok(())
    }

    /// Pins that wrong arguments are refused: a backup without its key,
    /// a key without a backup, a backup together with a config, an argument
    /// that `history` does not know, and a day that does not exist.
    #[test]
    fn wrong_arguments_are_refused() {
        for args in [
            vec!["--input", "a.age"],
            vec!["--input", "a.age", "--identity-file", "id"],
            vec!["--private-key-file", "id"],
            vec!["--input", "a", "--private-key-file", "b", "--config", "c"],
            vec![
                "--input",
                "a",
                "--private-key-file",
                "b",
                "--since",
                "2026-02-30",
            ],
            vec![
                "--input",
                "a",
                "--private-key-file",
                "b",
                "--until",
                "today",
            ],
        ] {
            let (code, out, _err) = run(&args);
            assert_eq!(code, ExitCode::from(64_u8), "{args:?}");
            assert_eq!(out, "", "{args:?}");
        }
    }

    /// Pins that a row the store cannot open is counted, left out of the
    /// output and reported on stderr, and that the exit code is 1.
    #[tokio::test]
    async fn unreadable_rows_are_reported() -> Result<(), Box<dyn Error>> {
        let dir = TempDir::new()?;
        let config = config_in(dir.path())?.display().to_string();
        let store = Store::open(
            &dir.path().join("data"),
            Arc::new(KeyRing::parse(STORAGE_KEYS)?),
        )?;
        fill(&store, dir.path()).await?;
        add_unreadable(&store)?;
        drop(store);
        let (code, out, err) = run(&["--config", config.as_str()]);
        assert_eq!(code, ExitCode::from(1_u8), "{err}");
        assert_eq!(
            out,
            format!("{FIRST}{SECOND}"),
            "the unreadable row is left out"
        );
        assert_eq!(
            err, "2 SMS\n1 rows were not readable and are missing\n",
            "{err}"
        );
        Ok(())
    }

    /// Pins that `--until` at the top of the date range is accepted: the
    /// bound stays open and every text is shown.
    #[tokio::test]
    async fn until_at_the_top_of_the_range_is_accepted() -> Result<(), Box<dyn Error>> {
        let dir = TempDir::new()?;
        let config = config_in(dir.path())?.display().to_string();
        let store = Store::open(
            &dir.path().join("data"),
            Arc::new(KeyRing::parse(STORAGE_KEYS)?),
        )?;
        fill(&store, dir.path()).await?;
        drop(store);
        let (code, out, err) = run(&["--config", config.as_str(), "--until", "9999-12-31"]);
        assert_eq!(code, ExitCode::SUCCESS, "{err}");
        assert_eq!(out, format!("{FIRST}{SECOND}"), "{out}");
        assert_eq!(err, "2 SMS\n", "{err}");
        Ok(())
    }
}
