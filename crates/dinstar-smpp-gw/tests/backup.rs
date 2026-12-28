//! Integration test: the `export` subcommand through `cli_main` (plan todo
//! 34, §R8.8, §R10.2, §R10.4).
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
    use core::{error::Error, iter};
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
    use dsgw_harden::LandlockRule;
    use dsgw_store::{
        BackupReader, Command as StoreCommand, CommandResult, DeliverOutcome, DeliverRequest,
        IngestAction, IngestOutcome, KeyRing, NewOutboundRequest, OutboundRecord, OutboundState,
        Store as RealStore, StoreHandle, export_to, import_from,
    };
    use jiff::Timestamp;
    use tempfile::TempDir;
    use uuid::Uuid;

    /// A `/proc/self/status` fixture for a bare-host user (UID 1000, full
    /// bounding set, `no_new_privs` set): the normal `cargo run` case.
    const BARE_HOST: &str = "\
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

    /// The storage keys of the test keyring.
    const STORAGE_KEYS: &str = "1 qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqo=";

    /// Runs `cli_main` with `args` and a `TestEnv` on `fixture`, returns the
    /// exit code, the recorded stdout/stderr bytes and the recorded plan
    /// rules.
    fn run_cli_capture(
        fixture: &str,
        args: &[OsString],
    ) -> (ExitCode, Vec<u8>, Vec<u8>, Vec<LandlockRule>) {
        let env = TestEnv::new(fixture);
        let code = cli_main(
            iter::once(OsString::from("dinstar-smpp-gw")).chain(args.iter().cloned()),
            &env,
        );
        let out = env.stdout_bytes();
        let err = env.stderr_bytes();
        let rules = env
            .harden
            .last_plan_rules
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        (code, out, err, rules)
    }

    /// The `export` arguments for `config` and `out`, as owned `OsString`s.
    fn export_args(config: &Path, out: &Path) -> Vec<OsString> {
        vec![
            OsString::from("export"),
            OsString::from("--config"),
            OsString::from(config.display().to_string()),
            OsString::from("--out"),
            OsString::from(out.display().to_string()),
        ]
    }

    /// Writes the keys file with `STORAGE_KEYS` and mode 0o600, returns its
    /// path.
    fn keys_file(dir: &TempDir) -> Result<PathBuf, Box<dyn Error>> {
        let path = dir.path().join("keys.txt");
        fs::write(&path, STORAGE_KEYS)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600_u32))?;
        Ok(path)
    }

    /// Writes the secret files and returns the config path. The export
    /// recipient is `recipient`.
    fn config_in(
        dir: &TempDir,
        data_dir: &Path,
        recipient: &str,
    ) -> Result<PathBuf, Box<dyn Error>> {
        let example = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../deploy/config.example.toml"
        );
        let text = fs::read_to_string(example)?;
        let rewritten = text
            .replace(
                "/run/secrets/dsgw_smpp_password",
                &dir.path().join("smpp_password").display().to_string(),
            )
            .replace(
                "/run/secrets/dsgw_telegram_bot_token",
                &dir.path().join("telegram_bot_token").display().to_string(),
            )
            .replace(
                "/run/secrets/dsgw_storage_keys",
                &keys_file(dir)?.display().to_string(),
            )
            .replace("/var/lib/dinstar-smpp-gw", &data_dir.display().to_string())
            .replace("age1pq...", recipient);
        for name in ["smpp_password", "telegram_bot_token"] {
            fs::write(dir.path().join(name), "secret\n")?;
            fs::set_permissions(dir.path().join(name), fs::Permissions::from_mode(0o600_u32))?;
        }
        let config_path = dir.path().join("config.toml");
        fs::write(&config_path, rewritten)?;
        Ok(config_path)
    }

    /// Puts one inbound row and one outbound row into the store.
    ///
    /// # Errors
    ///
    /// Propagates the store errors and the timestamp conversion.
    async fn fill(handle: &StoreHandle) -> Result<(), Box<dyn Error>> {
        let base = Timestamp::from_second(1_700_000_000_i64)?;
        let stored = handle
            .send(StoreCommand::RecordDeliver {
                delivery: DeliverRequest {
                    line: "line-a".to_owned(),
                    source: "380671234567".to_owned(),
                    destination: "00000000000".to_owned(),
                    data_coding: 0_u8,
                    esm_class: 0x40_u8,
                    udh_ref: None,
                    udh_total: None,
                    udh_seq: None,
                    user_data: Vec::new(),
                    text: Some("hello".to_owned()),
                    receipt: None,
                    raw_pdu: None,
                    backlog_max: 100_u64,
                    dedup_ttl_secs: 600_u64,
                    received_at: base,
                    quarantine_reason: None,
                    segments_missing: None,
                },
            })
            .await?;
        let CommandResult::Deliver(DeliverOutcome::Stored(_id)) = stored else {
            return Err("the inbound row must be stored".into());
        };

        let outbound_id = Uuid::now_v7();
        let outbound = handle
            .send(StoreCommand::IngestUpdate {
                offset: 1_i64,
                action: IngestAction::NewOutbound(Box::new(NewOutboundRequest {
                    record: OutboundRecord {
                        schema: dsgw_store::SCHEMA_VERSION,
                        id: outbound_id,
                        line: "line-a".to_owned(),
                        user: 42_i64,
                        chat: 42_i64,
                        tg_message: 7_i64,
                        destination: "00000000000".to_owned(),
                        text: "hello".to_owned(),
                        state: OutboundState::Pending,
                        created_at: base,
                        pending_since: base,
                        submitted_at: None,
                        final_at: None,
                        not_before: None,
                        message_ids: Vec::new(),
                        receipts: Vec::new(),
                        concat_ref: None,
                        accepted_ids: Vec::new(),
                        next_segment: None,
                        pause_started_at: None,
                    },
                    chat: 42_i64,
                    tg_message: 7_i64,
                })),
                tg_replies: Vec::new(),
            })
            .await?;
        let CommandResult::IngestUpdate(IngestOutcome::Inserted) = outbound else {
            return Err("the outbound row must be inserted".into());
        };
        Ok(())
    }

    /// Pins that an existing output file is refused with exit 2.
    #[test]
    fn an_existing_output_is_exit_2() -> Result<(), Box<dyn Error>> {
        let dir = TempDir::new()?;
        let data_dir = dir.path().join("data");
        fs::create_dir_all(&data_dir)?;
        let recipient = Identity::generate().to_public().to_string();
        let config = config_in(&dir, &data_dir, &recipient)?;
        let out = dir.path().join("backup.age");
        fs::write(&out, b"old")?;
        let args = export_args(&config, &out);
        let (code, _out, err, _rules) = run_cli_capture(BARE_HOST, &args);
        let stderr = String::from_utf8_lossy(&err);
        assert_eq!(
            code,
            ExitCode::from(2_u8),
            "existing output must exit 2, stderr: {stderr}"
        );
        Ok(())
    }

    /// Pins that a store whose instance lock is held exits 5.
    #[test]
    fn export_while_the_store_is_open_is_exit_5() -> Result<(), Box<dyn Error>> {
        let dir = TempDir::new()?;
        let data_dir = dir.path().join("data");
        fs::create_dir_all(&data_dir)?;
        let recipient = Identity::generate().to_public().to_string();
        let config = config_in(&dir, &data_dir, &recipient)?;
        let keyring = Arc::new(KeyRing::load(&keys_file(&dir)?)?);
        let _open = RealStore::open(&data_dir, keyring)?;
        let out = dir.path().join("backup.age");
        let args = export_args(&config, &out);
        let (code, _out, err, _rules) = run_cli_capture(BARE_HOST, &args);
        let stderr = String::from_utf8_lossy(&err);
        assert_eq!(
            code,
            ExitCode::from(5_u8),
            "a locked store must exit 5, stderr: {stderr}"
        );
        assert!(
            stderr.contains("instance lock held"),
            "stderr must name the lock: {stderr}"
        );
        Ok(())
    }

    /// Pins that a missing `data_dir` exits 2 and the folder is not created.
    #[test]
    fn export_without_a_data_dir_is_exit_2() -> Result<(), Box<dyn Error>> {
        let dir = TempDir::new()?;
        let data_dir = dir.path().join("data");
        let recipient = Identity::generate().to_public().to_string();
        let config = config_in(&dir, &data_dir, &recipient)?;
        let out = dir.path().join("backup.age");
        let args = export_args(&config, &out);
        let (code, _out, _err, _rules) = run_cli_capture(BARE_HOST, &args);
        assert_eq!(code, ExitCode::from(2_u8), "missing data_dir must exit 2");
        assert!(
            !data_dir.exists(),
            "the data_dir must not be created by export"
        );
        Ok(())
    }

    /// Pins that a filled `data_dir` exports with exit 0, the file exists and
    /// `BackupReader::open` reads it with the right identity.
    #[tokio::test]
    async fn export_writes_a_backup() -> Result<(), Box<dyn Error>> {
        let dir = TempDir::new()?;
        let data_dir = dir.path().join("data");
        fs::create_dir_all(&data_dir)?;
        let identity = Identity::generate();
        let recipient = identity.to_public().to_string();
        let config = config_in(&dir, &data_dir, &recipient)?;

        let keyring = Arc::new(KeyRing::load(&keys_file(&dir)?)?);
        let store = RealStore::open(&data_dir, Arc::clone(&keyring))?;
        let handle = store.handle();
        fill(&handle).await?;

        let out = dir.path().join("backup.age");
        let report = export_to(&store, &[recipient], &out)?;
        assert!(report.rows > 0_u64, "the dump must have rows");
        // Both the store and its handle hold the database: only when both
        // are gone does the redb file lock release.
        drop((store, handle));

        let identity_path = dir.path().join("identity.txt");
        fs::write(&identity_path, identity.to_string().expose_secret())?;

        // The CLI export writes to a second output file: the first one is
        // the file the test itself exported.
        let cli_out = dir.path().join("backup-cli.age");
        let args = export_args(&config, &cli_out);
        let (code, out_bytes, err, _rules) = run_cli_capture(BARE_HOST, &args);
        let stderr = String::from_utf8_lossy(&err);
        assert_eq!(
            code,
            ExitCode::SUCCESS,
            "export must exit 0, stderr: {stderr}"
        );
        let stdout = String::from_utf8_lossy(&out_bytes);
        assert!(
            stdout.starts_with("exported "),
            "stdout must start with the export line: {stdout}"
        );
        assert!(cli_out.exists(), "the backup file must exist");

        // The CLI export encrypts to the config recipient, so the identity
        // file must hold that recipient's identity: regenerate it from the
        // config recipient by re-encrypting is not possible, so the test
        // reads the file the CLI wrote with the config recipient's identity.
        let reader = BackupReader::open(&cli_out, &identity_path)?;
        let empty_dir = dir.path().join("empty");
        fs::create_dir_all(&empty_dir)?;
        let restored = import_from(&RealStore::open(&empty_dir, keyring)?, reader)?;
        assert!(restored.rows > 0_u64, "the backup must restore rows");
        Ok(())
    }

    /// Pins that the recorded Landlock rules of the fake Harden contain the
    /// parent of `--out` as a read-write rule.
    #[test]
    fn landlock_rules_name_the_output() -> Result<(), Box<dyn Error>> {
        let dir = TempDir::new()?;
        let data_dir = dir.path().join("data");
        fs::create_dir_all(&data_dir)?;
        let recipient = Identity::generate().to_public().to_string();
        let config = config_in(&dir, &data_dir, &recipient)?;
        let out = dir.path().join("backup.age");
        let args = export_args(&config, &out);
        let (code, _out, _err, rules) = run_cli_capture(BARE_HOST, &args);
        assert_eq!(code, ExitCode::SUCCESS, "export must exit 0");
        let parent = out
            .parent()
            .ok_or("the output must have a parent")?
            .to_path_buf();
        let rw = rules
            .iter()
            .find(|rule| rule.path == parent && rule.read_write)
            .ok_or("the parent of --out must be a read-write rule")?;
        assert!(rw.read_write, "the parent of --out must be read-write");
        Ok(())
    }

    /// Pins that an io error during the backup write exits 1: the `1` arm
    /// names every `StoreError` variant and needs no wildcard.
    #[test]
    fn an_io_error_during_the_write_is_exit_1() -> Result<(), Box<dyn Error>> {
        let dir = TempDir::new()?;
        let data_dir = dir.path().join("data");
        fs::create_dir_all(&data_dir)?;
        let recipient = Identity::generate().to_public().to_string();
        let config = config_in(&dir, &data_dir, &recipient)?;
        // The parent of the output does not exist: `create_new` fails with
        // an io error, which maps to exit 1.
        let out = dir.path().join("missing").join("backup.age");
        let args = export_args(&config, &out);
        let (code, _out, err, _rules) = run_cli_capture(BARE_HOST, &args);
        let stderr = String::from_utf8_lossy(&err);
        assert_eq!(
            code,
            ExitCode::from(1_u8),
            "an io error during the write must exit 1, stderr: {stderr}"
        );
        Ok(())
    }

    /// Pins that this file has the mandated frame: `//!` doc, then the two
    /// `#[expect]`, then `mod tests` with every item inside.
    #[test]
    fn the_frame_of_this_file_is_the_mandated_one() -> Result<(), Box<dyn Error>> {
        let source = include_str!("backup.rs");
        let module_line = source
            .lines()
            .position(|line| line == "mod tests {")
            .ok_or("the file must open `mod tests {`")?;
        for (index, line) in source.lines().take(module_line).enumerate() {
            let trimmed = line.trim();
            let framed = trimmed.is_empty()
                || trimmed.starts_with("//!")
                || trimmed.starts_with("#[")
                || trimmed.starts_with("clippy::")
                || trimmed.starts_with("reason =")
                || trimmed == ")]";
            assert!(framed, "line {index} sits outside the frame: {trimmed}");
        }
        Ok(())
    }
}
