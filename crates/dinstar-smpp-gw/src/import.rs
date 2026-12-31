//! The `import` subcommand (plan §R8.8, todo 34): an age-encrypted backup is
//! restored into an empty `data_dir`.
//!
//! [`run_import`] is steps 8-10 of the startup order: `ensure_unused` first
//! refuses a `data_dir` whose instance lock is held (exit 5, the files of the
//! running daemon are kept) or that is not empty (exit 2, nothing is touched),
//! then the backup is opened with the private key file and `restore_into` opens
//! the store and runs `import_from`. When the store or the restore fails, the
//! files of the `data_dir` are removed while the lock is still held, unless
//! they belong to a foreign store (`is_foreign_store`), and the first error is
//! reported.

use alloc::sync::Arc;
use std::{
    fs,
    io::{ErrorKind, Write as _},
    path::Path,
    process::ExitCode,
};

use dsgw_store::{
    BackupError, BackupReader, KeyRing, LOCK_FILE, Store, StoreError, import_from, instance_locked,
};
use secrecy::ExposeSecret as _;

use crate::{config_load::LoadedConfig, env::Env, export::fail};

/// Runs the `import` subcommand (steps 8-10, §R10.1).
pub(crate) fn run_import(
    loaded: &LoadedConfig,
    input: &Path,
    private_key_file: &Path,
    env: &dyn Env,
) -> ExitCode {
    let valid = loaded.valid();
    let data_dir = &valid.instance.data_dir;

    // 1. A running daemon: exit 5. Used: exit 2. Nothing is touched.
    if let Err(code) = ensure_unused(data_dir, env) {
        return code;
    }

    // 2. Open the backup first: nothing is written yet.
    let backup = match BackupReader::open(input, private_key_file) {
        Ok(backup) => backup,
        Err(error) => return fail(env, &error),
    };

    // 3. The storage keys.
    let keyring = match KeyRing::parse(loaded.secrets().storage_keys.expose_secret()) {
        Ok(keyring) => keyring,
        Err(error) => return fail(env, &BackupError::Store(error)),
    };
    restore_into(data_dir, Arc::new(keyring), backup, env)
}

/// Refuses a `data_dir` that is locked or not empty.
///
/// # Errors
///
/// `Err` with the process exit code: 5 when the instance lock is held (the
/// running daemon keeps its files), 2 when the `data_dir` is not empty, 1
/// when the lock cannot be asked or the `data_dir` cannot be read.
fn ensure_unused(data_dir: &Path, env: &dyn Env) -> Result<(), ExitCode> {
    match instance_locked(data_dir) {
        Err(error) => return Err(fail(env, &BackupError::Store(error))),
        Ok(true) => {
            return Err(fail(
                env,
                &BackupError::Store(StoreError::Locked {
                    path: data_dir.join(LOCK_FILE).display().to_string(),
                }),
            ));
        }
        Ok(false) => {}
    }
    let mut entries = match fs::read_dir(data_dir) {
        Err(error) => return Err(fail(env, &BackupError::Io(error))),
        Ok(entries) => entries,
    };
    if entries.next().is_some() {
        let _write = env.stderr().write_all(b"data_dir is not empty\n");
        return Err(ExitCode::from(2_u8));
    }
    Ok(())
}

/// Opens the store and restores the backup (steps 3 to 5).
fn restore_into(
    data_dir: &Path,
    keyring: Arc<KeyRing>,
    backup: BackupReader,
    env: &dyn Env,
) -> ExitCode {
    let store = match Store::open(data_dir, keyring) {
        Ok(store) => store,
        Err(open_error) => {
            let error = BackupError::Store(open_error);
            // The files of a foreign store are never removed.
            if !is_foreign_store(&error) {
                clean_data_dir(data_dir, env);
            }
            return fail(env, &error);
        }
    };
    let report = match import_from(&store, backup) {
        Ok(report) => report,
        Err(error) => {
            // The files go while the lock is still held.
            if !is_foreign_store(&error) {
                clean_data_dir(data_dir, env);
            }
            drop(store);
            return fail(env, &error);
        }
    };
    report_exit(report, env)
}

/// Whether the error says that the `data_dir` holds a store of somebody
/// else, made after the check for an empty `data_dir`. Its files are never
/// removed.
const fn is_foreign_store(error: &BackupError) -> bool {
    matches!(
        error,
        BackupError::Store(
            StoreError::Locked { path: _ }
                | StoreError::NotEmpty
                | StoreError::KeyMismatch
                | StoreError::Schema {
                    found: _,
                    supported: _
                }
        )
    )
}

/// Removes every entry of `data_dir`; it was empty before, so all of it is
/// ours. The lock file is removed LAST: as long as it is there, a starting
/// daemon sees `Locked`.
///
/// Every `Result` is handled: a failed read or removal writes one stderr
/// line (no path, no number, no private data) instead of being dropped
/// silently. A missing lock file is no error.
fn clean_data_dir(data_dir: &Path, env: &dyn Env) {
    let Ok(entries) = fs::read_dir(data_dir) else {
        let _write = env.stderr().write_all(b"data_dir cleanup failed\n");
        return;
    };
    for found in entries {
        let Ok(entry) = found else {
            let _write = env.stderr().write_all(b"data_dir cleanup failed\n");
            continue;
        };
        if entry.file_name() == LOCK_FILE {
            continue;
        }
        let path = entry.path();
        let removed = if path.is_dir() {
            fs::remove_dir_all(&path)
        } else {
            fs::remove_file(&path)
        };
        if removed.is_err() {
            let _write = env.stderr().write_all(b"data_dir cleanup failed\n");
        }
    }
    let lock_path = data_dir.join(LOCK_FILE);
    if let Err(error) = fs::remove_file(&lock_path)
        && error.kind() != ErrorKind::NotFound
    {
        let _write = env.stderr().write_all(b"data_dir cleanup failed\n");
    }
}

/// Prints the one stdout line and, when rows were uncertain, the second
/// stderr line; returns the process exit code.
fn report_exit(report: dsgw_store::RestoreReport, env: &dyn Env) -> ExitCode {
    let _written = env
        .stdout()
        .write_all(format!("imported {} rows\n", report.rows).as_bytes());
    if report.uncertain > 0_u64 {
        let _err = env.stderr().write_all(
            format!(
                "{} SMS were waiting in the backup. They are NOT sent again: \
                 you get \"Outcome unknown\" with a Retry button.\n",
                report.uncertain
            )
            .as_bytes(),
        );
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::missing_errors_doc,
        clippy::missing_panics_doc,
        reason = "test code is not rendered API documentation"
    )]
    #![expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]

    use alloc::sync::Arc;
    use core::error::Error;
    use std::{
        fs,
        path::{Path, PathBuf},
        process::ExitCode,
    };

    use age::{pq::Identity, secrecy::ExposeSecret as _};
    use dsgw_store::{
        BackupError, BackupReader, KeyRing, LOCK_FILE, RestoreReport, Store, StoreError, export_to,
    };
    use tempfile::TempDir;

    use super::{clean_data_dir, is_foreign_store, report_exit, restore_into, run_import};
    use crate::{config_load::load_config, env::TestEnv};

    /// The storage key line of these tests.
    const STORAGE_KEYS: &str = "1 qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqo=";

    /// A second storage key line: a different active key, so a store opened
    /// with it fails the sealed key check of a store made with
    /// `STORAGE_KEYS`.
    const OTHER_STORAGE_KEYS: &str = "1 AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

    /// Opens a `Store` in a sub folder of `dir`, exports it with a fresh
    /// identity and returns the `BackupReader` of that export.
    ///
    /// # Errors
    ///
    /// The store, export and backup errors propagate.
    fn backup_of_empty_store(dir: &TempDir) -> Result<BackupReader, Box<dyn Error>> {
        let source_dir = dir.path().join("source");
        fs::create_dir_all(&source_dir)?;
        let identity = Identity::generate();
        let recipient = identity.to_public().to_string();
        let keyring = Arc::new(KeyRing::parse(STORAGE_KEYS)?);
        let store = Store::open(&source_dir, Arc::clone(&keyring))?;
        let out = dir.path().join("backup.age");
        let _dump = export_to(&store, &[recipient], &out)?;
        drop(store);
        let identity_path = dir.path().join("backup.key");
        fs::write(&identity_path, identity.to_string().expose_secret())?;
        Ok(BackupReader::open(&out, &identity_path)?)
    }

    /// Pins that a store opened in between is kept: `restore_into` gives
    /// exit 5 and `dsgw.redb` and `instance.lock` still exist.
    #[test]
    fn a_store_opened_in_between_is_kept() -> Result<(), Box<dyn Error>> {
        let dir = TempDir::new()?;
        let data_dir = dir.path().join("data");
        fs::create_dir_all(&data_dir)?;
        let keyring = Arc::new(KeyRing::parse(STORAGE_KEYS)?);
        let _open = Store::open(&data_dir, Arc::clone(&keyring))?;
        let backup = backup_of_empty_store(&dir)?;
        let env = TestEnv::new("");
        let code = restore_into(&data_dir, keyring, backup, &env);
        assert_eq!(code, ExitCode::from(5_u8), "a locked store must exit 5");
        assert!(
            data_dir.join("dsgw.redb").exists(),
            "the database of the running daemon must stay"
        );
        assert!(
            data_dir.join("instance.lock").exists(),
            "the lock file of the running daemon must stay"
        );
        Ok(())
    }

    /// Pins that a store of another key is kept: `restore_into` with the
    /// first key gives exit 3, `dsgw.redb` still exists and the store opens
    /// again with its own key.
    #[test]
    fn a_store_of_another_key_is_kept() -> Result<(), Box<dyn Error>> {
        let dir = TempDir::new()?;
        let data_dir = dir.path().join("data");
        fs::create_dir_all(&data_dir)?;
        let other_keyring = Arc::new(KeyRing::parse(OTHER_STORAGE_KEYS)?);
        drop(Store::open(&data_dir, Arc::clone(&other_keyring))?);
        let keyring = Arc::new(KeyRing::parse(STORAGE_KEYS)?);
        let backup = backup_of_empty_store(&dir)?;
        let env = TestEnv::new("");
        let code = restore_into(&data_dir, keyring, backup, &env);
        assert_eq!(code, ExitCode::from(3_u8), "a foreign key must exit 3");
        assert!(
            data_dir.join("dsgw.redb").exists(),
            "the database of the foreign store must stay"
        );
        let reopened = Store::open(&data_dir, other_keyring)?;
        drop(reopened);
        Ok(())
    }

    /// The canonical example config with the three `*_file` secret paths and
    /// `data_dir` rewritten to `dir`; returns the config path.
    fn config_in(dir: &TempDir, data_dir: &Path) -> Result<PathBuf, Box<dyn Error>> {
        let source = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../deploy/config.example.toml"
        );
        let text = fs::read_to_string(source)?;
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
                &dir.path().join("storage_keys").display().to_string(),
            )
            .replace("/var/lib/dinstar-smpp-gw", &data_dir.display().to_string());
        for name in ["smpp_password", "telegram_bot_token", "storage_keys"] {
            let path = dir.path().join(name);
            fs::write(
                &path,
                if name == "storage_keys" {
                    STORAGE_KEYS
                } else {
                    "secret\n"
                },
            )?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                fs::set_permissions(&path, fs::Permissions::from_mode(0o600_u32))?;
            }
        }
        let config_path = dir.path().join("config.toml");
        fs::write(&config_path, rewritten)?;
        Ok(config_path)
    }

    /// Exports a store in `dir/source` with a fresh identity into `dir` and
    /// returns the backup path and the private key file path.
    fn export_for(dir: &TempDir) -> Result<(PathBuf, PathBuf), Box<dyn Error>> {
        let source_dir = dir.path().join("source");
        fs::create_dir_all(&source_dir)?;
        let identity = Identity::generate();
        let recipient = identity.to_public().to_string();
        let keyring = Arc::new(KeyRing::parse(STORAGE_KEYS)?);
        let store = Store::open(&source_dir, Arc::clone(&keyring))?;
        let out = dir.path().join("backup.age");
        let _dump = export_to(&store, &[recipient], &out)?;
        drop(store);
        let identity_path = dir.path().join("backup.key");
        fs::write(&identity_path, identity.to_string().expose_secret())?;
        Ok((out, identity_path))
    }

    /// Pins that `run_import` refuses a locked `data_dir` with exit 5 BEFORE
    /// the backup is opened: a damaged backup file does not change the code,
    /// and `dsgw.redb` and `instance.lock` of the running daemon stay.
    #[test]
    fn a_locked_data_dir_is_exit_5_before_the_backup_is_opened() -> Result<(), Box<dyn Error>> {
        let dir = TempDir::new()?;
        let data_dir = dir.path().join("data");
        fs::create_dir_all(&data_dir)?;
        let keyring = Arc::new(KeyRing::parse(STORAGE_KEYS)?);
        let _open = Store::open(&data_dir, Arc::clone(&keyring))?;
        let config = config_in(&dir, &data_dir)?;
        let loaded = load_config(&config, None)?;
        // The backup is opened by `run_import` itself: a damaged file would
        // exit 1 when it were read before `ensure_unused`.
        let damaged = dir.path().join("damaged.age");
        fs::write(&damaged, b"not an age file at all")?;
        let identity_path = dir.path().join("backup.key");
        fs::write(&identity_path, "identity\n")?;
        let env = TestEnv::new("");
        let code = run_import(&loaded, &damaged, &identity_path, &env);
        assert_eq!(
            code,
            ExitCode::from(5_u8),
            "a locked data_dir must exit 5 before the backup is opened"
        );
        assert!(
            data_dir.join("dsgw.redb").exists(),
            "the database of the running daemon must stay"
        );
        assert!(
            data_dir.join("instance.lock").exists(),
            "the lock file of the running daemon must stay"
        );
        Ok(())
    }

    /// Pins that `run_import` refuses a non-empty, unlocked `data_dir` with
    /// exit 2: the foreign file is kept, the store is never opened and the
    /// exit code is 2, not 5.
    #[test]
    fn a_non_empty_data_dir_is_exit_2() -> Result<(), Box<dyn Error>> {
        let dir = TempDir::new()?;
        let data_dir = dir.path().join("data");
        fs::create_dir_all(&data_dir)?;
        let keep = data_dir.join("keep");
        fs::write(&keep, b"keep")?;
        let config = config_in(&dir, &data_dir)?;
        let loaded = load_config(&config, None)?;
        let (out, identity_path) = export_for(&dir)?;
        let env = TestEnv::new("");
        let code = run_import(&loaded, &out, &identity_path, &env);
        assert_eq!(
            code,
            ExitCode::from(2_u8),
            "a non-empty data_dir must exit 2"
        );
        assert!(
            keep.exists(),
            "the foreign file must stay when the data_dir is not empty"
        );
        Ok(())
    }

    /// Pins that `run_import` on a missing `data_dir` exits 1: the directory
    /// is not created, nothing is imported.
    #[test]
    fn a_missing_data_dir_is_exit_1() -> Result<(), Box<dyn Error>> {
        let dir = TempDir::new()?;
        let data_dir = dir.path().join("data");
        let config = config_in(&dir, &data_dir)?;
        let loaded = load_config(&config, None)?;
        let (out, identity_path) = export_for(&dir)?;
        let env = TestEnv::new("");
        let code = run_import(&loaded, &out, &identity_path, &env);
        assert_eq!(code, ExitCode::from(1_u8), "a missing data_dir must exit 1");
        assert!(
            !data_dir.exists(),
            "the data_dir must not be created by import"
        );
        Ok(())
    }

    /// Pins that `is_foreign_store` is true for `Locked`, `NotEmpty`,
    /// `KeyMismatch` and `Schema` and false for `Damaged` and `Dump`.
    #[test]
    fn only_our_own_files_are_removed() {
        assert!(
            is_foreign_store(&BackupError::Store(StoreError::Locked {
                path: String::new(),
            })),
            "Locked must be a foreign store"
        );
        assert!(
            is_foreign_store(&BackupError::Store(StoreError::NotEmpty)),
            "NotEmpty must be a foreign store"
        );
        assert!(
            is_foreign_store(&BackupError::Store(StoreError::KeyMismatch)),
            "KeyMismatch must be a foreign store"
        );
        assert!(
            is_foreign_store(&BackupError::Store(StoreError::Schema {
                found: 1_u16,
                supported: 2_u16,
            })),
            "Schema must be a foreign store"
        );
        assert!(
            !is_foreign_store(&BackupError::Damaged),
            "Damaged must not be a foreign store"
        );
        assert!(
            !is_foreign_store(&BackupError::Store(StoreError::Dump { line: 2_u64 })),
            "Dump must not be a foreign store"
        );
    }

    /// Pins that `report_exit` prints the exact stdout line and, when rows
    /// were uncertain, the exact stderr line with the exact uncertain count.
    #[test]
    fn report_exit_prints_the_uncertain_line_with_the_count() {
        let report = RestoreReport {
            rows: 3_u64,
            skipped: 0_u64,
            uncertain: 2_u64,
        };
        let env = TestEnv::new("");
        let code = report_exit(report, &env);
        assert_eq!(code, ExitCode::SUCCESS, "a successful import must exit 0");
        assert_eq!(
            env.stdout_bytes(),
            b"imported 3 rows\n",
            "the stdout line must carry the exact row count"
        );
        assert_eq!(
            env.stderr_bytes(),
            b"2 SMS were waiting in the backup. They are NOT sent again: \
             you get \"Outcome unknown\" with a Retry button.\n",
            "the stderr line must carry the exact uncertain count"
        );
    }

    /// Pins that `report_exit` prints no stderr line when no row was
    /// uncertain.
    #[test]
    fn report_exit_prints_no_stderr_line_when_nothing_was_uncertain() {
        let report = RestoreReport {
            rows: 0_u64,
            skipped: 0_u64,
            uncertain: 0_u64,
        };
        let env = TestEnv::new("");
        let code = report_exit(report, &env);
        assert_eq!(code, ExitCode::SUCCESS, "a successful import must exit 0");
        assert_eq!(env.stdout_bytes(), b"imported 0 rows\n");
        assert_eq!(
            env.stderr_bytes(),
            b"",
            "no stderr line when nothing was uncertain"
        );
    }

    /// Pins that `clean_data_dir` removes every entry and that a missing
    /// lock file is no error: no stderr line is written.
    #[test]
    fn clean_data_dir_without_a_lock_file_is_silent() -> Result<(), Box<dyn Error>> {
        let dir = TempDir::new()?;
        let data_dir = dir.path().join("data");
        fs::create_dir_all(&data_dir)?;
        fs::write(data_dir.join("dsgw.redb"), b"db")?;
        let env = TestEnv::new("");
        clean_data_dir(&data_dir, &env);
        assert_eq!(
            env.stderr_bytes(),
            b"",
            "a missing lock file must be no error"
        );
        assert_eq!(
            fs::read_dir(&data_dir)?.count(),
            0,
            "every entry must be removed"
        );
        Ok(())
    }

    /// Pins that `clean_data_dir` removes the lock file too and writes
    /// nothing when every removal succeeds.
    #[test]
    fn clean_data_dir_removes_the_lock_file_and_is_silent() -> Result<(), Box<dyn Error>> {
        let dir = TempDir::new()?;
        let data_dir = dir.path().join("data");
        fs::create_dir_all(&data_dir)?;
        fs::write(data_dir.join("dsgw.redb"), b"db")?;
        fs::write(data_dir.join(LOCK_FILE), b"lock")?;
        let env = TestEnv::new("");
        clean_data_dir(&data_dir, &env);
        assert_eq!(
            env.stderr_bytes(),
            b"",
            "a successful cleanup must be silent"
        );
        assert_eq!(
            fs::read_dir(&data_dir)?.count(),
            0,
            "the lock file must be removed too"
        );
        Ok(())
    }
}
