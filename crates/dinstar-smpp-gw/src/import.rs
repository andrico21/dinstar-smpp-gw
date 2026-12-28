//! The `import` subcommand (plan §R8.8, todo 34): an age-encrypted backup is
//! restored into an empty `data_dir`.
//!
//! [`run_import`] is steps 8-10 of the startup order: the `data_dir` must be
//! empty, the backup is opened with the identity file, the store is opened
//! and `import_from` restores the rows. When the store or the restore fails,
//! the store is dropped, every entry of the `data_dir` (it was empty before,
//! so all of it is ours) is removed and the first error is reported.

use alloc::sync::Arc;
use std::{fs, io::Write as _, path::Path, process::ExitCode};

use dsgw_store::{BackupError, BackupReader, KeyRing, Store, import_from};
use secrecy::ExposeSecret as _;

use crate::{config_load::LoadedConfig, env::Env, export::fail};

/// Runs the `import` subcommand (steps 8-10, §R10.1).
pub(crate) fn run_import(
    loaded: &LoadedConfig,
    input: &Path,
    identity_file: &Path,
    env: &dyn Env,
) -> ExitCode {
    let valid = loaded.valid();
    let data_dir = &valid.instance.data_dir;

    // 1. The data_dir must be empty: nothing is touched otherwise.
    let non_empty = fs::read_dir(data_dir).is_ok_and(|mut dir| dir.next().is_some());
    if non_empty {
        let _write = env.stderr().write_all(b"data_dir is not empty\n");
        return ExitCode::from(2_u8);
    }

    // 2. Open the backup first: nothing is written yet.
    let backup = match BackupReader::open(input, identity_file) {
        Ok(backup) => backup,
        Err(error) => return fail(env, &error),
    };

    // 3. Open the store and restore.
    let keyring = match KeyRing::parse(loaded.secrets().storage_keys.expose_secret()) {
        Ok(keyring) => keyring,
        Err(error) => return fail(env, &BackupError::Store(error)),
    };
    let store = match Store::open(data_dir, Arc::new(keyring)) {
        Ok(store) => store,
        Err(error) => {
            // 4. The data_dir was empty before: everything in it is ours.
            // `Store::open` creates the redb file and the lock before it can
            // fail, so a failed open must clean up too.
            clean_data_dir(data_dir, env);
            return fail(env, &BackupError::Store(error));
        }
    };
    let report = match import_from(&store, backup) {
        Ok(report) => report,
        Err(error) => {
            // 4. The data_dir was empty before: everything in it is ours.
            drop(store);
            clean_data_dir(data_dir, env);
            return fail(env, &error);
        }
    };

    // 5. Report the restored rows.
    report_exit(report, env)
}

/// Removes every entry of `data_dir`; it was empty before, so all of it is
/// ours.
///
/// Every `Result` is handled: a failed read or removal writes one stderr
/// line (no path, no number, no private data) instead of being dropped
/// silently.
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
