//! The `export` subcommand (plan §R8.8, todo 34): the store is exported as
//! an age-encrypted backup.
//!
//! [`run_export`] is steps 8-10 of the startup order: the keyring is built
//! from the loaded secrets, the store is opened, `export_to` writes the
//! backup and one line goes to stdout. When rows were not readable, a second
//! line goes to stderr and the exit code is 1; the file stays.

use alloc::sync::Arc;
use std::{io::Write as _, path::Path, process::ExitCode};

use dsgw_store::{BackupError, KeyRing, Store, StoreError, export_to};
use secrecy::ExposeSecret as _;

use crate::{config_load::LoadedConfig, env::Env};

/// The process exit code of one backup error (§R8.8, §R10.4).
pub(crate) const fn backup_exit_code(error: &BackupError) -> u8 {
    match error {
        BackupError::Store(StoreError::Locked { path: _ }) => 5_u8,
        BackupError::Identity
        | BackupError::NoMatchingIdentity
        | BackupError::Store(StoreError::KeyMismatch | StoreError::KeysFile { reason: _ }) => 3_u8,
        BackupError::NoRecipient
        | BackupError::Recipient { index: _ }
        | BackupError::OutputExists
        | BackupError::Store(StoreError::NotEmpty) => 2_u8,
        BackupError::Io(_)
        | BackupError::Damaged
        | BackupError::Store(
            StoreError::Schema {
                found: _,
                supported: _,
            }
            | StoreError::Redb(_)
            | StoreError::Database(_)
            | StoreError::Transaction(_)
            | StoreError::Table(_)
            | StoreError::Storage(_)
            | StoreError::Commit(_)
            | StoreError::Codec(_)
            | StoreError::PduDecode(_)
            | StoreError::Udh(_)
            | StoreError::Ucs2(_)
            | StoreError::Envelope { reason: _ }
            | StoreError::Base64(_)
            | StoreError::Uuid(_)
            | StoreError::Timestamp(_)
            | StoreError::Dump { line: _ }
            | StoreError::Io(_)
            | StoreError::Writer(_)
        )
        // `BackupError` is `#[non_exhaustive]`: a future variant maps to 1.
        | _ => 1_u8,
    }
}

/// Writes one error line to stderr and returns its process exit code.
pub(crate) fn fail(env: &dyn Env, error: &BackupError) -> ExitCode {
    let _write = env.stderr().write_all(format!("{error}\n").as_bytes());
    ExitCode::from(backup_exit_code(error))
}

/// Runs the `export` subcommand (steps 8-10, §R10.1).
pub(crate) fn run_export(loaded: &LoadedConfig, out: &Path, env: &dyn Env) -> ExitCode {
    let valid = loaded.valid();
    let keyring = match KeyRing::parse(loaded.secrets().storage_keys.expose_secret()) {
        Ok(keyring) => keyring,
        Err(error) => return fail(env, &BackupError::Store(error)),
    };
    let store = match Store::open(&valid.instance.data_dir, Arc::new(keyring)) {
        Ok(store) => store,
        Err(error) => return fail(env, &BackupError::Store(error)),
    };
    match export_to(&store, &valid.crypto.export_recipients, out) {
        Ok(report) => report_exit(report, env),
        Err(error) => fail(env, &error),
    }
}

/// Prints the one stdout line and, when rows were unreadable, the second
/// stderr line; returns the process exit code.
fn report_exit(report: dsgw_store::DumpReport, env: &dyn Env) -> ExitCode {
    let _written = env
        .stdout()
        .write_all(format!("exported {} rows\n", report.rows).as_bytes());
    if report.unreadable > 0_u64 {
        let _err = env.stderr().write_all(
            format!(
                "{} rows were not readable and are missing\n",
                report.unreadable
            )
            .as_bytes(),
        );
        ExitCode::from(1_u8)
    } else {
        ExitCode::SUCCESS
    }
}
