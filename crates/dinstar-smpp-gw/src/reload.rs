//! Config reload on SIGHUP (plan §R10.3, §R12).
//!
//! [`reload`] re-reads the config file, applies only the reloadable parts
//! (`logging.filter`, `logging.pii`, `[retention]`, the per-user
//! `per_minute` / `per_day`, in both `users` and `telegram.users`, and the
//! per-line `daily_send_cap` / `allowlist_to`), swaps the result through the [`Shared`] `ArcSwap`, reloads the log filter and
//! the PII mode, and logs a WARN listing the non-reloadable sections that
//! changed ("restart required").
//!
//! [`merge`] is pure: it clones `old` and copies only the reloadable parts
//! of `new` into it. A difference is found by comparing the merged result
//! with `new` section by section, so a changed reloadable value is never
//! listed, and an added user or line is listed as `telegram` / `lines`.

use std::path::Path;

use dsgw_core::{Shared, ValidConfig};
use dsgw_observe::{LogHandle, PiiMode};
use tracing::{error, info, warn};

use crate::config_load::load_valid;

/// The section names a WARN may list, in the order of §R10.3.
const RESTART_SECTIONS: [&str; 9] = [
    "instance",
    "logging.format",
    "logging.syslog",
    "health",
    "crypto",
    "gateway",
    "lines",
    "telegram",
    "limits",
];

/// Merges the reloadable parts of `new` into a clone of `old` (§R10.3).
///
/// The result is a clone of `old` with only the reloadable parts of `new`:
/// `logging.filter`, `logging.pii`, `retention`; for every user that exists
/// in both: `per_minute`, `per_day`, also inside `telegram.users`; for every
/// line that exists in both: `daily_send_cap`, `allowlist_to`. A new or removed user or line is NOT applied.
///
/// The returned list names all other sections that differ, each once, in
/// the order of [`RESTART_SECTIONS`]. A difference is found by comparing
/// the merged result with `new` section by section, so a changed reloadable
/// value is never listed, and an added user is listed as `telegram`.
#[must_use]
pub(crate) fn merge(old: &ValidConfig, new: &ValidConfig) -> (ValidConfig, Vec<String>) {
    let mut merged = old.clone();
    merged.logging.filter.clone_from(&new.logging.filter);
    merged.logging.pii = new.logging.pii;
    merged.retention = new.retention.clone();
    for line in &mut merged.lines {
        if let Some(new_line) = new.lines.iter().find(|candidate| candidate.id == line.id) {
            line.daily_send_cap = new_line.daily_send_cap;
            line.allowlist_to.clone_from(&new_line.allowlist_to);
        }
    }
    for user in &mut merged.users {
        if let Some(new_user) = new.users.iter().find(|candidate| candidate.id == user.id) {
            user.per_minute = new_user.per_minute;
            user.per_day = new_user.per_day;
        }
    }
    for user in &mut merged.telegram.users {
        if let Some(new_user) = new
            .telegram
            .users
            .iter()
            .find(|candidate| candidate.id == user.id)
        {
            user.per_minute = new_user.per_minute;
            user.per_day = new_user.per_day;
        }
    }
    let mut restart = Vec::new();
    if merged.instance != new.instance {
        restart.push("instance".to_owned());
    }
    if merged.logging.format != new.logging.format {
        restart.push("logging.format".to_owned());
    }
    if merged.logging.syslog != new.logging.syslog {
        restart.push("logging.syslog".to_owned());
    }
    if merged.health != new.health {
        restart.push("health".to_owned());
    }
    if merged.crypto != new.crypto {
        restart.push("crypto".to_owned());
    }
    if merged.gateway != new.gateway {
        restart.push("gateway".to_owned());
    }
    if merged.lines != new.lines {
        restart.push("lines".to_owned());
    }
    if merged.telegram != new.telegram {
        restart.push("telegram".to_owned());
    }
    if merged.limits != new.limits {
        restart.push("limits".to_owned());
    }
    let ordered: Vec<String> = RESTART_SECTIONS
        .iter()
        .filter(|section| restart.iter().any(|name| name.as_str() == **section))
        .map(|section| (*section).to_owned())
        .collect();
    (merged, ordered)
}

/// Re-reads the config from `path` and applies the reloadable parts (§R10.3).
///
/// On a load error the error text is logged and everything stays as it was.
/// Otherwise the merged config is stored through `shared`; when the log
/// filter reload fails the error is logged and the new config is NOT stored.
/// A non-empty restart list is logged as one WARN (`keys = <joined list>`).
#[inline]
pub fn reload(path: &Path, shared: &Shared<ValidConfig>, log: Option<&LogHandle>) {
    let new = match load_valid(path) {
        Ok(new) => new,
        Err(load_error) => {
            error!(error = %load_error, "config reload failed");
            return;
        }
    };
    let current = shared.load();
    let (merged, restart) = merge(&current, &new);
    if let Some(handle) = log
        && let Err(reload_error) = handle.reload_filter(&merged.logging.filter)
    {
        error!(error = %reload_error, "log filter reload failed");
        return;
    }
    dsgw_observe::set_pii_mode(pii_mode(merged.logging.pii));
    shared.store(merged);
    info!("config reloaded");
    if !restart.is_empty() {
        warn!(keys = %restart.join(","), "restart required");
    }
}

/// Maps the core [`dsgw_core::PiiMode`] onto the observability
/// [`PiiMode`] (the two enums are distinct types, §R11.3).
pub(crate) const fn pii_mode(mode: dsgw_core::PiiMode) -> PiiMode {
    match mode {
        dsgw_core::PiiMode::Hashed => PiiMode::Hashed,
        dsgw_core::PiiMode::Masked | _ => PiiMode::Masked,
    }
}

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    use core::{error::Error, time::Duration};
    use std::{fs, path::PathBuf};

    use dsgw_core::{Shared, ValidConfig};
    use tempfile::TempDir;
    use tokio::{sync::mpsc, time::timeout};

    use super::{merge, reload};
    use crate::{
        config_load::load_valid,
        signals::{ChannelSignals, Signal, Signals as _},
    };

    /// The hang guard of every real-time test (10 s).
    const TEST_TIMEOUT: Duration = Duration::from_secs(10);

    /// The canonical example config, with the three `*_file` secret paths
    /// rewritten to `dir`. Returns the config path.
    fn example_config(dir: &TempDir) -> Result<PathBuf, Box<dyn Error>> {
        let source = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../deploy/config.example.toml"
        );
        let text = fs::read_to_string(source)?;
        let rewritten = text
            .replace(
                "/run/secrets/dsgw_smpp_password",
                &secret_path(dir, "smpp_password")?.display().to_string(),
            )
            .replace(
                "/run/secrets/dsgw_telegram_bot_token",
                &secret_path(dir, "telegram_bot_token")?
                    .display()
                    .to_string(),
            )
            .replace(
                "/run/secrets/dsgw_storage_keys",
                &secret_path(dir, "storage_keys")?.display().to_string(),
            );
        let config_path = dir.path().join("config.toml");
        fs::write(&config_path, rewritten)?;
        Ok(config_path)
    }

    /// Writes one secret file with `content` and mode `mode`, returns its path.
    fn secret_file(
        dir: &TempDir,
        name: &str,
        content: &str,
        mode: u32,
    ) -> Result<PathBuf, Box<dyn Error>> {
        let path = dir.path().join(name);
        fs::write(&path, content)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&path, fs::Permissions::from_mode(mode))?;
        }
        Ok(path)
    }

    /// The default secret path inside `dir` for `name` (mode 0o600).
    fn secret_path(dir: &TempDir, name: &str) -> Result<PathBuf, Box<dyn Error>> {
        let path = secret_file(dir, name, "secret\n", 0o600_u32)?;
        Ok(path)
    }

    /// The base config document: the canonical example config with the
    /// three `*_file` secret paths rewritten to `dir`.
    fn base_document(dir: &TempDir) -> Result<String, Box<dyn Error>> {
        let source = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../deploy/config.example.toml"
        );
        let text = fs::read_to_string(source)?;
        Ok(text
            .replace(
                "/run/secrets/dsgw_smpp_password",
                &secret_path(dir, "smpp_password")?.display().to_string(),
            )
            .replace(
                "/run/secrets/dsgw_telegram_bot_token",
                &secret_path(dir, "telegram_bot_token")?
                    .display()
                    .to_string(),
            )
            .replace(
                "/run/secrets/dsgw_storage_keys",
                &secret_path(dir, "storage_keys")?.display().to_string(),
            ))
    }

    /// The base `ValidConfig` for the pure `merge` tests: the example
    /// config loaded and validated through the same path [`reload`] uses.
    fn base_config() -> Result<ValidConfig, Box<dyn Error>> {
        let dir = TempDir::new()?;
        let document = base_document(&dir)?;
        let path = dir.path().join("config.toml");
        fs::write(&path, &document)?;
        Ok(load_valid(&path)?)
    }

    /// Pins the reloadable parts: a changed `allowlist_to`, `per_minute`,
    /// `daily_send_cap`, retention and filter are applied; the list is empty.
    #[test]
    fn merge_applies_reloadable_parts() -> Result<(), Box<dyn Error>> {
        let old = base_config()?;
        let mut new = old.clone();
        new.lines.first_mut().ok_or("no line")?.allowlist_to = vec!["+7999".to_owned()];
        new.users.first_mut().ok_or("no user")?.per_minute = 9;
        new.lines.first_mut().ok_or("no line")?.daily_send_cap = 500;
        new.retention.metadata_ttl = "9d".parse::<dsgw_core::DurationStr>()?;
        new.logging.filter = "debug".to_owned();
        let (merged, restart) = merge(&old, &new);
        assert_eq!(
            merged.lines.first().ok_or("no line")?.allowlist_to,
            vec!["+7999".to_owned()],
            "prefix not applied"
        );
        assert_eq!(
            merged.users.first().ok_or("no user")?.per_minute,
            9,
            "per_minute not applied"
        );
        assert_eq!(
            merged.lines.first().ok_or("no line")?.daily_send_cap,
            500,
            "cap not applied"
        );
        assert_eq!(
            merged.retention.metadata_ttl.as_secs(),
            "9d".parse::<dsgw_core::DurationStr>()?.as_secs(),
            "retention not applied"
        );
        assert_eq!(merged.logging.filter, "debug", "filter not applied");
        assert!(restart.is_empty(), "restart list not empty: {restart:?}");
        Ok(())
    }

    /// Pins that a changed `gateway.host` is not applied and is listed as
    /// `["gateway"]`.
    #[test]
    fn merge_lists_changed_gateway() -> Result<(), Box<dyn Error>> {
        let old = base_config()?;
        let mut new = old.clone();
        new.gateway.host = "198.51.100.7".to_owned();
        let (merged, restart) = merge(&old, &new);
        assert_eq!(merged.gateway.host, "192.0.2.10", "host was applied");
        assert_eq!(restart, vec!["gateway".to_owned()], "restart list");
        Ok(())
    }

    /// Pins that a new telegram user is not applied and is listed as
    /// `["telegram"]`.
    #[test]
    fn merge_lists_new_telegram_user() -> Result<(), Box<dyn Error>> {
        let old = base_config()?;
        let mut new = old.clone();
        let mut extra = new.telegram.users.first().ok_or("no tg user")?.clone();
        extra.id = "222222222".parse::<dsgw_core::TgUserId>()?;
        extra.name = "second".to_owned();
        new.telegram.users.push(extra);
        let (merged, restart) = merge(&old, &new);
        assert_eq!(merged.telegram.users.len(), 1, "new user was applied");
        assert_eq!(restart, vec!["telegram".to_owned()], "restart list");
        Ok(())
    }

    /// Pins that the reloadable parts of every telegram user are applied to
    /// the user with the SAME id: with two users and changed values the
    /// values must land on the right user.
    ///
    /// A `!=` in the `find` predicate would swap them and list `telegram`
    /// as restart-required.
    #[test]
    fn merge_applies_telegram_user_parts_by_id() -> Result<(), Box<dyn Error>> {
        let mut old = base_config()?;
        let mut second = old.telegram.users.first().ok_or("no tg user")?.clone();
        second.id = "222222222".parse::<dsgw_core::TgUserId>()?;
        second.name = "second".to_owned();
        second.per_minute = 5;
        old.telegram.users.push(second);
        let mut new = old.clone();
        new.telegram
            .users
            .first_mut()
            .ok_or("no tg user")?
            .per_minute = 9;
        let (merged, restart) = merge(&old, &new);
        assert_eq!(merged.telegram.users.len(), 2, "user count");
        assert_eq!(
            merged
                .telegram
                .users
                .first()
                .ok_or("no tg user")?
                .per_minute,
            9,
            "first user per_minute not applied"
        );
        assert_eq!(
            merged
                .telegram
                .users
                .get(1)
                .ok_or("no second tg user")?
                .per_minute,
            5,
            "second user per_minute not applied"
        );
        assert!(restart.is_empty(), "restart list not empty: {restart:?}");
        Ok(())
    }

    /// Pins that the per-user `per_minute` / `per_day` are copied by `merge`
    /// for both `users` and `telegram.users`, and that this does NOT put
    /// `telegram` on the restart list.
    #[test]
    fn merge_copies_per_user_limits() -> Result<(), Box<dyn Error>> {
        let old = base_config()?;
        let mut new = old.clone();
        new.users.first_mut().ok_or("no user")?.per_minute = 9;
        new.users.first_mut().ok_or("no user")?.per_day = 77;
        new.telegram
            .users
            .first_mut()
            .ok_or("no tg user")?
            .per_minute = 9;
        new.telegram.users.first_mut().ok_or("no tg user")?.per_day = 77;
        let (merged, restart) = merge(&old, &new);
        assert_eq!(
            merged.users.first().ok_or("no user")?.per_minute,
            9,
            "user per_minute not applied"
        );
        assert_eq!(
            merged.users.first().ok_or("no user")?.per_day,
            77,
            "user per_day not applied"
        );
        assert_eq!(
            merged
                .telegram
                .users
                .first()
                .ok_or("no tg user")?
                .per_minute,
            9,
            "telegram user per_minute not applied"
        );
        assert_eq!(
            merged.telegram.users.first().ok_or("no tg user")?.per_day,
            77,
            "telegram user per_day not applied"
        );
        assert!(restart.is_empty(), "restart list not empty: {restart:?}");
        Ok(())
    }

    /// Pins that a changed reloadable value AND a changed gateway are both
    /// handled: the value is applied, the gateway is listed.
    #[test]
    fn merge_applies_and_lists_at_once() -> Result<(), Box<dyn Error>> {
        let old = base_config()?;
        let mut new = old.clone();
        new.users.first_mut().ok_or("no user")?.per_day = 77;
        new.gateway.host = "198.51.100.7".to_owned();
        let (merged, restart) = merge(&old, &new);
        assert_eq!(
            merged.users.first().ok_or("no user")?.per_day,
            77,
            "per_day not applied"
        );
        assert_eq!(merged.gateway.host, "192.0.2.10", "host was applied");
        assert_eq!(restart, vec!["gateway".to_owned()], "restart list");
        Ok(())
    }

    /// Pins that a broken config file changes nothing.
    #[test]
    fn reload_broken_file_changes_nothing() -> Result<(), Box<dyn Error>> {
        let dir = TempDir::new()?;
        let config_path = example_config(&dir)?;
        let shared = Shared::new(base_config()?);
        reload(&config_path, &shared, None);
        let stored = shared.load();
        assert_eq!(
            stored.gateway.host, "192.0.2.10",
            "config was stored from the example"
        );
        fs::write(&config_path, "not toml at all =\n")?;
        reload(&config_path, &shared, None);
        let stored_after = shared.load();
        assert_eq!(
            stored_after.gateway.host, "192.0.2.10",
            "broken file changed the config"
        );
        assert_eq!(
            stored_after.logging.filter, "info",
            "broken file changed the filter"
        );
        Ok(())
    }

    /// Pins that `ChannelSignals` keeps the order of the signals.
    #[tokio::test]
    async fn channel_signals_keeps_order() -> Result<(), Box<dyn Error>> {
        let (sender, receiver) = mpsc::unbounded_channel();
        let mut signals = ChannelSignals::new(receiver);
        sender.send(Signal::Reload)?;
        sender.send(Signal::Stop)?;
        let first = timeout(TEST_TIMEOUT, signals.next()).await?;
        assert_eq!(first, Some(Signal::Reload), "first signal");
        let second = timeout(TEST_TIMEOUT, signals.next()).await?;
        assert_eq!(second, Some(Signal::Stop), "second signal");
        Ok(())
    }

    /// Pins that a dropped sender yields `None`.
    #[tokio::test]
    async fn channel_signals_dropped_sender_is_none() -> Result<(), Box<dyn Error>> {
        let (sender, receiver) = mpsc::unbounded_channel();
        let mut signals = ChannelSignals::new(receiver);
        sender.send(Signal::Stop)?;
        drop(sender);
        let first = timeout(TEST_TIMEOUT, signals.next()).await?;
        assert_eq!(first, Some(Signal::Stop), "first signal");
        let second = timeout(TEST_TIMEOUT, signals.next()).await?;
        assert_eq!(second, None, "dropped sender must yield None");
        Ok(())
    }
}
