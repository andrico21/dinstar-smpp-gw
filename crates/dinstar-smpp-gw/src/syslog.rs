//! The syslog side of the daemon (todo 33).
//!
//! The `[logging.syslog]` section is mapped onto the observability config,
//! the TLS client config of the TLS transport is built and the supervised
//! sender task is spawned (plan §R11.2, §R12).

use alloc::sync::Arc;
use core::convert::Infallible;

use dsgw_core::{SyslogConfig, SyslogFacility, SyslogTransport, ValidConfig};
use dsgw_observe::{
    Facility, Metrics, SyslogSender, SyslogTransport as ObserveTransport, run_syslog_sender,
};
use dsgw_tls::{KxObserver, TlsError, client_config};
use rustls::ClientConfig;
use tokio::sync::mpsc;

use crate::supervise::{Stage, Supervisor};

/// The prepared syslog task: the observed config, the TLS client config of
/// the TLS transport and the receive half of the sender channel.
pub(crate) struct SyslogTask {
    /// The observed syslog config.
    config: dsgw_observe::SyslogConfig,
    /// The TLS client config (`Some` only for the TLS transport).
    tls: Option<Arc<ClientConfig>>,
    /// The receive half of the bounded sender channel.
    receiver: mpsc::Receiver<Vec<u8>>,
}

/// Maps the core syslog transport onto the observability one.
const fn observe_transport(transport: SyslogTransport) -> ObserveTransport {
    match transport {
        SyslogTransport::Udp => ObserveTransport::Udp,
        SyslogTransport::Tcp => ObserveTransport::Tcp,
        SyslogTransport::Tls | _ => ObserveTransport::Tls,
    }
}

/// Maps the core syslog facility onto the observability one, one arm per
/// variant with the same name.
const fn observe_facility(facility: SyslogFacility) -> Facility {
    match facility {
        SyslogFacility::Kernel => Facility::Kernel,
        SyslogFacility::User => Facility::User,
        SyslogFacility::Mail => Facility::Mail,
        SyslogFacility::Daemon => Facility::Daemon,
        SyslogFacility::Auth => Facility::Auth,
        SyslogFacility::Syslogd => Facility::Syslogd,
        SyslogFacility::Lpr => Facility::Lpr,
        SyslogFacility::Uucp => Facility::Uucp,
        SyslogFacility::UucpSub => Facility::UucpSub,
        SyslogFacility::Clock => Facility::Clock,
        SyslogFacility::AuthPriv => Facility::AuthPriv,
        SyslogFacility::Ftp => Facility::Ftp,
        SyslogFacility::Ntp => Facility::Ntp,
        SyslogFacility::Audit => Facility::Audit,
        SyslogFacility::Console | _ => Facility::Console,
    }
}

/// Maps the `[logging.syslog]` section onto the observability config; the
/// hostname falls back to `hostname` when the section carries none.
#[must_use]
pub(crate) fn observe_syslog(
    syslog: &SyslogConfig,
    hostname: Option<String>,
) -> dsgw_observe::SyslogConfig {
    let mut observed = dsgw_observe::SyslogConfig::default();
    observed.transport = observe_transport(syslog.transport);
    observed.address.clone_from(&syslog.address);
    observed.server_name = syslog.tls.as_ref().map(|tls| tls.server_name.clone());
    observed.facility = observe_facility(syslog.facility);
    observed.hostname = syslog.hostname.clone().or(hostname);
    observed.max_message_len = syslog.max_message_len;
    observed
}

/// Builds the TLS client config of the syslog endpoint.
///
/// `Ok(None)` for any transport that is not TLS and for a missing
/// `[logging.syslog.tls]` section; the single [`client_config`] with the
/// metrics as the [`KxObserver`] otherwise.
///
/// # Errors
///
/// [`TlsError`] when the TLS client config cannot be built.
fn syslog_tls(
    config: &ValidConfig,
    transport: SyslogTransport,
    metrics: &Arc<Metrics>,
) -> Result<Option<Arc<ClientConfig>>, TlsError> {
    if !matches!(transport, SyslogTransport::Tls) {
        return Ok(None);
    }
    let Some(policy) = config.syslog_tls_policy() else {
        return Ok(None);
    };
    let shared: Arc<Metrics> = Arc::clone(metrics);
    let observer: Arc<dyn KxObserver> = shared;
    client_config(&policy, "syslog", observer).map(Some)
}

/// Prepares the syslog task: `Ok(None)` when no sender, no
/// `[logging.syslog]` section or `enabled = false`; the receiver is taken
/// from the original sender, because a clone never yields a frame.
///
/// # Errors
///
/// [`TlsError`] when the TLS client config cannot be built.
pub(crate) fn prepare_syslog(
    config: &ValidConfig,
    sender: Option<&SyslogSender>,
    metrics: &Arc<Metrics>,
) -> Result<Option<SyslogTask>, TlsError> {
    let Some(syslog) = config
        .logging
        .syslog
        .as_ref()
        .filter(|syslog| syslog.enabled)
    else {
        return Ok(None);
    };
    let Some(original) = sender else {
        return Ok(None);
    };
    let tls = syslog_tls(config, syslog.transport, metrics)?;
    let receiver = original.receiver();
    let task = SyslogTask {
        config: observe_syslog(syslog, None),
        tls,
        receiver,
    };
    Ok(Some(task))
}

/// Spawns the syslog sender task under [`Stage::Rest`]; `None` spawns
/// nothing.
pub(crate) fn spawn_syslog(prepared: Option<SyslogTask>, supervisor: &mut Supervisor) {
    let Some(task) = prepared else {
        return;
    };
    let token = supervisor.token(Stage::Rest);
    supervisor.spawn("syslog", Stage::Rest, async move {
        run_syslog_sender(&task.config, task.tls, task.receiver, token).await;
        Ok::<(), Infallible>(())
    });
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
    use std::{fs, path::PathBuf};

    use dsgw_core::{SyslogFacility, SyslogTransport, ValidConfig};
    use dsgw_observe::{Facility, Metrics, SyslogSender, SyslogTransport as ObserveTransport};
    use tempfile::TempDir;

    use super::{observe_syslog, prepare_syslog};
    use crate::config_load::load_valid;

    /// Writes one secret file with mode 0o600 inside `dir`, returns its path.
    fn secret_path(dir: &TempDir, name: &str) -> Result<PathBuf, Box<dyn Error>> {
        let path = dir.path().join(name);
        fs::write(&path, "secret\n")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600_u32))?;
        }
        Ok(path)
    }

    /// The base `ValidConfig` for the pure syslog tests: the example config
    /// loaded and validated through the same path `reload` uses.
    fn base_config() -> Result<ValidConfig, Box<dyn Error>> {
        let dir = TempDir::new()?;
        let source = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../deploy/config.example.toml"
        );
        let text = fs::read_to_string(source)?;
        let document = text
            .replace(
                "/run/secrets/dsgw_smpp_password",
                &secret_path(&dir, "smpp_password")?.display().to_string(),
            )
            .replace(
                "/run/secrets/dsgw_telegram_bot_token",
                &secret_path(&dir, "telegram_bot_token")?
                    .display()
                    .to_string(),
            )
            .replace(
                "/run/secrets/dsgw_storage_keys",
                &secret_path(&dir, "storage_keys")?.display().to_string(),
            );
        let path = dir.path().join("config.toml");
        fs::write(&path, &document)?;
        Ok(load_valid(&path)?)
    }

    /// Pins that [`observe_syslog`] takes every field of the section:
    /// transport, address, facility, hostname, the message limit and the
    /// TLS server name; the argument hostname never wins over the section.
    #[test]
    fn observe_syslog_takes_every_field() -> Result<(), Box<dyn Error>> {
        let mut config = base_config()?;
        let syslog = config
            .logging
            .syslog
            .as_mut()
            .ok_or("the example config has no syslog")?;
        syslog.transport = SyslogTransport::Tcp;
        syslog.address = "127.0.0.1:601".to_owned();
        syslog.facility = SyslogFacility::Audit;
        syslog.hostname = Some("bridge-1".to_owned());
        syslog.max_message_len = 1024_usize;
        let observed = observe_syslog(syslog, None);
        assert_eq!(observed.transport, ObserveTransport::Tcp, "transport");
        assert_eq!(observed.address, "127.0.0.1:601", "address");
        assert_eq!(observed.facility, Facility::Audit, "facility");
        assert_eq!(observed.hostname.as_deref(), Some("bridge-1"), "hostname");
        assert_eq!(observed.max_message_len, 1024_usize, "max_message_len");
        assert_eq!(
            observed.server_name.as_deref(),
            Some("logs.example.net"),
            "server_name"
        );
        let other = observe_syslog(syslog, Some("other".to_owned()));
        assert_eq!(
            other.hostname.as_deref(),
            Some("bridge-1"),
            "the section hostname stays"
        );
        Ok(())
    }

    /// Pins that [`observe_syslog`] falls back to the argument hostname when
    /// the section carries none.
    #[test]
    fn observe_syslog_falls_back_to_the_argument() -> Result<(), Box<dyn Error>> {
        let config = base_config()?;
        let syslog = config
            .logging
            .syslog
            .as_ref()
            .ok_or("the example config has no syslog")?;
        let observed = observe_syslog(syslog, Some("other".to_owned()));
        assert_eq!(
            observed.hostname.as_deref(),
            Some("other"),
            "the argument hostname"
        );
        Ok(())
    }

    /// Pins that [`prepare_syslog`] yields a task only when a sender exists,
    /// the section exists and `enabled = true`; the TLS client config is
    /// built only for the TLS transport.
    #[test]
    fn prepare_syslog_only_when_enabled() -> Result<(), Box<dyn Error>> {
        let mut config = base_config()?;
        let metrics = Arc::new(Metrics::new("0.1.0-test"));
        let disabled_sender = SyslogSender::new();
        config
            .logging
            .syslog
            .as_mut()
            .ok_or("the example config has no syslog")?
            .enabled = false;
        let disabled = prepare_syslog(&config, Some(&disabled_sender), &metrics)?;
        assert!(disabled.is_none(), "enabled = false is no task");
        let syslog = config
            .logging
            .syslog
            .as_mut()
            .ok_or("the example config has no syslog")?;
        syslog.enabled = true;
        syslog.transport = SyslogTransport::Udp;
        let udp_sender = SyslogSender::new();
        let udp = prepare_syslog(&config, Some(&udp_sender), &metrics)?;
        let udp_task = udp.ok_or("the enabled UDP syslog must be prepared")?;
        assert!(udp_task.tls.is_none(), "UDP carries no TLS config");
        config
            .logging
            .syslog
            .as_mut()
            .ok_or("the example config has no syslog")?
            .transport = SyslogTransport::Tls;
        let tls_sender = SyslogSender::new();
        let tls = prepare_syslog(&config, Some(&tls_sender), &metrics)?;
        let tls_task = tls.ok_or("the enabled TLS syslog must be prepared")?;
        assert!(tls_task.tls.is_some(), "TLS carries a TLS config");
        let no_sender = prepare_syslog(&config, None, &metrics)?;
        assert!(no_sender.is_none(), "no sender is no task");
        Ok(())
    }
}
