//! The process environment seam: the [`Env`] trait and the [`Harden`] trait.
//!
//! [`RealEnv`]/[`RealHarden`] are backed by `dsgw-harden`; [`TestEnv`]/
//! [`FakeHarden`] record every call so the in-process tests in `tests/cli.rs`
//! never drop privileges or apply Landlock to the test process.
//!
//! Plan §R10.1; the `hardened-linux-daemons` overlay ("Enforce the privilege
//! floor first").

use core::mem;
use std::{
    collections::HashMap,
    fs,
    io::{self, Write as _},
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard, PoisonError},
};

use dsgw_harden::{
    LandlockError, LandlockMode as HardenLandlockMode, LandlockPlan, LandlockRule, PrivilegeError,
};

/// Why a hardening step refused to proceed.
///
/// Bin-local rather than [`PrivilegeError`] / [`LandlockError`]: those are
/// `#[non_exhaustive]`, so the recording fake in this crate could not
/// construct one. [`HardenError`] wraps them as sources where they occur.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum HardenError {
    /// Some UID is 0: the service never needs root.
    #[error("refusing to run: running as root (uid/euid/suid/fsuid contains 0)")]
    Root,

    /// Some GID is 0: the service never needs the root group.
    #[error("refusing to run: running as gid 0 (gid/egid/sgid/fsgid contains 0)")]
    GidZero,

    /// `/proc/self/status` could not be read.
    #[error("startup rejected: /proc/self/status is unreadable ({source})")]
    StatusUnreadable {
        /// The underlying read failure.
        #[source]
        source: io::Error,
    },

    /// A field this module needs is absent or does not parse.
    #[error("startup rejected: /proc/self/status: {field} is missing or unparsable")]
    MalformedStatus {
        /// The field that could not be read.
        field: &'static str,
    },

    /// A file the hardening step needed could not be removed.
    #[error("startup rejected: {path} could not be removed: {source}")]
    RemoveFailed {
        /// The file that could not be removed.
        path: PathBuf,
        /// The underlying remove failure.
        #[source]
        source: io::Error,
    },

    /// A `dsgw-harden` privilege failure.
    #[error(transparent)]
    Privilege(#[from] PrivilegeError),

    /// A `dsgw-harden` Landlock failure.
    #[error(transparent)]
    Landlock(#[from] LandlockError),
}

/// What [`Harden::drop_privileges`] observed.
///
/// Bin-local mirror of `dsgw_harden::DropReport` (which is
/// `#[non_exhaustive]`, so the recording fake cannot construct it).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct HardenDrop {
    /// The real UID the process kept.
    pub uid: u32,
    /// Whether the bounding set reached zero.
    pub bounding_cleared: bool,
}

/// What [`Harden::apply_landlock`] observed.
///
/// Bin-local mirror of `dsgw_harden::LandlockOutcome` (which is
/// `#[non_exhaustive]`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct HardenLandlock {
    /// The Landlock ABI the running kernel reported, or `0`.
    pub abi: u32,
    /// Whether the ruleset was enforced.
    pub enforced: bool,
}

/// The privilege floor and Landlock steps, as a trait object.
///
/// [`RealHarden`] performs the real steps via `dsgw-harden`; [`FakeHarden`]
/// records them so the in-process tests never touch the test process.
pub trait Harden: Send + Sync {
    /// Refuses a privileged process (any UID of 0), from `status`.
    ///
    /// # Errors
    ///
    /// [`HardenError::Root`], [`HardenError::StatusUnreadable`] or
    /// [`HardenError::MalformedStatus`].
    fn refuse_privileged_identity(&self, status: &str) -> Result<(), HardenError>;

    /// Refuses a process with any GID of 0, from `status`.
    ///
    /// # Errors
    ///
    /// [`HardenError::GidZero`], [`HardenError::StatusUnreadable`] or
    /// [`HardenError::MalformedStatus`].
    fn check_gid(&self, status: &str) -> Result<(), HardenError>;

    /// Drops every capability set, then `no_new_privs`, `dumpable`,
    /// `RLIMIT_CORE` and the umask.
    ///
    /// # Errors
    ///
    /// [`HardenError::Privilege`] naming the specific unmet requirement.
    fn drop_privileges(&self) -> Result<HardenDrop, HardenError>;

    /// Re-reads `/proc/self/status` and proves the drop happened.
    ///
    /// # Errors
    ///
    /// [`HardenError::Privilege`] on the first unmet requirement.
    fn verify(&self, bounding_cleared: bool) -> Result<(), HardenError>;

    /// Applies the Landlock ruleset for `plan` in `mode`.
    ///
    /// # Errors
    ///
    /// [`HardenError::Landlock`] when the ruleset or a path rule fails.
    fn apply_landlock(
        &self,
        plan: &LandlockPlan,
        mode: HardenLandlockMode,
    ) -> Result<HardenLandlock, HardenError>;
}

/// The real hardening delegate, backed by `dsgw-harden`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct RealHarden;

impl RealHarden {
    /// A fresh real hardening delegate.
    #[must_use]
    #[inline]
    pub const fn new() -> Self {
        Self
    }
}

impl Default for RealHarden {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl Harden for RealHarden {
    #[inline]
    fn refuse_privileged_identity(&self, status: &str) -> Result<(), HardenError> {
        let parsed = dsgw_harden::parse_status(status)?;
        if parsed.uids.contains(&0_u32) {
            return Err(HardenError::Root);
        }
        Ok(())
    }

    #[inline]
    fn check_gid(&self, status: &str) -> Result<(), HardenError> {
        let parsed = dsgw_harden::parse_status(status)?;
        if !parsed.gids.contains(&0_u32) {
            return Ok(());
        }
        Err(HardenError::GidZero)
    }

    #[inline]
    fn drop_privileges(&self) -> Result<HardenDrop, HardenError> {
        let report = dsgw_harden::drop_privileges()?;
        Ok(HardenDrop {
            uid: report.uid,
            bounding_cleared: report.bounding_cleared,
        })
    }

    #[inline]
    fn verify(&self, bounding_cleared: bool) -> Result<(), HardenError> {
        let status = fs::read_to_string("/proc/self/status")
            .map_err(|source| HardenError::StatusUnreadable { source })?;
        let parsed = dsgw_harden::parse_status(&status)?;
        dsgw_harden::verify(&parsed, bounding_cleared)?;
        Ok(())
    }

    #[inline]
    fn apply_landlock(
        &self,
        plan: &LandlockPlan,
        mode: HardenLandlockMode,
    ) -> Result<HardenLandlock, HardenError> {
        let outcome = dsgw_harden::apply_landlock(plan, mode)?;
        Ok(HardenLandlock {
            abi: outcome.abi,
            enforced: outcome.enforced,
        })
    }
}

/// The process environment, as a trait object.
///
/// [`RealEnv`] reads the real `/proc/self/status`, writes to the real stdout
/// and stderr, and delegates hardening to [`RealHarden`]. [`TestEnv`] supplies
/// a status fixture, recording `Vec<u8>` writers and [`FakeHarden`].
pub trait Env: Send + Sync {
    /// Reads `/proc/self/status` (or the test fixture).
    ///
    /// # Errors
    ///
    /// The underlying read failure.
    fn read_status(&self) -> io::Result<String>;

    /// The stdout writer.
    fn stdout(&self) -> MutexGuard<'_, Vec<u8>>;

    /// The stderr writer.
    fn stderr(&self) -> MutexGuard<'_, Vec<u8>>;

    /// The hardening delegate.
    fn harden(&self) -> &dyn Harden;

    /// The variables that the `DSGW__` overlay reads. `None`, the default,
    /// means the environment of the process.
    #[inline]
    fn variables(&self) -> Option<HashMap<String, String>> {
        None
    }

    /// Flushes buffered output to the real stdout/stderr.
    ///
    /// The default is a no-op; [`RealEnv`] overrides it to write its buffers
    /// to the process stdout and stderr.
    #[inline]
    fn flush(&self) {}
}

/// The real process environment.
///
/// Buffers stdout and stderr into owned `Vec<u8>` so the [`Env`] trait can
/// hand out [`MutexGuard`]s; [`RealEnv::flush`] writes the buffers to the
/// process stdout and stderr and empties them, at the end of
/// [`cli_main`](crate::cli_main) and when a text must be read at once.
#[derive(Debug)]
pub struct RealEnv {
    /// The hardening delegate.
    harden: RealHarden,
    /// The buffered stdout.
    out: Mutex<Vec<u8>>,
    /// The buffered stderr.
    err: Mutex<Vec<u8>>,
}

impl RealEnv {
    /// A fresh real environment.
    #[must_use]
    #[inline]
    pub const fn new() -> Self {
        Self {
            harden: RealHarden::new(),
            out: Mutex::new(Vec::new()),
            err: Mutex::new(Vec::new()),
        }
    }
}

impl Default for RealEnv {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl Env for RealEnv {
    #[inline]
    fn read_status(&self) -> io::Result<String> {
        fs::read_to_string("/proc/self/status")
    }

    #[inline]
    fn stdout(&self) -> MutexGuard<'_, Vec<u8>> {
        self.out.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[inline]
    fn stderr(&self) -> MutexGuard<'_, Vec<u8>> {
        self.err.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[inline]
    fn harden(&self) -> &dyn Harden {
        &self.harden
    }

    #[inline]
    fn flush(&self) {
        let out = mem::take(&mut *self.stdout());
        let _w1 = io::stdout().write_all(&out);
        let _f1 = io::stdout().flush();
        let err = mem::take(&mut *self.stderr());
        let _w2 = io::stderr().write_all(&err);
        let _f2 = io::stderr().flush();
    }
}

/// A recording hardening fake for [`TestEnv`].
#[derive(Debug)]
#[non_exhaustive]
pub struct FakeHarden {
    /// The recorded calls, in order.
    pub calls: Mutex<Vec<String>>,
    /// The UID reported by [`FakeHarden::drop_privileges`].
    pub drop_uid: u32,
    /// The bounding-cleared flag reported by [`FakeHarden::drop_privileges`].
    pub bounding_cleared: bool,
    /// The ABI reported by [`FakeHarden::apply_landlock`].
    pub landlock_abi: u32,
    /// The rules of the last plan passed to [`FakeHarden::apply_landlock`].
    pub last_plan_rules: Mutex<Vec<LandlockRule>>,
}

impl FakeHarden {
    /// A fresh fake that reports a non-root UID and an enforced ABI 7.
    #[must_use]
    #[inline]
    pub const fn new() -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            drop_uid: 1_000_u32,
            bounding_cleared: false,
            landlock_abi: 7_u32,
            last_plan_rules: Mutex::new(Vec::new()),
        }
    }

    /// Records a call named `name`.
    fn record(&self, name: &str) {
        self.calls
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(name.to_owned());
    }
}

impl Default for FakeHarden {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl Harden for FakeHarden {
    #[inline]
    fn refuse_privileged_identity(&self, status: &str) -> Result<(), HardenError> {
        self.record("refuse_privileged_identity");
        let parsed = dsgw_harden::parse_status(status)?;
        if parsed.uids.contains(&0_u32) {
            return Err(HardenError::Root);
        }
        Ok(())
    }

    #[inline]
    fn check_gid(&self, status: &str) -> Result<(), HardenError> {
        self.record("check_gid");
        let parsed = dsgw_harden::parse_status(status)?;
        if !parsed.gids.contains(&0_u32) {
            return Ok(());
        }
        Err(HardenError::GidZero)
    }

    #[inline]
    fn drop_privileges(&self) -> Result<HardenDrop, HardenError> {
        self.record("drop_privileges");
        Ok(HardenDrop {
            uid: self.drop_uid,
            bounding_cleared: self.bounding_cleared,
        })
    }

    #[inline]
    fn verify(&self, _bounding_cleared: bool) -> Result<(), HardenError> {
        self.record("verify");
        Ok(())
    }

    #[inline]
    fn apply_landlock(
        &self,
        plan: &LandlockPlan,
        _mode: HardenLandlockMode,
    ) -> Result<HardenLandlock, HardenError> {
        self.record("apply_landlock");
        *self
            .last_plan_rules
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = plan.rules();
        Ok(HardenLandlock {
            abi: self.landlock_abi,
            enforced: true,
        })
    }
}

/// The in-process test environment.
///
/// Supplies a `/proc/self/status` fixture, recording stdout/stderr buffers and
/// [`FakeHarden`], so `tests/cli.rs` never drops privileges or applies
/// Landlock to the test process.
#[derive(Debug)]
#[non_exhaustive]
pub struct TestEnv {
    /// The `/proc/self/status` fixture [`Env::read_status`] returns.
    pub status_fixture: String,
    /// The recording stdout buffer.
    pub out: Mutex<Vec<u8>>,
    /// The recording stderr buffer.
    pub err: Mutex<Vec<u8>>,
    /// The recording hardening fake.
    pub harden: FakeHarden,
    /// The variables that the `DSGW__` overlay reads.
    pub variables: HashMap<String, String>,
    /// The length of the stderr buffer at each [`Env::flush`].
    pub flushes: Mutex<Vec<usize>>,
}

impl TestEnv {
    /// A test environment with `status_fixture` and empty buffers.
    #[must_use]
    #[inline]
    pub fn new(status_fixture: &str) -> Self {
        Self {
            status_fixture: status_fixture.to_owned(),
            out: Mutex::new(Vec::new()),
            err: Mutex::new(Vec::new()),
            harden: FakeHarden::new(),
            variables: HashMap::new(),
            flushes: Mutex::new(Vec::new()),
        }
    }

    /// The stdout bytes written so far.
    #[must_use]
    #[inline]
    pub fn stdout_bytes(&self) -> Vec<u8> {
        self.out
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The stderr bytes written so far.
    #[must_use]
    #[inline]
    pub fn stderr_bytes(&self) -> Vec<u8> {
        self.err
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl Env for TestEnv {
    #[inline]
    fn read_status(&self) -> io::Result<String> {
        Ok(self.status_fixture.clone())
    }

    #[inline]
    fn stdout(&self) -> MutexGuard<'_, Vec<u8>> {
        self.out.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[inline]
    fn stderr(&self) -> MutexGuard<'_, Vec<u8>> {
        self.err.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[inline]
    fn harden(&self) -> &dyn Harden {
        &self.harden
    }

    #[inline]
    fn variables(&self) -> Option<HashMap<String, String>> {
        if self.variables.is_empty() {
            None
        } else {
            Some(self.variables.clone())
        }
    }

    #[inline]
    fn flush(&self) {
        let written = self.stderr().len();
        self.flushes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(written);
    }
}

/// The default config path (`run`, §R13).
#[expect(dead_code, reason = "used by later todos (33+)")]
pub(crate) const DEFAULT_CONFIG_PATH: &str = "/etc/dinstar-smpp-gw/config.toml";

/// The default health port (§R11.5).
#[expect(dead_code, reason = "used by later todos (33+)")]
pub(crate) const DEFAULT_HEALTH_PORT: u16 = 9_464_u16;

/// Reads a file to a string, mapping the error to a one-line message.
///
/// # Errors
///
/// [`HardenError::StatusUnreadable`] when the file cannot be read.
#[expect(dead_code, reason = "used by later todos (33+)")]
pub(crate) fn read_file_to_string(path: &Path) -> Result<String, HardenError> {
    fs::read_to_string(path).map_err(|source| HardenError::StatusUnreadable {
        source: io::Error::new(source.kind(), format!("{}: {source}", path.display())),
    })
}

/// The parent directory of `path`, for Landlock write rules.
#[expect(dead_code, reason = "used by later todos (33+)")]
pub(crate) fn parent_dir(path: &Path) -> PathBuf {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
}

/// Writes `text` to a writer, ignoring the error (pre-logging best effort).
#[expect(dead_code, reason = "used by later todos (33+)")]
pub(crate) fn write_line(writer: &mut MutexGuard<'_, Vec<u8>>, text: &str) {
    let _w1 = writer.write_all(text.as_bytes());
    let _w2 = writer.write_all(b"\n");
}
