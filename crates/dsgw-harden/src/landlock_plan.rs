//! Landlock rulesets per subcommand (plan §R10.2).
//!
//! A [`LandlockPlan`] is the operator-independent half of the sandbox: which
//! paths the subcommand needs, read-only or read-write. [`apply_landlock`]
//! turns a plan into a real ruleset on the running kernel. Landlock is best
//! effort by default (the outcome records the ABI that was enforced);
//! [`LandlockMode::Required`] refuses any ruleset that is not fully
//! enforced, so a missing or partial enforcement is a start-up failure.
//!
//! Path rules need existing paths, so the binary creates `instance.data_dir`
//! (mode `0o700`) before calling in, and a missing path is skipped rather
//! than fatal (the plan's "where they exist").

use alloc::fmt;
use std::path::{Path, PathBuf};

use landlock::{
    ABI, Access as _, AccessFs, BitFlags, CompatLevel, Compatible as _, LandlockStatus,
    PathBeneath, PathFd, RestrictSelf, Ruleset, RulesetAttr as _, RulesetCreatedAttr as _,
    RulesetStatus,
};

/// How strictly the Landlock ruleset must be enforced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LandlockMode {
    /// Unsupported features are silently ignored; the outcome records what
    /// was enforced (the default, `instance.landlock = "best-effort"`).
    BestEffort,
    /// A ruleset that is not fully enforced is a start-up failure
    /// (`instance.landlock = "required"`).
    Required,
}

/// Which subcommand is starting, which selects the ruleset (plan §R10.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Subcommand {
    /// Run the daemon.
    Run,
    /// The device probe.
    Probe,
    /// Export the store to an `age` file.
    Export,
    /// Import an `age` file into the store.
    Import,
    /// Show the saved texts of the store or of a backup.
    History,
    /// Validate the configuration and exit.
    CheckConfig,
    /// The container health check: no filesystem access at all.
    Healthcheck,
}

/// One path a ruleset must allow, with the access to grant it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct LandlockRule {
    /// The path the rule covers.
    pub path: PathBuf,
    /// `true` for read-write, `false` for read-only.
    pub read_write: bool,
}

impl LandlockRule {
    /// A read-only rule on `path`.
    #[inline]
    #[must_use]
    pub fn read_only<P>(path: P) -> Self
    where
        P: Into<PathBuf>,
    {
        Self {
            path: path.into(),
            read_write: false,
        }
    }

    /// A read-write rule on `path`.
    #[inline]
    #[must_use]
    pub fn read_write<P>(path: P) -> Self
    where
        P: Into<PathBuf>,
    {
        Self {
            path: path.into(),
            read_write: true,
        }
    }
}

/// The filesystem rules of one subcommand (plan §R10.2).
///
/// Built by the [`LandlockPlan`] builders, which encode the per-subcommand
/// policy; the binary supplies the concrete paths from the configuration.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct LandlockPlan {
    /// Read-only paths: the config file, the secret files, the CA files,
    /// `/etc/resolv.conf`, `/etc/hosts`, `/etc/nsswitch.conf` (where they
    /// exist).
    pub read_only: Vec<PathBuf>,
    /// Read-write paths: `instance.data_dir`, and the output parents.
    pub read_write: Vec<PathBuf>,
    /// `healthcheck` gets no filesystem access at all: an empty ruleset
    /// handling every filesystem access right.
    pub no_filesystem: bool,
}

impl LandlockPlan {
    /// `run`: read-only on the config file, the secret files, the CA files,
    /// `/etc/resolv.conf`, `/etc/hosts`, `/etc/nsswitch.conf` (where they
    /// exist); read-write on `instance.data_dir`.
    #[inline]
    #[must_use]
    pub fn for_run<I>(read_only: I, data_dir: PathBuf) -> Self
    where
        I: IntoIterator<Item = PathBuf>,
    {
        Self {
            read_only: read_only.into_iter().collect(),
            read_write: [data_dir].into(),
            no_filesystem: false,
        }
    }

    /// `probe`: as [`LandlockPlan::for_run`], plus read on `--probe-config`
    /// and read-write on the directory of `--out`.
    #[inline]
    #[must_use]
    pub fn for_probe<I>(read_only: I, data_dir: PathBuf, probe_config: PathBuf, out: &Path) -> Self
    where
        I: IntoIterator<Item = PathBuf>,
    {
        let mut plan = Self::for_run(read_only, data_dir);
        plan.read_only.push(probe_config);
        plan.read_write.push(parent_of(out));
        plan
    }

    /// `export`: as [`LandlockPlan::for_run`], plus write on the parent of
    /// `--out`.
    #[inline]
    #[must_use]
    pub fn for_export<I>(read_only: I, data_dir: PathBuf, out: &Path) -> Self
    where
        I: IntoIterator<Item = PathBuf>,
    {
        let mut plan = Self::for_run(read_only, data_dir);
        plan.read_write.push(parent_of(out));
        plan
    }

    /// `import`: as [`LandlockPlan::for_run`], plus read on `--in` and
    /// `--private-key-file`.
    #[inline]
    #[must_use]
    pub fn for_import<I>(
        read_only: I,
        data_dir: PathBuf,
        input: PathBuf,
        private_key_file: PathBuf,
    ) -> Self
    where
        I: IntoIterator<Item = PathBuf>,
    {
        let mut plan = Self::for_run(read_only, data_dir);
        plan.read_only.push(input);
        plan.read_only.push(private_key_file);
        plan
    }

    /// `check-config`: read-only on the config and secrets, plus write on
    /// the parent directory of `--out` when given.
    #[inline]
    #[must_use]
    pub fn for_check_config<I>(read_only: I, out: Option<PathBuf>) -> Self
    where
        I: IntoIterator<Item = PathBuf>,
    {
        let mut plan = Self {
            read_only: read_only.into_iter().collect(),
            read_write: [].into(),
            no_filesystem: false,
        };
        if let Some(out_path) = out {
            plan.read_write.push(parent_of(&out_path));
        }
        plan
    }

    /// `history`: read-only on the store or backup files it was given,
    /// read-write on `data_dir` when the history reads the live store. A
    /// backup has no `data_dir` and writes nowhere, not even into the working
    /// directory, which may be `/`.
    #[inline]
    #[must_use]
    pub fn for_history<I>(read_only: I, data_dir: Option<PathBuf>) -> Self
    where
        I: IntoIterator<Item = PathBuf>,
    {
        Self {
            read_only: read_only.into_iter().collect(),
            read_write: data_dir.into_iter().collect(),
            no_filesystem: false,
        }
    }

    /// `healthcheck`: no filesystem access at all.
    #[inline]
    #[must_use]
    pub fn healthcheck() -> Self {
        Self {
            read_only: [].into(),
            read_write: [].into(),
            no_filesystem: true,
        }
    }

    /// The plan for `subcommand`, built from the concrete paths.
    ///
    /// The `read_only` argument carries every read-only path the subcommand
    /// needs (config, secrets, CA files, resolver files); the remaining
    /// arguments are the subcommand-specific ones, each `None` when the
    /// subcommand does not take it.
    #[inline]
    #[must_use]
    pub fn build<I>(
        subcommand: Subcommand,
        read_only: I,
        data_dir: Option<PathBuf>,
        probe_config: Option<PathBuf>,
        out: Option<PathBuf>,
        input: Option<PathBuf>,
        private_key_file: Option<PathBuf>,
    ) -> Self
    where
        I: IntoIterator<Item = PathBuf>,
    {
        let paths = read_only.into_iter().collect::<Vec<PathBuf>>();
        let dir = data_dir.clone().unwrap_or_else(|| PathBuf::from("."));
        // The `History` arm is the only consumer of the un-cloned `data_dir`:
        // it is the one subcommand that writes nothing when no `data_dir` was
        // given, so it cannot use the `"."` fallback the other arms take.
        let history_dir = data_dir;
        match subcommand {
            Subcommand::Healthcheck => Self::healthcheck(),
            Subcommand::Run => Self::for_run(paths, dir),
            Subcommand::Probe => Self::for_probe(
                paths,
                dir,
                probe_config.unwrap_or_default(),
                out.as_deref().unwrap_or_else(|| Path::new("")),
            ),
            Subcommand::Export => {
                Self::for_export(paths, dir, out.as_deref().unwrap_or_else(|| Path::new("")))
            }
            Subcommand::Import => Self::for_import(
                paths,
                dir,
                input.unwrap_or_default(),
                private_key_file.unwrap_or_default(),
            ),
            Subcommand::CheckConfig => Self::for_check_config(paths, out),
            // A backup has no `data_dir`: nothing is writable then, and least
            // of all the working directory, which may be `/`. The write paths
            // come from the same `data_dir` every other arm derives `dir`
            // from, so a new arm cannot make the two diverge.
            Subcommand::History => Self::for_history(paths, history_dir),
        }
    }

    /// Every rule of the plan, read-only rules first.
    #[must_use]
    #[inline]
    pub fn rules(&self) -> Vec<LandlockRule> {
        self.read_only
            .iter()
            .map(|path| LandlockRule::read_only(path.clone()))
            .chain(
                self.read_write
                    .iter()
                    .map(|path| LandlockRule::read_write(path.clone())),
            )
            .collect()
    }
}

/// The parent directory of `path`, for Landlock path rules on write targets.
///
/// A path with no parent (a bare file name) resolves to the working
/// directory, which is what the kernel would resolve it against anyway.
fn parent_of(path: &Path) -> PathBuf {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
}

/// What [`apply_landlock`] observed, for the caller to log once a subscriber
/// exists (plan §R10.2: "a best-effort result logs the ABI and status at
/// INFO").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct LandlockOutcome {
    /// The Landlock ABI the running kernel reported, or `0` when the kernel
    /// does not implement Landlock at all.
    pub abi: u32,
    /// Whether the ruleset was enforced.
    pub enforced: bool,
    /// Whether `no_new_privs` was enforced by the ruleset call.
    pub no_new_privs: bool,
}

impl fmt::Display for LandlockOutcome {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "landlock: ABI {}, {}",
            self.abi,
            if self.enforced {
                "enforced"
            } else {
                "not enforced"
            }
        )
    }
}

/// Why [`apply_landlock`] refused to sandbox.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum LandlockError {
    /// The kernel does not enforce the whole ruleset and the mode is
    /// [`LandlockMode::Required`].
    #[error("landlock required but the running kernel does not fully support it")]
    Unsupported,

    /// A ruleset, rule or syscall failed.
    #[error("landlock ruleset failed: {source}")]
    Ruleset {
        /// The underlying `landlock` crate failure.
        #[source]
        source: landlock::RulesetError,
    },

    /// A path rule's file descriptor could not be opened.
    #[error("landlock path rule failed: {source}")]
    Path {
        /// The underlying `landlock` crate failure.
        #[source]
        source: landlock::PathFdError,
    },
}

impl From<landlock::PathFdError> for LandlockError {
    #[inline]
    fn from(source: landlock::PathFdError) -> Self {
        Self::Path { source }
    }
}

/// The filesystem access rights the ruleset handles: every right of ABI v1.
///
/// Read-only rules use the read subset ([`AccessFs::from_read`]); read-write
/// rules use the full set ([`AccessFs::from_all`]), because a read-write path
/// is opened `O_RDWR|O_CREAT` (the store's `instance.lock`) and needs
/// `ReadFile` as well as `WriteFile`. Rights above ABI v1 (`Refer`,
/// `Truncate`, `IoctlDev`, `ResolveUnix`) are not handled, so the kernel does
/// not restrict them and `O_TRUNC` always succeeds.
#[inline]
fn handled_access() -> BitFlags<AccessFs> {
    AccessFs::from_all(ABI::V1)
}

/// The access rights of a rule on `path`: the wanted set, narrowed to the
/// file subset when `path` is not a directory (`AccessFs::ReadDir` is only
/// valid for a directory).
fn rule_access(path: &Path, read_write: bool) -> BitFlags<AccessFs> {
    let wanted = if read_write {
        AccessFs::from_all(ABI::V1)
    } else {
        AccessFs::from_read(ABI::V1)
    };
    if path.is_dir() {
        wanted
    } else {
        wanted & AccessFs::from_file(ABI::V1)
    }
}

/// Applies `plan` to the calling process (plan §R10.1 step 7).
///
/// Needs `no_new_privs`, which [`crate::drop_privileges`] has already set.
/// Nothing after this step reads `/proc`: a Landlock ruleset that handles
/// file reads also denies `/proc/self/status`.
///
/// # Errors
/// [`LandlockError::Unsupported`] when the ruleset is not fully enforced and
/// the mode is [`LandlockMode::Required`]; [`LandlockError::Ruleset`] and
/// [`LandlockError::Path`] when a syscall or path rule fails.
#[inline]
pub fn apply_landlock(
    plan: &LandlockPlan,
    mode: LandlockMode,
) -> Result<LandlockOutcome, LandlockError> {
    // `BestEffort` in both modes, so that the crate reports what it could not
    // enforce; under `Required` the guard below refuses everything but a
    // fully enforced ruleset.
    let mut ruleset = Ruleset::default()
        .set_compatibility(CompatLevel::BestEffort)
        .handle_access(handled_access())
        .map_err(|source| LandlockError::Ruleset { source })?
        .create()
        .map_err(|source| LandlockError::Ruleset { source })?;

    if !plan.no_filesystem {
        // Path rules need existing paths; a missing one is skipped rather
        // than fatal (the plan's "where they exist").
        for rule in plan.rules() {
            let Ok(path_fd) = PathFd::new(&rule.path) else {
                continue;
            };
            let access = rule_access(&rule.path, rule.read_write);
            ruleset = ruleset
                .add_rule(PathBeneath::new(path_fd, access))
                .map_err(|source| LandlockError::Ruleset { source })?;
        }
    }

    let status = ruleset
        .restrict_self()
        .map_err(|source| LandlockError::Ruleset { source })?;
    if unsupported_for_mode(&status.ruleset, mode) {
        return Err(LandlockError::Unsupported);
    }
    // The ruleset status reports the effective ABI of the ruleset call; the
    // domain-less probe reports the kernel's own ABI for the log line.
    let kernel_status = RestrictSelf::default()
        .apply()
        .map_err(|source| LandlockError::Ruleset { source })?;
    Ok(LandlockOutcome {
        abi: abi_version(kernel_status.landlock),
        enforced: status.ruleset == RulesetStatus::FullyEnforced,
        no_new_privs: status.no_new_privs,
    })
}

/// `true` when the mode is [`LandlockMode::Required`] and the ruleset is not
/// fully enforced: a ruleset enforced only in part is refused like none.
#[inline]
pub(crate) fn unsupported_for_mode(status: &RulesetStatus, mode: LandlockMode) -> bool {
    *status != RulesetStatus::FullyEnforced && mode == LandlockMode::Required
}

/// The numeric Landlock ABI version, for logging.
#[inline]
pub(crate) const fn abi_version(status: LandlockStatus) -> u32 {
    match status {
        LandlockStatus::NotEnabled | LandlockStatus::NotImplemented => 0_u32,
        LandlockStatus::Available {
            effective_abi,
            kernel_abi: _,
        } => match effective_abi {
            ABI::Unsupported => 0_u32,
            ABI::V1 => 1_u32,
            ABI::V2 => 2_u32,
            ABI::V3 => 3_u32,
            ABI::V4 => 4_u32,
            ABI::V5 => 5_u32,
            ABI::V6 => 6_u32,
            ABI::V7 => 7_u32,
            ABI::V8 => 8_u32,
            ABI::V9 => 9_u32,
            ABI::V10 | _ => 10_u32,
        },
    }
}
