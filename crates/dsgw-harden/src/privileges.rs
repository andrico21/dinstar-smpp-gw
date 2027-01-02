//! The privilege floor: refuse a privileged identity, drop what is held,
//! and prove the result.
//!
//! Ported from `krb-passwd-ui` `crates/portal/src/privileges.rs` and adapted
//! to plan §R10.1 and the `hardened-linux-daemons` overlay.
//!
//! This module is the only place in the workspace that calls `caps::`,
//! `prctl`, `setrlimit` or `umask` functions (a source guard in the binary
//! crate enforces this).

use std::{fs, io};

pub use caps::CapSet;
use caps::{self, clear};
use nix::sys::{
    prctl::{set_dumpable, set_no_new_privs},
    resource::{Resource, rlim_t, setrlimit},
    stat::{Mode, umask},
};

/// The five capability sets, in the order they are cleared.
///
/// Ambient first: the kernel drops ambient bits when the matching permitted
/// bit goes away, so clearing it explicitly first means the result does not
/// depend on that side effect. Permitted last: once it is empty nothing can
/// be added back to effective, so anything that still needed a capability has
/// already failed by then rather than failing invisibly afterwards.
///
/// Bounding sits between Ambient and Inheritable: dropping the bounding set
/// needs `CAP_SETPCAP` in the effective set, so `Bounding` must be cleared
/// while `Effective` and `Permitted` still hold it.
pub(crate) const CLEAR_ORDER: [CapSet; 5] = [
    CapSet::Ambient,
    CapSet::Bounding,
    CapSet::Inheritable,
    CapSet::Effective,
    CapSet::Permitted,
];

/// Why the process refused to start, or refused to believe it had dropped.
///
/// Typed rather than a formatted `String`: these are security-posture
/// failures, and a caller that can only match on text cannot distinguish
/// "running as root" from "the status file is unreadable" without parsing
/// prose.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PrivilegeError {
    /// `/proc/self/status` could not be read, so nothing can be verified.
    #[error(
        "startup rejected: /proc/self/status is unreadable ({source}); the privilege \
         drop cannot be verified, so it has not happened"
    )]
    StatusUnreadable {
        /// The underlying read failure.
        #[source]
        source: io::Error,
    },

    /// A field this module needs is absent or does not parse.
    ///
    /// Refused rather than defaulted: every default here is the permissive
    /// one.
    #[error("startup rejected: /proc/self/status: {field} is missing or unparsable")]
    MalformedStatus {
        /// The field that could not be read.
        field: &'static str,
    },

    /// Some UID is 0. Owner requirement: prohibited, no excuses.
    #[error(
        "startup rejected: running as root (uid real={real} effective={effective} \
         saved={saved} fs={filesystem}); this service never needs root - launch it \
         with a non-zero UID"
    )]
    RunningAsRoot {
        /// Real UID.
        real: u32,
        /// Effective UID.
        effective: u32,
        /// Saved-set UID.
        saved: u32,
        /// Filesystem UID.
        filesystem: u32,
    },

    /// Some GID is 0: the service never needs the root group.
    #[error(
        "startup rejected: running as gid 0 (gid real={real} effective={effective} \
         saved={saved} fs={filesystem}); the service never needs the root group"
    )]
    RunningAsGidZero {
        /// Real GID.
        real: u32,
        /// Effective GID.
        effective: u32,
        /// Saved-set GID.
        saved: u32,
        /// Filesystem GID.
        filesystem: u32,
    },

    /// `prctl(PR_SET_NO_NEW_PRIVS)` failed.
    #[error("startup rejected: cannot set no_new_privs: {source}")]
    NoNewPrivsRefused {
        /// The underlying `prctl` failure.
        #[source]
        source: nix::Error,
    },

    /// `prctl(PR_SET_DUMPABLE, 0)` failed.
    #[error("startup rejected: cannot clear PR_SET_DUMPABLE: {source}")]
    DumpableRefused {
        /// The underlying `prctl` failure.
        #[source]
        source: nix::Error,
    },

    /// `setrlimit(RLIMIT_CORE, 0)` failed.
    #[error("startup rejected: cannot clear RLIMIT_CORE: {source}")]
    CoreLimitRefused {
        /// The underlying `setrlimit` failure.
        #[source]
        source: nix::Error,
    },

    /// A capability set is non-zero after the drop.
    #[error("startup rejected: {name} is {value:016x} after the drop, expected zero")]
    RetainedCapability {
        /// Which set.
        name: &'static str,
        /// What it still holds.
        value: u64,
    },

    /// The bounding drop reported success and the kernel disagrees.
    #[error("startup rejected: the bounding set drop reported success but CapBnd is {value:016x}")]
    BoundingDropUnverified {
        /// What the bounding set still holds.
        value: u64,
    },

    /// `prctl` returned success and the kernel still reports 0.
    #[error("startup rejected: no_new_privs is still 0 after prctl reported success")]
    NoNewPrivsUnverified,

    /// Threads existed at the drop, so it covered this thread only.
    #[error(
        "startup rejected: {threads} threads exist at the privilege drop, expected 1; \
         capability sets are per-thread, so a drop here would not cover the rest"
    )]
    ThreadsAlreadyRunning {
        /// How many were found.
        threads: u32,
    },
}

/// The parsed subset of `/proc/self/status` this module needs.
///
/// The struct is `#[non_exhaustive]`, so a crate outside this one cannot
/// construct one; [`parse_status`] is the only way to obtain a `Status`, and
/// it refuses anything it cannot fully understand.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Status {
    /// Real, effective, saved-set and filesystem UIDs, in that order.
    pub uids: [u32; 4],
    /// Real, effective, saved-set and filesystem GIDs, in that order.
    pub gids: [u32; 4],
    /// Inheritable, permitted, effective, bounding, ambient.
    pub inheritable: u64,
    /// See [`Status::inheritable`].
    pub permitted: u64,
    /// See [`Status::inheritable`].
    pub effective: u64,
    /// See [`Status::inheritable`].
    pub bounding: u64,
    /// See [`Status::inheritable`].
    pub ambient: u64,
    /// `PR_GET_NO_NEW_PRIVS`, as the kernel reports it.
    pub no_new_privs: bool,
    /// Thread count, which must still be 1 when [`verify`] runs.
    pub threads: u32,
}

/// The full capability mask procfs writes for a process holding every
/// capability: `CAP_LAST_CAP + 1` bits set (40 on the kernels this project
/// targets, so `CAP_CHECKPOINT_RESTORE` is the highest).
pub const FULL_CAP_MASK: u64 = 0x0000_01ff_ffff_ffff_u64;

/// The capability mask of a process holding only `CAP_SETPCAP` (bit 8).
pub const SETPCAP_MASK: u64 = 0x0000_0000_0000_0100_u64;

/// What [`drop_privileges`] observed, for [`verify`] and for the caller to
/// log once a subscriber exists.
///
/// Returned rather than logged here because the drop runs before logging is
/// initialised: refusing root must happen before any operator-named file is
/// opened, or a root process creates it before deciding it should not be
/// running.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct DropReport {
    /// Real UID the process kept. Never zero, or [`refuse_privileged_identity`]
    /// would have failed.
    pub uid: u32,
    /// Whether the bounding set reached zero.
    ///
    /// False on any ordinary host: a non-root process holds no `CAP_SETPCAP`,
    /// so `PR_CAPBSET_DROP` returns `EPERM` and the inherited bounding set
    /// stays. That is not a failure - see [`verify`].
    pub bounding_cleared: bool,
}

/// Refuses a privileged process: any UID of 0 is rejected.
///
/// Runs before any operator-named path is opened. GID 0 is checked later by
/// [`check_gid`].
///
/// # Errors
/// [`PrivilegeError::RunningAsRoot`] naming every UID field, or
/// [`PrivilegeError::StatusUnreadable`] / [`PrivilegeError::MalformedStatus`]
/// when the kernel's own report cannot be obtained.
#[inline]
pub fn refuse_privileged_identity() -> Result<(), PrivilegeError> {
    refuse_identity_from_status(&read_status()?)
}

/// The identity half of [`refuse_privileged_identity`], with the status text
/// as an input so a test can feed it a root status the test process itself
/// is not.
///
/// # Errors
/// [`PrivilegeError::MalformedStatus`] when the text does not parse, or
/// [`PrivilegeError::RunningAsRoot`] naming every UID field.
#[inline]
pub(crate) fn refuse_identity_from_status(text: &str) -> Result<(), PrivilegeError> {
    let before = parse_status(text)?;
    refuse_root(&before)
}

/// Refuses a process with any GID of 0. There is no exception.
///
/// # Errors
/// [`PrivilegeError::RunningAsGidZero`] naming every GID field, or
/// [`PrivilegeError::StatusUnreadable`] / [`PrivilegeError::MalformedStatus`]
/// when the kernel's own report cannot be obtained.
#[inline]
pub fn check_gid() -> Result<(), PrivilegeError> {
    check_gid_from_status(&read_status()?)
}

/// The GID half of [`check_gid`], with the status text as an input so a test
/// can feed it a GID the test process itself does not have.
///
/// # Errors
/// [`PrivilegeError::RunningAsGidZero`] naming every GID field, or
/// [`PrivilegeError::MalformedStatus`] when the text does not parse.
#[inline]
pub(crate) fn check_gid_from_status(text: &str) -> Result<(), PrivilegeError> {
    refuse_gid_zero(&parse_status(text)?)
}

/// Drops every capability set, then sets `no_new_privs`, clears `dumpable`,
/// zeroes `RLIMIT_CORE` and sets the umask to `0o077`.
///
/// Only the capability sets that actually hold something are cleared.
/// Clearing Inheritable, Effective or Permitted goes through `capset`, which
/// the deployed seccomp allowlist does not permit - so on the normal path,
/// where the launcher already dropped everything, this issues no `capset` at
/// all and the profile never has to allow one. Where capabilities really are
/// held, the call is made and [`verify`] decides on the result. An
/// already-empty set counts as cleared: skipping it must not read as a
/// failure to clear it.
///
/// The result is verified by re-reading `/proc/self/status` inside this
/// function; the returned [`DropReport`] carries the observations for the
/// caller to log and for tests to replay against fixtures.
///
/// # Errors
/// [`PrivilegeError`] naming the specific unmet requirement. Every path is
/// fatal: a drop that cannot be verified has not happened.
#[inline]
pub fn drop_privileges() -> Result<DropReport, PrivilegeError> {
    let before = parse_status(&read_status()?)?;
    drop_from_status(&before)
}

/// The drop half of [`drop_privileges`], with the pre-drop status as an
/// input so a test can feed it a state the test process itself is not in.
///
/// # Errors
/// [`PrivilegeError`] naming the first unmet requirement; every path is
/// fatal.
#[inline]
pub(crate) fn drop_from_status(before: &Status) -> Result<DropReport, PrivilegeError> {
    refuse_root(before)?;

    let mut bounding_cleared = true;
    for set in CLEAR_ORDER {
        if held(before, set) == 0_u64 {
            continue;
        }
        // `CapSet` implements no `PartialEq`, so the bounding entry is
        // identified by matching rather than comparing.
        let is_bounding = matches!(set, CapSet::Bounding);
        if clear(None, set).is_err() && is_bounding {
            bounding_cleared = false;
        }
    }

    set_no_new_privs().map_err(|source| PrivilegeError::NoNewPrivsRefused { source })?;
    set_dumpable(false).map_err(|source| PrivilegeError::DumpableRefused { source })?;
    // 32 bits wide with glibc on 32-bit processors, 64 bits elsewhere.
    let none: rlim_t = 0;
    setrlimit(Resource::RLIMIT_CORE, none, none)
        .map_err(|source| PrivilegeError::CoreLimitRefused { source })?;
    let _: Mode = umask(Mode::from_bits_truncate(0o077_u32));

    let after = parse_status(&read_status()?)?;
    verify(&after, bounding_cleared)?;

    Ok(DropReport {
        uid: first_uid(&after),
        bounding_cleared,
    })
}

/// The security decision, made from the kernel's own report.
///
/// `bounding` is checked only when the drop succeeded. On an ordinary host a
/// non-root process inherits the full bounding set and holds no `CAP_SETPCAP`
/// to shed it, so requiring zero would refuse to start everywhere outside a
/// capability-dropping container. It is also not a privilege the process
/// holds: the bounding set caps what an `execve`d file could gain, and
/// `no_new_privs` makes file capabilities and setuid bits inert on `execve`
/// regardless. A source guard forbids `std::process::Command` in this crate,
/// so no `execve` happens at all.
///
/// # Errors
/// [`PrivilegeError`] naming the first unmet requirement.
#[inline]
pub fn verify(status: &Status, bounding_cleared: bool) -> Result<(), PrivilegeError> {
    refuse_root(status)?;

    for (name, value) in [
        ("CapPrm", status.permitted),
        ("CapEff", status.effective),
        ("CapInh", status.inheritable),
        ("CapAmb", status.ambient),
    ] {
        if value != 0_u64 {
            return Err(PrivilegeError::RetainedCapability { name, value });
        }
    }

    if bounding_cleared && status.bounding != 0_u64 {
        return Err(PrivilegeError::BoundingDropUnverified {
            value: status.bounding,
        });
    }

    if !status.no_new_privs {
        return Err(PrivilegeError::NoNewPrivsUnverified);
    }

    if status.threads != 1_u32 {
        return Err(PrivilegeError::ThreadsAlreadyRunning {
            threads: status.threads,
        });
    }

    Ok(())
}

/// Parses the fields this module needs, refusing anything incomplete.
///
/// Split from the read so it is testable against captured fixtures: the
/// states worth asserting (a bare host with a full bounding set, a container
/// with none, a root process) cannot all be produced by the test runner.
///
/// # Errors
/// A message naming the first field that is missing or unparsable. A
/// partially understood status file is refused rather than defaulted,
/// because every default here is the permissive one.
#[inline]
pub fn parse_status(text: &str) -> Result<Status, PrivilegeError> {
    let mut uids: Option<[u32; 4]> = None;
    let mut gids: Option<[u32; 4]> = None;
    let mut masks: [Option<u64>; 5] = [None; 5];
    let mut no_new_privs: Option<bool> = None;
    let mut threads: Option<u32> = None;

    for line in text.lines() {
        let Some((key, raw_value)) = line.split_once(':') else {
            continue;
        };
        let value = raw_value.trim();
        match key {
            "Uid" => uids = parse_ids(value),
            "Gid" => gids = parse_ids(value),
            "CapInh" => masks = with_mask(masks, 0, value),
            "CapPrm" => masks = with_mask(masks, 1, value),
            "CapEff" => masks = with_mask(masks, 2, value),
            "CapBnd" => masks = with_mask(masks, 3, value),
            "CapAmb" => masks = with_mask(masks, 4, value),
            // Exactly "0" or "1". `value == "1"` would silently read "banana",
            // "2" and "" as "not set", which is the permissive direction on
            // the one field that is a hard owner requirement.
            "NoNewPrivs" => {
                no_new_privs = match value {
                    "0" => Some(false),
                    "1" => Some(true),
                    _ => None,
                };
            }
            "Threads" => {
                threads = decimal(value).and_then(|parsed| u32::try_from(parsed).ok());
            }
            _ => {}
        }
    }

    let [inheritable, permitted, effective, bounding, ambient] = masks;
    let missing = |field: &'static str| PrivilegeError::MalformedStatus { field };

    Ok(Status {
        uids: uids.ok_or_else(|| missing("Uid"))?,
        gids: gids.ok_or_else(|| missing("Gid"))?,
        inheritable: inheritable.ok_or_else(|| missing("CapInh"))?,
        permitted: permitted.ok_or_else(|| missing("CapPrm"))?,
        effective: effective.ok_or_else(|| missing("CapEff"))?,
        bounding: bounding.ok_or_else(|| missing("CapBnd"))?,
        ambient: ambient.ok_or_else(|| missing("CapAmb"))?,
        no_new_privs: no_new_privs.ok_or_else(|| missing("NoNewPrivs"))?,
        threads: threads.ok_or_else(|| missing("Threads"))?,
    })
}

/// What a given set currently holds, so an already-empty set can be skipped.
#[inline]
#[must_use]
pub const fn held(status: &Status, set: CapSet) -> u64 {
    match set {
        CapSet::Ambient => status.ambient,
        CapSet::Bounding => status.bounding,
        CapSet::Inheritable => status.inheritable,
        CapSet::Effective => status.effective,
        CapSet::Permitted => status.permitted,
    }
}

/// The real UID, which [`Status`] guarantees is present.
const fn first_uid(status: &Status) -> u32 {
    // Indexing is denied workspace-wide; the array is fixed-size and
    // `parse_status` refuses anything that does not fill it.
    let [real, ..] = status.uids;
    real
}

/// Reads `/proc/self/status`.
///
/// # Errors
/// [`PrivilegeError::StatusUnreadable`] when the file cannot be read.
fn read_status() -> Result<String, PrivilegeError> {
    fs::read_to_string("/proc/self/status")
        .map_err(|source| PrivilegeError::StatusUnreadable { source })
}

/// Refuses a process whose UID set contains 0.
///
/// # Errors
/// [`PrivilegeError::RunningAsRoot`] naming every UID field.
pub(crate) fn refuse_root(status: &Status) -> Result<(), PrivilegeError> {
    if status.uids.contains(&0_u32) {
        let [real, effective, saved, filesystem] = status.uids;
        return Err(PrivilegeError::RunningAsRoot {
            real,
            effective,
            saved,
            filesystem,
        });
    }
    Ok(())
}

/// Refuses a process whose GID set contains 0.
///
/// # Errors
/// [`PrivilegeError::RunningAsGidZero`] naming every GID field.
pub(crate) fn refuse_gid_zero(status: &Status) -> Result<(), PrivilegeError> {
    if status.gids.contains(&0_u32) {
        let [real, effective, saved, filesystem] = status.gids;
        return Err(PrivilegeError::RunningAsGidZero {
            real,
            effective,
            saved,
            filesystem,
        });
    }
    Ok(())
}

/// Decimal, as the kernel writes it.
///
/// `str::parse` additionally accepts a leading `+` and any Unicode decimal
/// digit; procfs emits neither, so accepting them means accepting input this
/// file did not produce.
pub(crate) fn decimal(value: &str) -> Option<u64> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

/// Lowercase hex of exactly the width procfs uses for a capability mask.
pub(crate) fn capability_mask(value: &str) -> Option<u64> {
    if value.len() != 16_usize
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return None;
    }
    u64::from_str_radix(value, 16_u32).ok()
}

/// Four whitespace-separated decimal ids, as the kernel writes them.
fn parse_ids(value: &str) -> Option<[u32; 4]> {
    let mut parsed = [0_u32; 4];
    let mut fields = value.split_whitespace();
    for slot in &mut parsed {
        *slot = decimal(fields.next()?).and_then(|id| u32::try_from(id).ok())?;
    }
    // A fifth field would mean the format changed under us, which is exactly
    // the case where guessing is wrong.
    if fields.next().is_some() {
        return None;
    }
    Some(parsed)
}

/// Stores the parsed mask of one capability set at `index`.
fn with_mask(mut masks: [Option<u64>; 5], index: usize, value: &str) -> [Option<u64>; 5] {
    if let Some(slot) = masks.get_mut(index) {
        *slot = capability_mask(value);
    }
    masks
}
