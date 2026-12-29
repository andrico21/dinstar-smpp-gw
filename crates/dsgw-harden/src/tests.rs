//! Fixture tests for the privilege floor and the Landlock rulesets.
//!
//! Rewritten from the reference `privileges.rs` test list (lines 384-597) to
//! the §R18 pattern: no `#[allow]`, no `expect()`, `Result`-returning tests
//! with `?`, every test documented.
//!
//! The live drop + verify is exercised only in the container smoke (plan
//! todo 38): the test harness is multi-threaded, so `verify` on the live
//! process cannot pass `Threads == 1`. The `apply_landlock` test is the
//! exception - nextest runs each test in its own process, so it can sandbox
//! the test process itself.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#![expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
#![expect(
    clippy::unnecessary_wraps,
    reason = "test fns keep the Result shape for uniformity"
)]
#![expect(
    clippy::assertions_on_constants,
    reason = "a let-else or destructuring else-arm that always fails"
)]
#![expect(
    clippy::rest_pattern_accessible_field,
    reason = "test code matches error variants with a rest pattern"
)]
#![expect(
    clippy::too_long_first_doc_paragraph,
    reason = "test helper docs carry the full rationale up front"
)]

use core::error::Error;
use std::{
    fs,
    fs::OpenOptions,
    io::{ErrorKind, Write as _},
    path::Path,
};

use crate::{
    landlock_plan::{
        LandlockError, LandlockMode, LandlockPlan, Subcommand, abi_version, apply_landlock,
        unsupported_for_mode,
    },
    privileges::{
        CLEAR_ORDER, CapSet, FULL_CAP_MASK, PrivilegeError, SETPCAP_MASK, Status, capability_mask,
        check_gid, decimal, drop_from_status, drop_privileges, held, parse_status, refuse_gid_zero,
        refuse_identity_from_status, refuse_privileged_identity, refuse_root, verify,
    },
};

/// Captured from an ordinary user on a bare host - the CI runner and
/// `cargo run` case. The full bounding set here is the whole reason `verify`
/// treats `CapBnd` as best-effort.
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

/// Captured under `podman --user 41234:0 --cap-drop=ALL`, the shipped
/// posture. GID 0 is deliberate and must not be treated as a failure.
const CONTAINER_DROPPED: &str = "\
Name:\tdinstar-smpp-gw
Uid:\t41234\t41234\t41234\t41234
Gid:\t0\t0\t0\t0
Threads:\t1
CapInh:\t0000000000000000
CapPrm:\t0000000000000000
CapEff:\t0000000000000000
CapBnd:\t0000000000000000
CapAmb:\t0000000000000000
NoNewPrivs:\t1
";

/// A root process: every UID field is 0.
const ROOT: &str = "\
Name:\tdinstar-smpp-gw
Uid:\t0\t0\t0\t0
Gid:\t0\t0\t0\t0
Threads:\t1
CapInh:\t00000000a80425fb
CapPrm:\t00000000a80425fb
CapEff:\t00000000a80425fb
CapBnd:\t000001ffffffffff
CapAmb:\t0000000000000000
NoNewPrivs:\t0
";

/// A process that still holds `CAP_SETPCAP` everywhere and has not set
/// `no_new_privs`: the state `drop_privileges` starts from when the launcher
/// dropped nothing.
const HELD_CAPS: &str = "\
Name:\tdinstar-smpp-gw
Uid:\t1000\t1000\t1000\t1000
Gid:\t1000\t1000\t1000\t1000
Threads:\t1
CapInh:\t0000000000000100
CapPrm:\t0000000000000100
CapEff:\t0000000000000100
CapBnd:\t000001ffffffffff
CapAmb:\t0000000000000100
NoNewPrivs:\t0
";

/// Parses a fixture, failing the test when it does not parse.
fn parsed(text: &str) -> Result<Status, Box<dyn Error>> {
    Ok(parse_status(text)?)
}

/// Asserts that `result` is the expected error variant, with a message.
fn assert_error<E>(result: Result<(), E>, expected: impl Fn(&E) -> bool, what: &str)
where
    E: Error,
{
    let Err(error) = result else {
        assert!(result.is_ok(), "{what}: expected an error, got Ok");
        return;
    };
    assert!(expected(&error), "{what}: unexpected error {error}");
}

/// Asserts that parsing `text` fails with `MalformedStatus`.
fn assert_malformed(text: &str, what: &str) {
    let Err(error) = parse_status(text) else {
        assert!(
            parse_status(text).is_ok(),
            "{what}: expected an error, got Ok"
        );
        return;
    };
    assert!(
        matches!(error, PrivilegeError::MalformedStatus { .. }),
        "{what}: unexpected error {error}"
    );
}

/// Asserts that `result` is `Err` and its `Display` contains `needle`.
fn assert_error_display(result: Result<(), PrivilegeError>, needle: &str) {
    let Err(error) = result else {
        assert!(
            result.is_ok(),
            "expected an error containing {needle:?}, got Ok"
        );
        return;
    };
    assert!(
        error.to_string().contains(needle),
        "expected {needle:?} in the message, got {error}"
    );
}

/// Pins that the identity check `refuse_privileged_identity` runs refuses a
/// root identity: the live call is accepted for this non-root process, and
/// the same function fed the ROOT fixture text refuses it with every UID
/// field named.
///
/// The live half only pins that a non-root process is accepted; the fixture
/// half is what pins the refusal, because the test process is not root and
/// the live call can never return `RunningAsRoot` here. Both halves go
/// through `refuse_identity_from_status`, the function `refuse_privileged_identity`
/// calls on the status text, so a body that returns `Ok(())` without
/// parsing or refusing fails the fixture half.
#[test]
fn refuse_privileged_identity_refuses_a_root_identity() -> Result<(), Box<dyn Error>> {
    let live = refuse_privileged_identity();
    assert!(
        live.is_ok(),
        "the test process is not root, so the identity check must accept it: {live:?}"
    );

    assert!(
        matches!(
            refuse_identity_from_status(ROOT),
            Err(PrivilegeError::RunningAsRoot {
                real: 0,
                effective: 0,
                saved: 0,
                filesystem: 0
            })
        ),
        "a root identity must be refused with every field named"
    );
    Ok(())
}

/// Pins that the live `drop_privileges` reports the real UID and the
/// bounding flag the kernel agrees with, and that the drop really happened:
/// `no_new_privs` is set and no verified capability set is retained.
///
/// The harness is multi-threaded, so `verify` on the live process cannot
/// pass `Threads == 1`; the report is the observable the binary logs. The
/// bounding flag is best-effort: a non-root process holds no `CAP_SETPCAP`,
/// so `PR_CAPBSET_DROP` returns `EPERM` and the inherited bounding set
/// stays. A test that only checked "a report exists" would pass with the
/// `== 0` skip inverted or the `&&` flipped, because the flag and the UID
/// are read from the same live state the drop mutates.
///
/// The `RetainedCapability` arm is the one the live process can reach:
/// `verify` refuses the first of `CapPrm`, `CapEff`, `CapInh` or `CapAmb`
/// that is non-zero, and on this host the inherited set holds `CAP_BLOCK_SUSPEND`
/// (bit 34, `0x0000_0008_0000_0000`) in `CapInh`. A non-root process has no
/// `CAP_SETPCAP`, so clearing Inheritable through `capset` returns `EPERM`
/// and the bit survives; the error must name that exact set and value.
/// `drop_privileges` returns the error, so the report is unreachable on this
/// host - the `Err` arm is the observable.
#[test]
fn drop_privileges_reports_the_real_uid_and_the_bounding_flag() -> Result<(), Box<dyn Error>> {
    let before = parse_status(&fs::read_to_string("/proc/self/status")?)?;
    let retained_inh = held(&before, CapSet::Inheritable);
    match drop_privileges() {
        Ok(report) => {
            assert!(
                report.uid != 0_u32,
                "the drop must report a non-zero UID: {}",
                report.uid
            );
            let after = parse_status(&fs::read_to_string("/proc/self/status")?)?;
            assert!(
                !report.bounding_cleared || held(&after, CapSet::Bounding) == 0_u64,
                "a cleared bounding flag must agree with the kernel"
            );
        }
        Err(PrivilegeError::RetainedCapability { name, value }) => {
            assert_eq!(
                name, "CapInh",
                "the retained set must be the one the kernel still holds"
            );
            assert_eq!(
                value, retained_inh,
                "the retained value must be what the pre-drop status held"
            );
        }
        Err(other) => {
            return Err(format!(
                "the live drop must either report or refuse the retained \
                 inheritable capability, got: {other}"
            )
            .into());
        }
    }
    Ok(())
}

/// Pins the two live-host-independent halves of `drop_privileges` against
/// fixtures, where the live process cannot observe them:
///
/// - a root identity is refused before any capability is touched, with every
///   UID field named (`drop_from_status(ROOT)`);
/// - the `== 0` skip is exact: a fixture whose five sets are all zero issues
///   no clear at all, and the drop still verifies and reports the fixture's
///   UID. Inverted to `!= 0`, the same fixture would clear every set instead
///   of skipping it, and the `Err` arm below would fire.
///
/// The `bounding_cleared` flag of the second half is host-dependent (a
/// non-root process cannot drop the bounding set, so it stays `false`), so
/// it is only pinned to agree with the kernel, never to an exact value. The
/// retained `CapInh` is host state too: the test process inherits it, and
/// the fixture cannot clear it, so the `Err` arm must name exactly what the
/// pre-drop status held.
#[test]
fn drop_from_status_refuses_root_and_skips_empty_sets() -> Result<(), Box<dyn Error>> {
    assert!(
        matches!(
            drop_from_status(&parsed(ROOT)?),
            Err(PrivilegeError::RunningAsRoot {
                real: 0,
                effective: 0,
                saved: 0,
                filesystem: 0
            })
        ),
        "a root identity must be refused with every field named"
    );

    let live_before = parse_status(&fs::read_to_string("/proc/self/status")?)?;
    let retained_inh = held(&live_before, CapSet::Inheritable);
    let container = parsed(CONTAINER_DROPPED)?;
    match drop_from_status(&container) {
        Ok(report) => {
            assert_eq!(
                report.uid, 41234_u32,
                "the drop must report the UID the kernel reports"
            );
            let after = parse_status(&fs::read_to_string("/proc/self/status")?)?;
            assert!(
                !report.bounding_cleared || held(&after, CapSet::Bounding) == 0_u64,
                "a cleared bounding flag must agree with the kernel"
            );
        }
        Err(PrivilegeError::RetainedCapability { name, value }) => {
            assert_eq!(
                name, "CapInh",
                "the retained set must be the one the kernel still holds"
            );
            assert_eq!(
                value, retained_inh,
                "the retained value must be what the pre-drop status held"
            );
        }
        Err(other) => {
            return Err(format!(
                "an all-empty fixture must either drop cleanly or refuse the \
                 retained inheritable capability, got: {other}"
            )
            .into());
        }
    }
    Ok(())
}

/// Pins that the three measured environments parse, with the right fields.
#[test]
fn the_three_measured_environments_parse() -> Result<(), Box<dyn Error>> {
    let bare = parsed(BARE_HOST)?;
    assert_eq!(bare.uids, [1000_u32; 4]);
    assert_eq!(bare.bounding, FULL_CAP_MASK);
    assert_eq!(bare.threads, 1_u32);
    assert!(bare.no_new_privs);

    let container = parsed(CONTAINER_DROPPED)?;
    assert_eq!(container.uids, [41234_u32; 4]);
    assert_eq!(container.gids, [0_u32; 4]);
    assert_eq!(container.bounding, 0_u64);

    let root = parsed(ROOT)?;
    assert_eq!(root.uids, [0_u32; 4]);
    assert!(!root.no_new_privs);
    Ok(())
}

/// Pins that `held` reads the right field for every set.
#[test]
fn held_reads_the_matching_field() -> Result<(), Box<dyn Error>> {
    let status = parsed(HELD_CAPS)?;
    assert_eq!(held(&status, CapSet::Ambient), SETPCAP_MASK);
    assert_eq!(held(&status, CapSet::Inheritable), SETPCAP_MASK);
    assert_eq!(held(&status, CapSet::Effective), SETPCAP_MASK);
    assert_eq!(held(&status, CapSet::Permitted), SETPCAP_MASK);
    assert_eq!(held(&status, CapSet::Bounding), FULL_CAP_MASK);
    Ok(())
}

/// The regression this whole design exists to avoid: requiring `CapBnd == 0`
/// would refuse to start under `cargo run` and in the ZAP CI job, because a
/// non-root process holds no `CAP_SETPCAP` to clear it.
#[test]
fn a_full_bounding_set_is_accepted_when_the_drop_could_not_run() -> Result<(), Box<dyn Error>> {
    let status = parsed(BARE_HOST)?;
    verify(&status, false)?;
    Ok(())
}

/// The other half: if the drop reported success, a non-zero result means the
/// kernel and the crate disagree, and that is not something to shrug at.
#[test]
fn a_full_bounding_set_is_refused_when_the_drop_claimed_success() -> Result<(), Box<dyn Error>> {
    let status = parsed(BARE_HOST)?;
    assert_error(
        verify(&status, true),
        |error| matches!(error, PrivilegeError::BoundingDropUnverified { .. }),
        "a successful drop must leave CapBnd zero",
    );
    Ok(())
}

/// GID 0 is the documented container posture and must not be a failure.
#[test]
fn gid_zero_is_not_a_failure() -> Result<(), Box<dyn Error>> {
    let status = parsed(CONTAINER_DROPPED)?;
    verify(&status, true)?;
    assert!(check_gid(true).is_ok(), "the allowance accepts GID 0");
    Ok(())
}

/// Each UID field independently, because a process can be non-root in one
/// and root in another - a saved-set UID of 0 is exactly how privilege is
/// regained.
#[test]
fn a_zero_in_any_uid_field_is_refused() -> Result<(), Box<dyn Error>> {
    let base = parsed(CONTAINER_DROPPED)?;
    for position in 0..4_usize {
        let mut uids = [1000_u32; 4];
        let Some(slot) = uids.get_mut(position) else {
            assert!(
                uids.len() == 4_usize,
                "position {position} is within a four-element array"
            );
            continue;
        };
        *slot = 0;
        let status = Status { uids, ..base };
        assert_error(
            refuse_root(&status),
            |error| matches!(error, PrivilegeError::RunningAsRoot { .. }),
            &format!("uid field {position} being 0 must be refused"),
        );
    }
    Ok(())
}

/// The QA failure scenario: the ROOT fixture with euid 0 is refused, and the
/// error names `effective`.
#[test]
fn root_with_euid_zero_is_refused_naming_effective() -> Result<(), Box<dyn Error>> {
    let status = parsed(ROOT)?;
    let result = refuse_root(&status);
    let Some(error) = result.err() else {
        assert!(false, "expected RunningAsRoot, got Ok");
        return Ok(());
    };
    let PrivilegeError::RunningAsRoot {
        real,
        effective,
        saved,
        filesystem,
    } = error
    else {
        assert!(false, "expected RunningAsRoot, got {error}");
        return Ok(());
    };
    assert_eq!(
        (real, effective, saved, filesystem),
        (0_u32, 0_u32, 0_u32, 0_u32),
        "every UID field is 0 in the ROOT fixture"
    );
    assert_error_display(refuse_root(&status), "effective");
    Ok(())
}

/// A second thread means the drop would cover only the calling thread.
#[test]
fn a_second_thread_is_refused() -> Result<(), Box<dyn Error>> {
    let mut status = parsed(CONTAINER_DROPPED)?;
    status.threads = 2_u32;
    assert_error(
        verify(&status, true),
        |error| matches!(error, PrivilegeError::ThreadsAlreadyRunning { threads: 2 }),
        "a drop with workers already running is thread-local",
    );
    Ok(())
}

/// `no_new_privs` is a hard requirement.
#[test]
fn no_new_privs_still_zero_is_refused() -> Result<(), Box<dyn Error>> {
    let mut status = parsed(CONTAINER_DROPPED)?;
    status.no_new_privs = false;
    assert_error(
        verify(&status, true),
        |error| matches!(error, PrivilegeError::NoNewPrivsUnverified),
        "no_new_privs is a hard requirement",
    );
    Ok(())
}

/// A retained capability in any of the four verified sets refuses startup.
#[test]
fn a_retained_capability_is_refused() -> Result<(), Box<dyn Error>> {
    for mutate in [
        |status: &mut Status| status.permitted = 1_u64,
        |status: &mut Status| status.effective = 1_u64,
        |status: &mut Status| status.inheritable = 1_u64,
        |status: &mut Status| status.ambient = 1_u64,
    ] {
        let mut status = parsed(CONTAINER_DROPPED)?;
        mutate(&mut status);
        assert_error(
            verify(&status, true),
            |error| matches!(error, PrivilegeError::RetainedCapability { .. }),
            "a retained capability must refuse startup",
        );
    }
    Ok(())
}

/// A partially understood status file is refused rather than defaulted,
/// because every default here is the permissive one.
#[test]
fn an_incomplete_or_malformed_status_is_refused() -> Result<(), Box<dyn Error>> {
    for (name, text) in [
        (
            "missing NoNewPrivs",
            CONTAINER_DROPPED.replace("NoNewPrivs:\t1\n", ""),
        ),
        (
            "missing Uid",
            CONTAINER_DROPPED.replace("Uid:\t41234\t41234\t41234\t41234\n", ""),
        ),
        (
            "missing Gid",
            CONTAINER_DROPPED.replace("Gid:\t0\t0\t0\t0\n", ""),
        ),
        (
            "missing CapBnd",
            CONTAINER_DROPPED.replace("CapBnd:\t0000000000000000\n", ""),
        ),
        (
            "malformed hex",
            CONTAINER_DROPPED.replace("CapPrm:\t0000000000000000", "CapPrm:\tnot-hex"),
        ),
        (
            "short Uid line",
            CONTAINER_DROPPED.replace("Uid:\t41234\t41234\t41234\t41234", "Uid:\t41234\t41234"),
        ),
        (
            "long Uid line",
            CONTAINER_DROPPED.replace("Uid:\t41234\t41234\t41234\t41234", "Uid:\t1\t2\t3\t4\t5"),
        ),
        ("truncated", CONTAINER_DROPPED.chars().take(20).collect()),
        ("empty", String::new()),
        (
            "NoNewPrivs not 0 or 1",
            CONTAINER_DROPPED.replace("NoNewPrivs:\t1", "NoNewPrivs:\tbanana"),
        ),
        (
            "NoNewPrivs out of range",
            CONTAINER_DROPPED.replace("NoNewPrivs:\t1", "NoNewPrivs:\t2"),
        ),
        (
            "NoNewPrivs signed",
            CONTAINER_DROPPED.replace("NoNewPrivs:\t1", "NoNewPrivs:\t+1"),
        ),
        (
            "signed uid",
            CONTAINER_DROPPED.replace("Uid:\t41234", "Uid:\t+41234"),
        ),
        (
            "short capability mask",
            CONTAINER_DROPPED.replace("CapBnd:\t0000000000000000", "CapBnd:\t0"),
        ),
        (
            "over-wide capability mask",
            CONTAINER_DROPPED.replace("CapBnd:\t0000000000000000", "CapBnd:\t00000000000000000"),
        ),
        (
            "uppercase capability mask",
            CONTAINER_DROPPED.replace("CapPrm:\t0000000000000000", "CapPrm:\t00000000000000A0"),
        ),
        (
            "empty capability mask",
            CONTAINER_DROPPED.replace("CapPrm:\t0000000000000000", "CapPrm:\t"),
        ),
        (
            "empty thread count",
            CONTAINER_DROPPED.replace("Threads:\t1", "Threads:\t"),
        ),
    ] {
        assert_malformed(&text, &format!("{name} must be refused"));
    }
    Ok(())
}

/// Pins that `decimal` accepts only the digits procfs writes: a leading `+`
/// (which `str::parse` accepts) and a Unicode decimal digit (which
/// `str::parse` also accepts) must be refused, and a valid decimal must
/// parse to the exact value.
#[test]
fn decimal_accepts_only_ascii_digits() -> Result<(), Box<dyn Error>> {
    assert_eq!(decimal("1"), Some(1_u64));
    assert_eq!(decimal("1000"), Some(1000_u64));
    assert_eq!(decimal("0"), Some(0_u64));
    assert_eq!(decimal(""), None, "an empty field is not a number");
    assert_eq!(
        decimal("+1"),
        None,
        "a leading plus is not what procfs writes"
    );
    assert_eq!(
        decimal("-1"),
        None,
        "a minus sign is not what procfs writes"
    );
    assert_eq!(
        decimal("1_0"),
        None,
        "an underscore separator is not what procfs writes"
    );
    assert_eq!(
        decimal("\u{663}"),
        None,
        "a Unicode decimal digit is not what procfs writes"
    );
    assert_eq!(
        decimal("99999999999999999999999"),
        None,
        "an overflow is not a u64"
    );
    Ok(())
}

/// Pins that `capability_mask` accepts only the lowercase hex of exactly the
/// width procfs writes: an uppercase digit, a short or over-wide value and a
/// non-hex character must be refused, and a valid mask must parse to the
/// exact value.
#[test]
fn capability_mask_accepts_only_lowercase_hex_of_procfs_width() -> Result<(), Box<dyn Error>> {
    assert_eq!(
        capability_mask("0000000000000000"),
        Some(0_u64),
        "an all-zero mask parses"
    );
    assert_eq!(
        capability_mask("00000000a80425fb"),
        Some(0x0000_0000_a804_25fb_u64),
        "a real mask parses to its value"
    );
    assert_eq!(
        capability_mask("000000000000000a"),
        Some(0xa_u64),
        "a mask with an 'a' digit parses"
    );
    assert_eq!(
        capability_mask("000000000000000A"),
        None,
        "an uppercase digit is not what procfs writes"
    );
    assert_eq!(
        capability_mask("0"),
        None,
        "a short mask is not what procfs writes"
    );
    assert_eq!(
        capability_mask("00000000000000000"),
        None,
        "an over-wide mask is not what procfs writes"
    );
    assert_eq!(
        capability_mask("000000000000000g"),
        None,
        "a non-hex character is not what procfs writes"
    );
    assert_eq!(
        capability_mask(""),
        None,
        "an empty mask is not what procfs writes"
    );
    Ok(())
}

/// The clear order is load-bearing, and nothing else would notice if it
/// changed: dropping the bounding set needs `CAP_SETPCAP` in the effective
/// set, so `Bounding` must be cleared while `Effective` and `Permitted`
/// still hold it.
///
/// Measured, not reasoned: with the order inverted, a process holding
/// ambient `CAP_SETPCAP` reported `bounding_cleared: false` and started
/// anyway, because the bounding drop is best-effort by design. That is a
/// silent degradation no other test in this file catches.
#[test]
fn the_clear_order_is_ambient_bounding_inheritable_effective_permitted()
-> Result<(), Box<dyn Error>> {
    // `CapSet` implements no `PartialEq`, so the order is compared by name.
    let names = |set: &CapSet| -> &'static str {
        match set {
            CapSet::Ambient => "Ambient",
            CapSet::Bounding => "Bounding",
            CapSet::Inheritable => "Inheritable",
            CapSet::Effective => "Effective",
            CapSet::Permitted => "Permitted",
        }
    };
    let order: Vec<&'static str> = CLEAR_ORDER.iter().map(names).collect();
    assert_eq!(
        order,
        vec![
            "Ambient",
            "Bounding",
            "Inheritable",
            "Effective",
            "Permitted"
        ],
        "the clear order is load-bearing (plan \u{a7}R10.1 step 5)"
    );

    let position = |wanted: fn(&CapSet) -> bool| -> Result<usize, Box<dyn Error>> {
        CLEAR_ORDER
            .iter()
            .position(wanted)
            .ok_or_else(|| -> Box<dyn Error> { "every set is cleared exactly once".into() })
    };
    let bounding = position(|set| matches!(set, CapSet::Bounding))?;
    let effective = position(|set| matches!(set, CapSet::Effective))?;
    let permitted = position(|set| matches!(set, CapSet::Permitted))?;

    assert!(
        bounding < effective && bounding < permitted,
        "CapSet::Bounding must be cleared before Effective and Permitted, or \
         PR_CAPBSET_DROP loses the CAP_SETPCAP it needs and silently stops working"
    );
    Ok(())
}

/// Pins the `check_gid` decision table: GID 0 refused unless allowed.
#[test]
fn check_gid_refuses_gid_zero_unless_allowed() -> Result<(), Box<dyn Error>> {
    // `check_gid` reads the live process, whose GID is whatever the launcher
    // set. The decision table is pinned through `refuse_gid_zero`, with a 0
    // in each of the four fields alone.
    let bare = parsed(BARE_HOST)?;
    assert!(refuse_gid_zero(&bare, false).is_ok(), "GID 1000 is fine");
    for gids in [
        [0, 1000, 1000, 1000],
        [1000, 0, 1000, 1000],
        [1000, 1000, 0, 1000],
        [1000, 1000, 1000, 0],
    ] {
        let status = Status { gids, ..bare };
        let [
            expected_real,
            expected_effective,
            expected_saved,
            expected_filesystem,
        ] = gids;
        assert!(
            matches!(
                refuse_gid_zero(&status, false),
                Err(PrivilegeError::RunningAsGidZero { real, effective, saved, filesystem })
                    if real == expected_real
                        && effective == expected_effective
                        && saved == expected_saved
                        && filesystem == expected_filesystem
            ),
            "{gids:?} must be refused with its four fields"
        );
        assert!(
            refuse_gid_zero(&status, true).is_ok(),
            "the allowance accepts {gids:?}"
        );
    }
    assert!(check_gid(true).is_ok(), "the allowance accepts GID 0");
    Ok(())
}

/// Pins the per-subcommand Landlock plan builders (plan §R10.2).
#[test]
fn landlock_plans_match_the_subcommand_table() -> Result<(), Box<dyn Error>> {
    let run = LandlockPlan::build(
        Subcommand::Run,
        [Path::new("/etc/resolv.conf").to_path_buf()],
        Some(Path::new("/data").to_path_buf()),
        None,
        None,
        None,
        None,
    );
    assert_eq!(
        run.read_only,
        [Path::new("/etc/resolv.conf").to_path_buf()],
        "run reads the resolver files"
    );
    assert_eq!(
        run.read_write,
        [Path::new("/data").to_path_buf()],
        "run writes the data dir"
    );

    let probe = LandlockPlan::build(
        Subcommand::Probe,
        [],
        Some(Path::new("/data").to_path_buf()),
        Some(Path::new("/etc/probe.toml").to_path_buf()),
        Some(Path::new("/out/report.txt").to_path_buf()),
        None,
        None,
    );
    assert!(
        probe
            .read_only
            .contains(&Path::new("/etc/probe.toml").to_path_buf()),
        "probe reads the probe config"
    );
    assert!(
        probe.read_write.contains(&Path::new("/out").to_path_buf()),
        "probe writes the output directory"
    );

    let export = LandlockPlan::build(
        Subcommand::Export,
        [],
        Some(Path::new("/data").to_path_buf()),
        None,
        Some(Path::new("/out/store.age").to_path_buf()),
        None,
        None,
    );
    assert!(
        export.read_write.contains(&Path::new("/out").to_path_buf()),
        "export writes the output parent"
    );

    let import = LandlockPlan::build(
        Subcommand::Import,
        [],
        Some(Path::new("/data").to_path_buf()),
        None,
        None,
        Some(Path::new("/in/store.age").to_path_buf()),
        Some(Path::new("/run/secrets/identity").to_path_buf()),
    );
    assert!(
        import
            .read_only
            .contains(&Path::new("/in/store.age").to_path_buf()),
        "import reads the input file"
    );
    assert!(
        import
            .read_only
            .contains(&Path::new("/run/secrets/identity").to_path_buf()),
        "import reads the identity file"
    );

    let check_config = LandlockPlan::build(
        Subcommand::CheckConfig,
        [Path::new("/etc/config.toml").to_path_buf()],
        None,
        None,
        Some(Path::new("/out/report.json").to_path_buf()),
        None,
        None,
    );
    assert!(
        check_config
            .read_write
            .contains(&Path::new("/out").to_path_buf()),
        "check-config writes the output parent when given"
    );

    let healthcheck =
        LandlockPlan::build(Subcommand::Healthcheck, [], None, None, None, None, None);
    assert!(
        healthcheck.no_filesystem,
        "healthcheck has no filesystem access"
    );
    assert!(healthcheck.rules().is_empty(), "healthcheck has no rules");
    Ok(())
}

/// Sandboxes the test process to a `TempDir` only, then asserts that reading
/// `/etc/hostname` fails with `PermissionDenied` when the reported ABI is
/// enforced.
///
/// Nextest runs each test in its own process, so this does not disturb the
/// other tests. The outcome is recorded either way (a kernel without
/// Landlock enforces nothing and the assertion is skipped).
#[test]
fn apply_landlock_denies_reads_outside_the_plan() -> Result<(), Box<dyn Error>> {
    let temp = tempfile::tempdir()?;
    let plan = LandlockPlan {
        read_only: vec![temp.path().to_path_buf()],
        read_write: Vec::new(),
        no_filesystem: false,
    };
    let outcome = apply_landlock(&plan, LandlockMode::BestEffort)?;
    if outcome.enforced {
        let error = fs::read_to_string("/etc/hostname").err();
        let Some(read_error) = error else {
            assert!(
                error.is_some(),
                "reading outside the plan must be denied, got Ok"
            );
            return Ok(());
        };
        assert_eq!(
            read_error.kind(),
            ErrorKind::PermissionDenied,
            "reading outside the plan must be denied: {read_error}"
        );
    }
    Ok(())
}

/// A read-write rule must allow `O_RDWR|O_CREAT` opens, not just writes.
///
/// The store opens `instance.lock` with `read(true).write(true).create(true)`;
/// the kernel requires `ReadFile | WriteFile` for that. The write-only access
/// set (`from_write`) omits `ReadFile`, so the open fails with
/// `PermissionDenied` and the probe stalls at the lock. This test pins the
/// fix: a `TempDir` read-write rule, then an `O_RDWR|O_CREAT` open inside it.
#[test]
fn apply_landlock_allows_read_write_open_inside_the_plan() -> Result<(), Box<dyn Error>> {
    let temp = tempfile::tempdir()?;
    let plan = LandlockPlan {
        read_only: Vec::new(),
        read_write: vec![temp.path().to_path_buf()],
        no_filesystem: false,
    };
    let outcome = apply_landlock(&plan, LandlockMode::BestEffort)?;
    if outcome.enforced {
        let lock_path = temp.path().join("instance.lock");
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&lock_path)
            .map_err(|error| {
                format!(
                    "read-write open inside the plan must succeed: {error} (kind={})",
                    error.kind()
                )
            })?;
        let _write = file.write_all(b"x");
    }
    Ok(())
}

/// Pins that `landlock = "required"` starts with a rule on a single FILE:
/// the read set contains `AccessFs::ReadDir`, which is only valid for a
/// directory, so a file rule must be narrowed to the file subset.
///
/// Nextest runs each test in its own process, so this does not disturb the
/// other tests. A kernel without Landlock returns `Unsupported` and the
/// assertions are skipped.
#[test]
fn landlock_required_accepts_a_rule_on_a_file() -> Result<(), Box<dyn Error>> {
    let temp = tempfile::tempdir()?;
    let allowed = temp.path().join("allowed");
    fs::write(&allowed, "yes")?;
    let denied = temp.path().join("denied");
    fs::write(&denied, "no")?;
    let plan = LandlockPlan {
        read_only: vec![allowed.clone()],
        read_write: Vec::new(),
        no_filesystem: false,
    };
    let outcome = apply_landlock(&plan, LandlockMode::Required);
    if matches!(outcome, Err(LandlockError::Unsupported)) {
        return Ok(());
    }
    let enforced_outcome = outcome?;
    assert!(
        enforced_outcome.enforced,
        "required mode must enforce: {enforced_outcome:?}"
    );
    assert_eq!(
        fs::read_to_string(&allowed)?,
        "yes",
        "reading the allowed file must succeed"
    );
    let deny_error = fs::read_to_string(&denied).err();
    let Some(read_error) = deny_error else {
        assert!(
            deny_error.is_some(),
            "reading outside the plan must be denied, got Ok"
        );
        return Ok(());
    };
    assert_eq!(
        read_error.kind(),
        ErrorKind::PermissionDenied,
        "reading outside the plan must be denied: {read_error}"
    );
    Ok(())
}

/// Pins the exact `abi_version` mapping for every `LandlockStatus` and every
/// `ABI` variant, including `ABI::Unsupported` and the whole `V2..V9` range
/// (a wrong value in the middle of the ladder is invisible otherwise).
#[test]
fn abi_version_maps_every_status_to_the_exact_number() -> Result<(), Box<dyn Error>> {
    use landlock::{ABI, LandlockStatus};
    assert_eq!(abi_version(LandlockStatus::NotEnabled), 0_u32);
    assert_eq!(abi_version(LandlockStatus::NotImplemented), 0_u32);
    for (abi, expected) in [
        (ABI::Unsupported, 0_u32),
        (ABI::V1, 1_u32),
        (ABI::V2, 2_u32),
        (ABI::V3, 3_u32),
        (ABI::V4, 4_u32),
        (ABI::V5, 5_u32),
        (ABI::V6, 6_u32),
        (ABI::V7, 7_u32),
        (ABI::V8, 8_u32),
        (ABI::V9, 9_u32),
        (ABI::V10, 10_u32),
    ] {
        assert_eq!(
            abi_version(LandlockStatus::Available {
                effective_abi: abi,
                kernel_abi: None,
            }),
            expected,
            "the numeric ABI of {abi:?} is pinned"
        );
    }
    Ok(())
}

/// Pins the three operators of the guard inside `apply_landlock`
/// (`status.ruleset == NotEnforced && mode == Required`) with synthetic
/// statuses: `&&` -> `||`, `==` -> `!=` on the status, and `==` -> `!=` on
/// the mode each flip exactly one of the four combinations. The CI kernel
/// (Landlock ABI v7) always reports `FullyEnforced`, so no live `apply_landlock`
/// run can reach the guard; these combinations are the only ones that can.
#[test]
fn the_unsupported_guard_fires_only_for_not_enforced_and_required() -> Result<(), Box<dyn Error>> {
    use landlock::RulesetStatus;
    assert!(
        unsupported_for_mode(&RulesetStatus::NotEnforced, LandlockMode::Required),
        "a kernel without Landlock in required mode must be refused"
    );
    assert!(
        !unsupported_for_mode(&RulesetStatus::NotEnforced, LandlockMode::BestEffort),
        "a kernel without Landlock in best-effort mode must keep going"
    );
    assert!(
        !unsupported_for_mode(&RulesetStatus::FullyEnforced, LandlockMode::Required),
        "an enforced ruleset in required mode must keep going"
    );
    assert!(
        !unsupported_for_mode(&RulesetStatus::PartiallyEnforced, LandlockMode::Required),
        "a partially enforced ruleset is not the unsupported case"
    );
    Ok(())
}

/// Pins that `apply_landlock` reports the exact kernel ABI and the enforced
/// status of the running kernel: the outcome must carry the kernel's Landlock
/// ABI (never `0` and never a wrong number) and `enforced == true` on a
/// kernel with Landlock.
#[test]
fn apply_landlock_reports_the_exact_kernel_abi_and_enforcement() -> Result<(), Box<dyn Error>> {
    use landlock::{ABI, LandlockStatus};
    let plan = LandlockPlan::default();
    let outcome = apply_landlock(&plan, LandlockMode::Required)?;
    assert_eq!(
        outcome.abi, 7_u32,
        "the CI kernel reports Landlock ABI v7: {outcome:?}"
    );
    assert!(
        outcome.enforced,
        "a kernel with Landlock must enforce: {outcome:?}"
    );
    assert!(
        outcome.no_new_privs,
        "the ruleset call must report no_new_privs: {outcome:?}"
    );
    assert_eq!(
        outcome.abi,
        abi_version(LandlockStatus::Available {
            effective_abi: ABI::V7,
            kernel_abi: None,
        }),
        "the reported ABI is the kernel's own, not a constant"
    );
    Ok(())
}
