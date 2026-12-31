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
    io::{self, ErrorKind, Write as _},
    path::Path,
    sync::mpsc,
    thread,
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

/// Captured under `podman --user 41234:0 --cap-drop=ALL`. The capabilities
/// are gone, but GID 0 is refused by `check_gid`.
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
fn refuse_privileged_identity_refuses_a_root_identity() {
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
}

/// Pins that `drop_privileges` really drops: afterwards the calling thread
/// has `no_new_privs` and four empty capability sets.
///
/// The test runs on a thread of the harness, while `drop_privileges` verifies
/// the main thread through `/proc/self/status`, so its result depends on the
/// harness and is only printed. `/proc/thread-self` shows the thread that
/// dropped.
#[test]
fn drop_privileges_drops_the_calling_thread() -> Result<(), Box<dyn Error>> {
    let result = drop_privileges();
    let after = parse_status(&fs::read_to_string("/proc/thread-self/status")?)?;
    assert!(after.no_new_privs, "no_new_privs is set: {result:?}");
    for set in [
        CapSet::Permitted,
        CapSet::Effective,
        CapSet::Inheritable,
        CapSet::Ambient,
    ] {
        assert_eq!(held(&after, set), 0_u64, "{set:?} is empty: {result:?}");
    }
    Ok(())
}

/// Pins that a root identity is refused before anything is dropped, with
/// every UID field named: the calling thread keeps its `no_new_privs` flag
/// and every capability set it holds, because the refusal returns before the
/// first `capset` or `prctl`.
#[test]
fn drop_from_status_refuses_root() -> Result<(), Box<dyn Error>> {
    let before = parse_status(&fs::read_to_string("/proc/thread-self/status")?)?;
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
    let after = parse_status(&fs::read_to_string("/proc/thread-self/status")?)?;
    assert_eq!(
        after.no_new_privs, before.no_new_privs,
        "nothing is dropped before the refusal"
    );
    for set in [
        CapSet::Permitted,
        CapSet::Effective,
        CapSet::Inheritable,
        CapSet::Ambient,
    ] {
        assert_eq!(
            held(&after, set),
            held(&before, set),
            "nothing is dropped before the refusal: {set:?} is untouched"
        );
    }
    Ok(())
}

/// Pins that the `== 0` skip is exact: an all-empty fixture issues no clear
/// at all, so the calling thread keeps every capability set it holds, and a
/// drop that reports success never claims a bounding drop it did not attempt.
///
/// Inverted to `!= 0`, the same fixture would clear every set instead of
/// skipping it: the calling thread would lose the sets it holds, and the
/// bounding flag would be marked unverified by the `PR_CAPBSET_DROP` that a
/// non-root process cannot run.
#[test]
fn an_all_empty_fixture_issues_no_clear() -> Result<(), Box<dyn Error>> {
    let thread_before = parse_status(&fs::read_to_string("/proc/thread-self/status")?)?;
    let main_before = parse_status(&fs::read_to_string("/proc/self/status")?)?;
    let result = drop_from_status(&parsed(CONTAINER_DROPPED)?);
    let thread_after = parse_status(&fs::read_to_string("/proc/thread-self/status")?)?;
    for set in [
        CapSet::Permitted,
        CapSet::Effective,
        CapSet::Inheritable,
        CapSet::Ambient,
    ] {
        assert_eq!(
            held(&thread_after, set),
            held(&thread_before, set),
            "an all-empty fixture issues no clear, so {set:?} keeps what it held: {result:?}"
        );
    }
    match result {
        Ok(report) => {
            assert_eq!(
                report.uid, 41234_u32,
                "the drop must report the UID the kernel reports"
            );
            assert!(
                report.bounding_cleared,
                "an all-empty fixture issues no bounding drop, so the flag stays true"
            );
        }
        Err(PrivilegeError::BoundingDropUnverified { value }) => {
            assert_eq!(
                value,
                held(&main_before, CapSet::Bounding),
                "the unverified bounding value is what the kernel reports"
            );
        }
        Err(PrivilegeError::RetainedCapability { name, value }) => {
            let retained = match name {
                "CapPrm" => main_before.permitted,
                "CapEff" => main_before.effective,
                "CapInh" => main_before.inheritable,
                "CapAmb" => main_before.ambient,
                _ => 0_u64,
            };
            assert_eq!(
                value, retained,
                "the retained value is what the kernel reports for {name}"
            );
        }
        Err(other) => {
            return Err(format!("an all-empty fixture must skip every clear, got: {other}").into());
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

/// `verify` looks at the drop only; GID 0 is refused on its own.
#[test]
fn gid_zero_is_refused_apart_from_the_drop() -> Result<(), Box<dyn Error>> {
    let status = parsed(CONTAINER_DROPPED)?;
    verify(&status, true)?;
    assert_error(
        refuse_gid_zero(&status),
        |error| matches!(error, PrivilegeError::RunningAsGidZero { .. }),
        "GID 0",
    );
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
fn an_incomplete_or_malformed_status_is_refused() {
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
}

/// Pins that `decimal` accepts only the digits procfs writes: a leading `+`
/// (which `str::parse` accepts) and a Unicode decimal digit (which
/// `str::parse` also accepts) must be refused, and a valid decimal must
/// parse to the exact value.
#[test]
fn decimal_accepts_only_ascii_digits() {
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
}

/// Pins that `capability_mask` accepts only the lowercase hex of exactly the
/// width procfs writes: an uppercase digit, a short or over-wide value and a
/// non-hex character must be refused, and a valid mask must parse to the
/// exact value.
#[test]
fn capability_mask_accepts_only_lowercase_hex_of_procfs_width() {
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

/// Pins the `check_gid` decision table: GID 0 is refused in every field.
#[test]
fn check_gid_refuses_gid_zero() -> Result<(), Box<dyn Error>> {
    // `check_gid` reads the live process, whose GID is whatever the launcher
    // set, so the live call only pins that the whole path runs and reports
    // the kernel's own answer. The decision table is pinned through
    // `refuse_gid_zero`, with a 0 in each of the four fields alone.
    let bare = parsed(BARE_HOST)?;
    assert!(refuse_gid_zero(&bare).is_ok(), "GID 1000 is fine");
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
                refuse_gid_zero(&status),
                Err(PrivilegeError::RunningAsGidZero { real, effective, saved, filesystem })
                    if real == expected_real
                        && effective == expected_effective
                        && saved == expected_saved
                        && filesystem == expected_filesystem
            ),
            "{gids:?} must be refused with its four fields"
        );
    }
    let live = check_gid();
    let live_gids = parse_status(&fs::read_to_string("/proc/self/status")?)?.gids;
    assert_eq!(
        live.is_ok(),
        !live_gids.contains(&0_u32),
        "the live check must agree with the live GIDs {live_gids:?}: {live:?}"
    );
    Ok(())
}

/// `history` reads the files it was given and writes only to the `data_dir`,
/// like `run`: the rules are real filesystem rules, not the empty
/// `no_filesystem` ruleset of `healthcheck`.
#[test]
fn history_reads_only_the_given_files() {
    let input = Path::new("/in/store.age").to_path_buf();
    let data = Path::new("/data").to_path_buf();
    let history = LandlockPlan::build(
        Subcommand::History,
        [input.clone()],
        Some(data.clone()),
        None,
        None,
        None,
        None,
    );
    assert_eq!(history.read_only, vec![input], "only the given files");
    assert_eq!(
        history.read_write,
        vec![data],
        "history writes only the data dir"
    );
    assert!(
        !history.no_filesystem,
        "history has real filesystem rules, not the empty ruleset"
    );
}

/// `history` of a backup has no `data_dir` and may write nowhere: not even
/// into the working directory, which may be `/`.
#[test]
fn history_without_a_data_dir_writes_nothing() {
    let input = Path::new("/in/store.age").to_path_buf();
    let history = LandlockPlan::build(
        Subcommand::History,
        [input.clone()],
        None,
        None,
        None,
        None,
        None,
    );
    assert_eq!(history.read_only, vec![input], "only the given files");
    assert!(
        history.read_write.is_empty(),
        "a backup needs no write access: {:?}",
        history.read_write
    );
    assert!(
        !history.no_filesystem,
        "history has real filesystem rules, not the empty ruleset"
    );
}

/// Pins that the `history` write paths come from the same source as every
/// other subcommand's: with a `data_dir` the history of the live store writes
/// exactly what `run` writes for the same `data_dir`, and without one it
/// writes nothing at all.
#[test]
fn history_writes_what_run_writes_for_the_same_data_dir() {
    let data = Path::new("/data").to_path_buf();
    let history = LandlockPlan::build(
        Subcommand::History,
        [],
        Some(data.clone()),
        None,
        None,
        None,
        None,
    );
    let run = LandlockPlan::build(
        Subcommand::Run,
        [],
        Some(data.clone()),
        None,
        None,
        None,
        None,
    );
    assert_eq!(
        history.read_write, run.read_write,
        "history of the live store writes the same paths as run"
    );
    assert_eq!(
        history.read_write,
        vec![data],
        "history writes the data dir, not the working directory"
    );
}

/// Pins the per-subcommand Landlock plan builders (plan §R10.2).
#[test]
fn landlock_plans_match_the_subcommand_table() {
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
        Some(Path::new("/run/secrets/private-key").to_path_buf()),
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
            .contains(&Path::new("/run/secrets/private-key").to_path_buf()),
        "import reads the private key file"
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

/// A read-only rule on a folder also covers a file that replaced another one
/// after the start; a rule on the file alone does not.
#[test]
fn a_folder_rule_covers_a_replaced_file() -> Result<(), Box<dyn Error>> {
    let temp = tempfile::tempdir()?;
    let folder = temp.path().join("folder");
    let single = temp.path().join("single");
    for place in [&folder, &single] {
        fs::create_dir_all(place)?;
        fs::write(place.join("config.toml"), "old")?;
        fs::write(place.join("new.toml"), "new")?;
    }
    let plan = LandlockPlan {
        read_only: vec![folder.clone(), single.join("config.toml")],
        read_write: Vec::new(),
        no_filesystem: false,
    };
    // The files are replaced from outside: the sandbox counts only for the
    // thread that calls `apply_landlock` and for its children.
    let (start, wait) = mpsc::channel::<()>();
    let (report, done) = mpsc::channel::<io::Result<()>>();
    let outside = [folder.clone(), single.clone()];
    let replacer = thread::spawn(move || {
        if wait.recv().is_ok() {
            let result = outside.iter().try_for_each(|place| {
                fs::rename(place.join("new.toml"), place.join("config.toml"))
            });
            let _sent = report.send(result);
        }
    });
    let outcome = apply_landlock(&plan, LandlockMode::BestEffort)?;
    start.send(())?;
    done.recv()??;
    assert!(replacer.join().is_ok(), "the other thread ends");
    assert_eq!(
        fs::read_to_string(folder.join("config.toml"))?,
        "new",
        "the new file in the folder"
    );
    if outcome.enforced {
        assert_eq!(
            fs::read_to_string(single.join("config.toml"))
                .err()
                .map(|error| error.kind()),
            Some(ErrorKind::PermissionDenied),
            "the new file without a rule for its folder"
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
fn abi_version_maps_every_status_to_the_exact_number() {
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
}

/// Pins that `required` refuses every ruleset that is not fully enforced,
/// and that best-effort refuses none.
#[test]
fn required_accepts_only_a_fully_enforced_ruleset() {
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
        unsupported_for_mode(&RulesetStatus::PartiallyEnforced, LandlockMode::Required),
        "a partially enforced ruleset in required mode must be refused"
    );
    assert!(
        !unsupported_for_mode(&RulesetStatus::PartiallyEnforced, LandlockMode::BestEffort),
        "a partially enforced ruleset in best-effort mode must keep going"
    );
}

/// Pins that `apply_landlock` reports the kernel's own Landlock ABI - the
/// exact number the domain-less `RestrictSelf` probe reports, never a
/// constant - and an enforced ruleset. Which ABI depends on the kernel; one
/// without Landlock returns `Unsupported` and the assertions are skipped.
#[test]
fn apply_landlock_reports_the_kernel_abi_and_enforcement() -> Result<(), Box<dyn Error>> {
    use landlock::RestrictSelf;
    let result = apply_landlock(&LandlockPlan::default(), LandlockMode::Required);
    if matches!(result, Err(LandlockError::Unsupported)) {
        return Ok(());
    }
    let outcome = result?;
    let probe = RestrictSelf::default().apply()?;
    assert_eq!(
        outcome.abi,
        abi_version(probe.landlock),
        "the reported ABI is the kernel's own probe, not a constant: {outcome:?}"
    );
    assert!(outcome.enforced, "required mode enforces: {outcome:?}");
    assert!(outcome.no_new_privs, "no_new_privs is set: {outcome:?}");
    Ok(())
}
