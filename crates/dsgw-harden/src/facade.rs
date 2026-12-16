#![expect(clippy::pub_use, reason = "public facade")]

pub use crate::{
    landlock_plan::{
        LandlockError, LandlockMode, LandlockOutcome, LandlockPlan, LandlockRule, Subcommand,
        apply_landlock,
    },
    privileges::{
        CapSet, DropReport, FULL_CAP_MASK, PrivilegeError, SETPCAP_MASK, Status, check_gid,
        drop_privileges, held, parse_status, refuse_privileged_identity, verify,
    },
};
