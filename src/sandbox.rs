//! Kernel-enforced confinement for `asafe run`: read anywhere, write only to the given paths.
//! The restriction is inherited by every child process and cannot be lifted.

use std::path::PathBuf;

#[cfg(target_os = "linux")]
pub fn restrict(rw: &[PathBuf]) -> Result<(), String> {
    use landlock::{ABI, Access, AccessFs, Ruleset, RulesetAttr, RulesetCreatedAttr, RulesetError, RulesetStatus, path_beneath_rules};
    let abi = ABI::V5;
    let apply = || -> Result<RulesetStatus, RulesetError> {
        Ok(Ruleset::default()
            .handle_access(AccessFs::from_all(abi))?
            .create()?
            .add_rules(path_beneath_rules(["/"], AccessFs::from_read(abi)))?
            .add_rules(path_beneath_rules(rw, AccessFs::from_all(abi)))?
            .restrict_self()?
            .ruleset)
    };
    match apply() {
        Ok(RulesetStatus::NotEnforced) => Err("Landlock is not available on this kernel; refusing to run unsandboxed".into()),
        Ok(_) => Ok(()),
        Err(e) => Err(format!("Landlock setup failed: {e}")),
    }
}

// ponytail: Linux only. macOS: sandbox-exec/Seatbelt profile; Windows: AppContainer or a
// restricted token + job object. Same signature, so callers do not change.
#[cfg(not(target_os = "linux"))]
pub fn restrict(_rw: &[PathBuf]) -> Result<(), String> {
    Err("`asafe run` sandboxing is only implemented on Linux so far".into())
}
