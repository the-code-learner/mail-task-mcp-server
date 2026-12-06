//! Explicit trusted-Core opt-in for the COMPLETE signed Runner host sandbox.
//!
//! No guest-controlled policy. This is a second independent check inside the
//! worker BEFORE reading any external WASM. The trusted Core also requires
//! host cgroup-v2 admission and examines the child's /proc status.
//! No production isolation claim without real separate-host acceptance.
use wasmtime::{Error, Result};

fn required(marker: Option<&str>) -> Result<bool> {
    match marker {
        None => Ok(false),
        Some("1") => Ok(true),
        _ => Err(Error::msg("untrusted signed Runner strict sandbox marker")),
    }
}

fn assert_dependencies(strict: bool, network: bool, filesystem: bool) -> Result<()> {
    if strict && (!network || !filesystem) {
        return Err(Error::msg(
            "strict signed Runner requires both private network namespace and Landlock",
        ));
    }
    Ok(())
}

pub fn enforce_if_requested(network: bool, filesystem: bool) -> Result<()> {
    let marker = match std::env::var("POSTMASTER_V10_REQUIRE_HARDENED_SANDBOX") {
        Ok(value) => Some(value),
        Err(std::env::VarError::NotPresent) => None,
        Err(_) => return Err(Error::msg("non-UTF8 signed strict sandbox marker")),
    };
    let strict = required(marker.as_deref())?;
    assert_dependencies(strict, network, filesystem)?;
    if !strict { return Ok(()); }
    #[cfg(target_os = "linux")]
    {
        if unsafe {libc::getuid()} == 0 || unsafe {libc::geteuid()} == 0 {
            return Err(Error::msg("strict signed worker must remain nonroot"));
        }
        if unsafe {libc::prctl(libc::PR_GET_NO_NEW_PRIVS,0,0,0,0)} != 1 {
            return Err(Error::msg("strict worker no_new_privs not installed"));
        }
        if unsafe {libc::prctl(libc::PR_GET_SECCOMP,0,0,0,0)} != 2 {
            return Err(Error::msg("strict worker Linux seccomp not installed"));
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(Error::msg("strict signed worker requires Linux"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn strict_marker_and_non_downgrade_dependencies() {
        assert_eq!(required(None).unwrap(), false);
        assert_eq!(required(Some("1")).unwrap(), true);
        for marker in ["", "0", "true", "yes", "on", "2"] {
            assert!(required(Some(marker)).is_err());
        }
        for network in [true, false] {
            for filesystem in [true, false] {
                assert_eq!(
                    assert_dependencies(true,network,filesystem).is_ok(),
                    network && filesystem
                );
                assert!(assert_dependencies(false,network,filesystem).is_ok());
            }
        }
    }
}
