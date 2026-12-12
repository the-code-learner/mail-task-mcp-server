//! Strict original Core-parent lifecycle for externally signed WASM Runner.
//!
//! The trusted Python Core starts a separate nonroot process, passes only the
//! original numeric Core parent PID in its sanitized environment, and controls
//! stdin/IPC. Before reading any signed guest bytes, the Rust worker requires
//! that PID to be its actual Linux parent, arms kernel PR_SET_PDEATHSIG(SIGKILL)
//! and checks the parent again to close the reparent-before-arming race.
//!
//! This is defense in depth, NOT a sandbox against compromise of the parent.
use wasmtime::{Error, Result};

#[cfg(target_os = "linux")]
fn expected_parent_from_host() -> Result<libc::pid_t> {
    let raw = std::env::var("POSTMASTER_V10_CORE_PARENT_PID")
        .map_err(|_| Error::msg("signed Runner requires trusted Core parent marker"))?;
    let pid: libc::pid_t = raw.parse()
        .map_err(|_| Error::msg("invalid signed Runner Core parent PID"))?;
    // Decimal canonicalization excludes sign, whitespace, zero padding and
    // overflow; exact trusted Core identity must be unambiguous.
    if pid <= 1 || pid.to_string() != raw {
        return Err(Error::msg("noncanonical or orphaned Core parent PID"));
    }
    Ok(pid)
}

#[cfg(target_os = "linux")]
fn get_parent_death_signal() -> Result<libc::c_int> {
    let mut signal: libc::c_int = 0;
    let rc = unsafe {
        libc::prctl(
            libc::PR_GET_PDEATHSIG, &mut signal as *mut libc::c_int,
            0, 0, 0,
        )
    };
    if rc != 0 {
        return Err(Error::msg("cannot confirm kernel Core parent death signal"));
    }
    Ok(signal)
}

pub fn arm_core_parent_from_host() -> Result<libc::pid_t> {
    #[cfg(target_os = "linux")]
    {
        let expected = expected_parent_from_host()?;
        if unsafe {libc::getppid()} != expected {
            return Err(Error::msg("signed Runner did not originate from trusted Core"));
        }
        let status = unsafe {
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0)
        };
        if status != 0 {
            return Err(Error::msg("kernel refused signed Runner parent-death SIGKILL"));
        }
        // If Core died during the prctl call, Linux may have already
        // reparented us: the signal may not have been delivered. Deny now.
        assert_parent_still_armed(expected)?;
        Ok(expected)
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(Error::msg("signed Core death supervision requires Linux"))
    }
}

pub fn assert_parent_still_armed(original_core: libc::pid_t) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        if original_core <= 1
            || unsafe {libc::getppid()} != original_core
            || get_parent_death_signal()? != libc::SIGKILL
        {
            return Err(Error::msg("signed Runner Core parent supervision lost"));
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = original_core;
        Err(Error::msg("signed Core death supervision requires Linux"))
    }
}
