//! Optional rootless Linux network, IPC and UTS namespace boundary.
//!
//! Core-only opt-in via a fixed process environment marker. Never configure
//! or modify host routes, mounts, iptables, network cards, or host user IDs.
//! Failure exits BEFORE reading signed guest component bytes. This is not
//! filesystem confinement: a separate mount namespace / Landlock is needed.
use wasmtime::{Error, Result};

fn requested(value: Option<&str>) -> Result<bool> {
    match value {
        None => Ok(false),
        Some("1") => Ok(true),
        _ => Err(Error::msg("unrecognized Core network namespace policy")),
    }
}

pub fn enter_if_requested() -> Result<bool> {
    let value = match std::env::var("POSTMASTER_V10_REQUIRE_NETWORK_NAMESPACE") {
        Ok(v) => Some(v),
        Err(std::env::VarError::NotPresent) => None,
        Err(_) => return Err(Error::msg("non-UTF8 signed network namespace policy")),
    };
    if !requested(value.as_deref())? {
        return Ok(false);
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt;
        // A nonroot signed worker must not attempt any host-global namespace
        // changes. Unprivileged user namespaces can be disabled by host policy;
        // this optional mode then DENIES the install, never silently downgrades.
        let uid = unsafe { libc::getuid() };
        let gid = unsafe { libc::getgid() };
        if uid == 0 || unsafe {libc::geteuid()} == 0 {
            return Err(Error::msg("rootless signed namespace mode requires nonroot Core"));
        }
        let original_namespace_ids = ["user", "net", "ipc", "uts"]
            .map(|namespace| -> std::io::Result<u64> {
                Ok(std::fs::metadata(format!("/proc/self/ns/{namespace}"))?.ino())
            })
            .map(|result| result)
            .into_iter()
            .collect::<std::io::Result<Vec<_>>>()?;
        let flags = libc::CLONE_NEWUSER | libc::CLONE_NEWNET
                  | libc::CLONE_NEWIPC | libc::CLONE_NEWUTS;
        let result = unsafe { libc::unshare(flags) };
        if result != 0 {
            return Err(Error::msg(format!(
                "kernel refused unprivileged signed plugin namespaces: {}",
                std::io::Error::last_os_error(),
            )));
        }
        // Keep the SAME nonroot numeric UID/GID inside and outside the
        // namespace: Unix SO_PEERCRED and owned IPC dir remain consistent.
        // Never map namespace UID 0 to a host identity.
        // setgroups=deny must precede writing gid_map for an unprivileged user.
        std::fs::write("/proc/self/setgroups", "deny\n")
            .map_err(|_| Error::msg("cannot deny namespaced setgroups"))?;
        std::fs::write("/proc/self/uid_map", format!("{0} {0} 1\n", uid))
            .map_err(|_| Error::msg("cannot pin signed namespace host UID mapping"))?;
        std::fs::write("/proc/self/gid_map", format!("{0} {0} 1\n", gid))
            .map_err(|_| Error::msg("cannot pin signed namespace host GID mapping"))?;
        // Preserve nonroot UID/GID on both sides of the Core Unix socket.
        // UID 0 inside a new user namespace would break SO_PEERCRED.
        if unsafe {libc::getuid()} != uid || unsafe {libc::geteuid()} != uid
           || unsafe {libc::getgid()} != gid || unsafe {libc::getegid()} != gid {
            return Err(Error::msg("unprivileged namespaced identity changed"));
        }
        for (index, namespace) in ["user", "net", "ipc", "uts"].iter().enumerate() {
            let current = std::fs::metadata(format!("/proc/self/ns/{namespace}"))?.ino();
            if current == original_namespace_ids[index] {
                return Err(Error::msg(format!(
                    "kernel did not isolate signed Runner {namespace} namespace"
                )));
            }
        }
        let expected_uid_map = format!("{0} {0} 1", uid);
        let expected_gid_map = format!("{0} {0} 1", gid);
        let actual_uid_map = std::fs::read_to_string("/proc/self/uid_map")?;
        let actual_gid_map = std::fs::read_to_string("/proc/self/gid_map")?;
        if actual_uid_map.split_whitespace().collect::<Vec<_>>()
            != expected_uid_map.split_whitespace().collect::<Vec<_>>()
            || actual_gid_map.split_whitespace().collect::<Vec<_>>()
            != expected_gid_map.split_whitespace().collect::<Vec<_>>()
        {
            return Err(Error::msg("signed Runner original Core UID/GID mapping changed"));
        }
        if std::fs::read_to_string("/proc/self/setgroups")?.trim() != "deny" {
            return Err(Error::msg("signed Runner original host setgroups denial missing"));
        }
        Ok(true)
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(Error::msg("signed rootless network namespaces require Linux"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_explicit_host_marker_enables_namespaces() {
        assert!(!requested(None).unwrap());
        assert!(requested(Some("1")).unwrap());
        for v in ["", "0", "true", "yes", "on", "2"] {
            assert!(requested(Some(v)).is_err());
        }
    }
}
