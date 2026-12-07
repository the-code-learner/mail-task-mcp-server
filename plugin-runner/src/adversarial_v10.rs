//! Throwaway REAL Linux strict Runner adversarial probe.
//!
//! Host-only opt-in. Test-owned readable files are checked before confinement
//! so DENIED afterwards is evidence of a kernel boundary rather than a path
//! that never existed. Guest code is NEVER loaded; no privilege escalation,
//! real credentials, production container or cgroup mount is touched here.
//!
//! The parent must admit our PID into a delegated cgroup BEFORE writing the
//! single 0xa5 host-only start byte on stdin. The same secure profile as
//! externally signed Wasmtime is then installed in the required order.
use std::io::{self, Read};
use std::path::Path;
use std::os::unix::fs::MetadataExt;
use wasmtime::{Error, Result};

fn denied<T>(read: std::io::Result<T>) -> bool {
    read.is_err_and(|e| {
        e.kind() == io::ErrorKind::PermissionDenied
            || e.raw_os_error() == Some(libc::EPERM)
            || e.raw_os_error() == Some(libc::EACCES)
    })
}

pub(crate) fn run(
    ipc_parent: &str, core_secret: &str, plugin_secret: &str, denied_output: &str,
) -> Result<()> {
    super::development_opt_in()?;
    // This test must never exercise a partially isolated profile or be
    // called by an accidental host development smoke command.
    for marker in [
        "POSTMASTER_V10_REQUIRE_HARDENED_SANDBOX",
        "POSTMASTER_V10_REQUIRE_NETWORK_NAMESPACE",
        "POSTMASTER_V10_REQUIRE_LANDLOCK",
    ] {
        if std::env::var(marker).as_deref() != Ok("1") {
            return Err(Error::msg("all three explicit strict kernel markers required"));
        }
    }
    let ipc=Path::new(ipc_parent);
    let secret_a=Path::new(core_secret);
    let secret_b=Path::new(plugin_secret);
    let foreign=Path::new(denied_output);
    let sock=ipc.join("adversarial-probe.sock");
    if !ipc.is_absolute() || !secret_a.is_absolute() || !secret_b.is_absolute()
        || !foreign.is_absolute()
        || secret_a.starts_with(ipc) || secret_b.starts_with(ipc)
        || foreign.starts_with(ipc)
        || foreign.exists()
    {
        return Err(Error::msg("adversarial probe requires isolated absolute test paths"));
    }
    for path in [secret_a,secret_b] {
        let metadata=std::fs::symlink_metadata(path)?;
        if !metadata.file_type().is_file()
            || metadata.uid() != unsafe {libc::getuid()}
        {
            return Err(Error::msg("probe secrets must be owned regular test files"));
        }
        // GUARANTEE pre-sandbox read really succeeds. The test only uses
        // short-lived synthetic files, never any production secret path.
        if std::fs::read(path)?.is_empty() {
            return Err(Error::msg("probe files must be nonempty before sandbox"));
        }
    }
    let metadata=std::fs::symlink_metadata(
        foreign.parent().ok_or_else(|| Error::msg("missing probe output parent"))?,
    )?;
    if !metadata.is_dir() || metadata.uid() != unsafe {libc::getuid()} {
        return Err(Error::msg("probe output parent must be owned test directory"));
    }
    // Parent-side cgroup admission barrier. THIS BYTE IS NOT GUEST WASM.
    // The test parent must not release it before the kernel accepts the PID
    // into the delegated cgroup with memory,pids,cpu budgets.
    let mut go=[0u8;1];
    io::stdin().read_exact(&mut go)?;
    if go != [0xa5] {
        return Err(Error::msg("missing Core cgroup admission probe token"));
    }
    #[cfg(target_os = "linux")]
    let before_net=std::fs::metadata("/proc/self/ns/net")?.ino();
    #[cfg(not(target_os = "linux"))]
    return Err(Error::msg("real strict kernel probe requires Linux"));

    let network=super::namespaces_v10::enter_if_requested()?;
    #[cfg(target_os = "linux")]
    let after_net=std::fs::metadata("/proc/self/ns/net")?.ino();
    super::external_worker_os_limits()?;
    let landlock=super::landlock_v10::enforce_if_requested(&sock)?;
    super::strict_sandbox_v10::enforce_if_requested(network,landlock)?;

    let core_secret_denied=denied(std::fs::read(secret_a));
    let other_plugin_secret_denied=denied(std::fs::read(secret_b));
    let outside_file_creation_denied=denied(
        std::fs::OpenOptions::new().write(true).create_new(true).open(foreign)
    );
    let proc_environ_denied=denied(std::fs::read("/proc/self/environ"));
    let proc_mountinfo_denied=denied(std::fs::read("/proc/self/mountinfo"));
    let unix=std::os::unix::net::UnixListener::bind(&sock).is_ok();
    if unix { std::fs::remove_file(&sock)?; }

    let ipv4=unsafe {libc::socket(libc::AF_INET,libc::SOCK_STREAM,0)};
    let ipv4_denied=ipv4<0
        && io::Error::last_os_error().raw_os_error()==Some(libc::EPERM);
    if ipv4>=0 {unsafe {libc::close(ipv4)};}
    let ipv6=unsafe {libc::socket(libc::AF_INET6,libc::SOCK_STREAM,0)};
    let ipv6_denied=ipv6<0
        && io::Error::last_os_error().raw_os_error()==Some(libc::EPERM);
    if ipv6>=0 {unsafe {libc::close(ipv6)};}
    // Seccomp denies even a connect() call with an invalid file
    // descriptor, before Linux sees any socket structure or address.
    let connect=unsafe {libc::connect(-1,std::ptr::null(),0)};
    let direct_connect_denied=connect==-1
        && io::Error::last_os_error().raw_os_error()==Some(libc::EPERM);

    let clone=unsafe {libc::syscall(libc::SYS_clone,libc::SIGCHLD as libc::c_ulong,
                                   0_usize,0_usize,0_usize,0_usize)};
    let process_clone_denied=clone==-1
        && io::Error::last_os_error().raw_os_error()==Some(libc::EPERM);
    if clone == 0 {unsafe {libc::_exit(95)};}
    if clone > 0 {
        let mut status=0_i32;
        unsafe {libc::waitpid(clone as libc::pid_t,&mut status,0);}
    }
    let no_new_privs=unsafe {libc::prctl(libc::PR_GET_NO_NEW_PRIVS,0,0,0,0)}==1;
    let seccomp_filter=unsafe {libc::prctl(libc::PR_GET_SECCOMP,0,0,0,0)}==2;
    let isolated_network=network && before_net != after_net;
    let minimal_environment=std::env::vars().all(|(key,_)| matches!(key.as_str(),
        "POSTMASTER_V10_DEV_ONLY"|"LANG"|
        "POSTMASTER_V10_REQUIRE_HARDENED_SANDBOX"|
        "POSTMASTER_V10_REQUIRE_NETWORK_NAMESPACE"|
        "POSTMASTER_V10_REQUIRE_LANDLOCK"
    ));
    let passed=core_secret_denied && other_plugin_secret_denied
        && outside_file_creation_denied && proc_environ_denied
        && proc_mountinfo_denied && unix && ipv4_denied && ipv6_denied
        && direct_connect_denied && process_clone_denied
        && no_new_privs && seccomp_filter && isolated_network
        && minimal_environment;
    if !passed {
        return Err(Error::msg("adversarial strict Linux containment failed"));
    }
    println!("{}",serde_json::json!({
        "result":"KERNEL_DENIALS_CONFIRMED",
        "strict_core_host_markers_required":true,
        "verified_cgroup_before_start_byte":true,
        "isolated_network_namespace":isolated_network,
        "landlock_enforced":landlock,
        "core_secret_read_denied":core_secret_denied,
        "other_plugin_read_denied":other_plugin_secret_denied,
        "outside_write_denied":outside_file_creation_denied,
        "proc_environ_denied":proc_environ_denied,
        "proc_mountinfo_denied":proc_mountinfo_denied,
        "unix_ipc_allowed":unix,
        "ipv4_socket_denied":ipv4_denied,
        "ipv6_socket_denied":ipv6_denied,
        "direct_connect_denied":direct_connect_denied,
        "process_clone_denied":process_clone_denied,
        "no_new_privs":no_new_privs,
        "seccomp_mode_2":seccomp_filter,
        "minimal_environment":minimal_environment,
        "not_a_production_attestation":true,
    }));
    Ok(())
}
