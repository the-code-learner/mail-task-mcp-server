//! Test-only Runner: explicit guarded socket smoke, no production daemon.
//! Five fixed *synthetic* components are compiled from local trusted fixtures:
//! an import-free instantiate probe, CRM/extension WIT exports and one\n//! strictly mediated WIT Core contact-read import.
//! Neither can access host files, network, Core data, grants or secrets.
use postmaster_plugin_runner::{LoadedPlugin, RunnerEngine, SandboxLimits, VerifiedWasm, ipc};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::io::{self, Read, Write};
use postmaster_plugin_runner::MAX_COMPONENT_BYTES;
use wasmtime::{Error, Result};

mod seccomp_v10;
mod fd_guard_v10;
mod parent_liveness_v10;
mod namespaces_v10;
mod landlock_v10;

const MINIMAL_COMPONENT: &[u8] = b"\0asm\r\0\x01\0";

fn loaded_runner() -> Result<(RunnerEngine, String)> {
    let digest = format!("{:x}", Sha256::digest(MINIMAL_COMPONENT));
    let mut runner = RunnerEngine::new(SandboxLimits::default())?;
    runner.load(VerifiedWasm {
        plugin_id: "com.postmaster.smoke",
        installation_id: "inst_smoke123",
        expected_sha256: &digest,
        component_bytes: MINIMAL_COMPONENT,
    })?;
    Ok((runner, digest))
}

fn load_crm_fixture(runner: &mut RunnerEngine) -> Result<LoadedPlugin> {
    let bytes = wat::parse_str(include_str!("../fixtures/crm-proposal.wat"))
        .map_err(|_| Error::msg("invalid trusted development WIT component fixture"))?;
    let digest = format!("{:x}", Sha256::digest(&bytes));
    runner.load(VerifiedWasm {
        plugin_id: "com.postmaster.crm",
        installation_id: "inst_crm12345",
        expected_sha256: &digest,
        component_bytes: &bytes,
    })
}

fn load_extension_fixture(runner: &mut RunnerEngine) -> Result<LoadedPlugin> {
    let bytes = wat::parse_str(include_str!("../fixtures/extension-proposal.wat"))
        .map_err(|_| Error::msg("invalid trusted development extension WIT fixture"))?;
    let digest = format!("{:x}", Sha256::digest(&bytes));
    runner.load(VerifiedWasm {
        plugin_id: "com.postmaster.extensions",
        installation_id: "inst_extensions123",
        expected_sha256: &digest,
        component_bytes: &bytes,
    })
}

fn load_brokered_contact_fixture(runner: &mut RunnerEngine) -> Result<LoadedPlugin> {
    let bytes = wat::parse_str(include_str!("../fixtures/brokered-contact-import.wat"))
        .map_err(|_| Error::msg("invalid trusted WIT host import component"))?;
    let digest = format!("{:x}", Sha256::digest(&bytes));
    runner.load(VerifiedWasm {
        plugin_id: "com.postmaster.brokered-contact",
        installation_id: "inst_brokered123",
        expected_sha256: &digest, component_bytes: &bytes,
    })
}

fn load_multi_service_fixture(runner: &mut RunnerEngine) -> Result<LoadedPlugin> {
    let bytes = wat::parse_str(include_str!("../fixtures/core-multi-service.wat"))
        .map_err(|_| Error::msg("invalid trusted multi-service WIT component fixture"))?;
    let digest = format!("{:x}", Sha256::digest(&bytes));
    runner.load(VerifiedWasm {
        plugin_id: "com.postmaster.multi-service",
        installation_id: "inst_multi1234",
        expected_sha256: &digest, component_bytes: &bytes,
    })
}

fn development_opt_in() -> Result<()> {
    if std::env::var("POSTMASTER_V10_DEV_ONLY").as_deref() != Ok("1") {
        return Err(Error::msg("IPC/WIT smoke requires explicit development-only opt-in"));
    }
    Ok(())
}

/// Kernel-enforced limits for the dev-only externally signed Wasmtime worker.
/// This is NOT a cgroup, namespace or full production process sandbox.
/// Limits are applied before reading untrusted external component bytes.
#[cfg(target_os = "linux")]
fn external_worker_os_limits() -> Result<()> {
    for (resource, maximum) in [
        (libc::RLIMIT_AS, 4_u64 * 1024 * 1024 * 1024),
        (libc::RLIMIT_CPU, 30_u64),
        (libc::RLIMIT_NOFILE, 64_u64),
        (libc::RLIMIT_FSIZE, 8_u64 * 1024 * 1024),
        (libc::RLIMIT_CORE, 0_u64),
    ] {
        let limits = libc::rlimit {
            rlim_cur: maximum as libc::rlim_t,
            rlim_max: maximum as libc::rlim_t,
        };
        let status = unsafe { libc::setrlimit(resource, &limits) };
        if status != 0 {
            return Err(Error::msg("cannot enforce signed Runner OS resource budget"));
        }
    }
    let no_new_privs = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    if no_new_privs != 0 {
        return Err(Error::msg("cannot enforce signed Runner no-new-privileges"));
    }
    // Deny network sockets, subprocess execution and privileged syscall
    // families before reading or compiling externally signed guest WASM.
    seccomp_v10::install_signed_worker_filter()?;
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn external_worker_os_limits() -> Result<()> {
    Err(Error::msg("Linux signed Runner resource limits required"))
}

fn serve_external_signed_wasm(
    socket: &str, uid: &str, connections: &str,
    plugin_id: &str, installation_id: &str, digest: &str,
    generation: u64,
    flex_contract: Option<(&str,&str)>,
) -> Result<()> {
    development_opt_in()?;
    // Host-only argv must be reviewed before guest bytes arrive on stdin.
    let flex_policy=if let Some((manifest_digest,bounds))=flex_contract {
        let maxima=postmaster_plugin_runner::flex_ipc::parse_maxima(bounds)?;
        postmaster_plugin_runner::flex_ipc::validate_manifest_guard(
            manifest_digest,&maxima,
        )?;
        Some((manifest_digest,maxima))
    } else {
        None
    };
    if plugin_id != "com.postmaster.multi-service"
        || generation < 1 || generation > 1_000_000
    {
        return Err(Error::msg("unsupported external Core WIT plugin/generation"));
    }
    let allowed_uid: u32 = uid.parse()
        .map_err(|_| Error::msg("invalid expected Core peer UID"))?;
    let count: usize = connections.parse()
        .map_err(|_| Error::msg("invalid external signed IPC connection budget"))?;
    if count < 1 || count > 16 {
        return Err(Error::msg("external signed IPC connection budget exceeded"));
    }
    // Bind to the original Core process, arm kernel-enforced SIGKILL on its
    // death and close the fork/exec -> parent-reparent race BEFORE touching
    // untrusted signed plugin bytes or creating IPC listeners.
    let verified_core_parent = parent_liveness_v10::arm_core_parent_from_host()?;
    // Reject unexpected inherited Core descriptors while /proc is still
    // available. The only approved descriptors are stdin WASM pipe, stdout
    // /dev/null and supervised stderr; the scan must precede guest bytes.
    fd_guard_v10::require_clean_inherited_fds()?;
    // This optional mode establishes an unprivileged private network/IPC/UTS
    // namespace before Rust is permitted to read ANY guest component bytes.
    namespaces_v10::enter_if_requested()?;
    external_worker_os_limits()?;
    // Core-chosen Landlock exception only for its private Unix IPC path.
    // No guest component bytes have entered Rust yet.
    landlock_v10::enforce_if_requested(Path::new(socket))?;
    // User namespaces or a future OS policy must never silently clear the
    // original kernel PDEATHSIG. Revalidate it immediately before WASM input.
    parent_liveness_v10::assert_parent_still_armed(verified_core_parent)?;
    // The verified WASM component bytes arrive on a bounded anonymous pipe
    // owned by Core; do NOT load from a filesystem path after verification.
    let mut input = Vec::new();
    io::stdin()
        .take((MAX_COMPONENT_BYTES + 1) as u64)
        .read_to_end(&mut input)?;
    if input.len() < 8 || input.len() > MAX_COMPONENT_BYTES {
        return Err(Error::msg("invalid external Wasmtime component byte count"));
    }
    let mut runner = RunnerEngine::new(SandboxLimits::default())?;
    let loaded = runner.load_external_at_generation(VerifiedWasm {
        plugin_id, installation_id, expected_sha256:digest,
        component_bytes:&input,
    }, generation)?;
    // Reject a signed but wrongly typed Component Model BEFORE opening IPC.
    // The flexible guest has a distinct approved export, so a contacts-only
    // or other forged component cannot be misrouted into the new service.
    if let Some((manifest_digest,maxima))=flex_policy {
        runner.validate_flex_abi(
            installation_id,digest,loaded.generation,&maxima,
        )?;
        postmaster_plugin_runner::flex_ipc::serve_flex_n(
            Path::new(socket),allowed_uid,count,&runner,
            manifest_digest,&maxima,
        )?;
    } else {
        runner.validate_multi_service_abi(
            installation_id,digest,loaded.generation,
        )?;
        ipc::serve_smoke_n(Path::new(socket),allowed_uid,count,&runner)?;
    }
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [cmd, socket_parent, secret_file] if cmd == "--oci-kernel-wit-probe" => {
            development_opt_in()?;
            // This fixed, local CI-only probe deliberately compiles and
            // EXECUTES a typed Component Model function AFTER the real
            // process seccomp and Landlock filters are in force. It must not
            // silently fall back to a pre-sandboxed mock/proposal.
            #[cfg(target_os = "linux")]
            {
                if std::env::var("POSTMASTER_V10_REQUIRE_LANDLOCK").as_deref()
                    != Ok("1")
                {
                    return Err(Error::msg("actual OCI WIT requires explicit Landlock"));
                }
                let socket_path=Path::new(socket_parent).join("oci-wit-probe.sock");
                // Enforce before guest bytes, Wasmtime JIT or any host IPC.
                external_worker_os_limits()?;
                if !landlock_v10::enforce_if_requested(&socket_path)? {
                    return Err(Error::msg("actual OCI WIT Landlock not installed"));
                }
                let denied=matches!(
                    std::fs::read(secret_file),
                    Err(ref e) if e.kind()==std::io::ErrorKind::PermissionDenied
                );
                if !denied {
                    return Err(Error::msg("actual OCI WIT can read Core-only canary"));
                }
                let listener=std::os::unix::net::UnixListener::bind(&socket_path)?;
                let (mut runner,_)=loaded_runner()?;
                let crm=load_crm_fixture(&mut runner)?;
                let evaluated=runner.invoke_proposal(
                    &crm.installation_id,&crm.artifact_sha256,
                    crm.generation,2,
                )?;
                if evaluated!=3 {
                    return Err(Error::msg("actual OCI WIT did not execute guarded guest"));
                }
                drop(listener);
                std::fs::remove_file(&socket_path)?;
                let nnp=unsafe {libc::prctl(libc::PR_GET_NO_NEW_PRIVS,0,0,0,0)};
                let seccomp=unsafe {libc::prctl(libc::PR_GET_SECCOMP,0,0,0,0)};
                if nnp!=1 || seccomp!=2 {
                    return Err(Error::msg("actual OCI WIT lost kernel constraints"));
                }
                println!("{}",serde_json::json!({
                    "core_file_denied":true,
                    "landlock_enforced":true,
                    "no_new_privileges":true,
                    "seccomp_mode":seccomp,
                    "typed_wasmtime_guest_result":evaluated,
                    "private_unix_ipc_allowed":true,
                    "guest_wasi_imports":"none",
                    "live_untrusted_zip_enabled":false,
                }));
                Ok(())
            }
            #[cfg(not(target_os = "linux"))]
            { Err(Error::msg("actual OCI Runner kernel WIT requires Linux")) }
        }
        [cmd, socket_parent, secret_file] if cmd == "--landlock-filesystem-probe" => {
            development_opt_in()?;
            let parent = Path::new(socket_parent);
            let sock = parent.join("landlock-probe.sock");
            // Do not open the secret file until AFTER the kernel rule was
            // installed; path read must fail with PermissionDenied in strict
            // mode. Test probe is a throwaway subprocess, not a host API.
            external_worker_os_limits()?;
            let enabled = landlock_v10::enforce_if_requested(&sock)?;
            let secret_read_denied =
                matches!(std::fs::read(secret_file),Err(ref e)
                         if e.kind()==std::io::ErrorKind::PermissionDenied);
            let socket_allowed =
                std::os::unix::net::UnixListener::bind(&sock).is_ok();
            if socket_allowed { let _ = std::fs::remove_file(&sock); }
            println!("{}", serde_json::json!({
                "landlock_requested":enabled,
                "outside_read_denied":secret_read_denied,
                "unix_socket_allowed":socket_allowed,
                "seccomp_mode":unsafe {
                    libc::prctl(libc::PR_GET_SECCOMP,0,0,0,0)
                },
            }));
            Ok(())
        }
        [cmd, socket_parent, secret_file] if cmd == "--combined-kernel-denial-probe" => {
            development_opt_in()?;
            // This CLI is strictly a locally provisioned kernel test, NEVER
            // a guest import or default Runner startup. Both trusted host
            // markers must be explicit or nothing is isolated/run.
            if !matches!(
                std::env::var("POSTMASTER_V10_REQUIRE_NETWORK_NAMESPACE").as_deref(),
                Ok("1")
            ) || !matches!(
                std::env::var("POSTMASTER_V10_REQUIRE_LANDLOCK").as_deref(),
                Ok("1")
            ) {
                return Err(Error::msg("combined kernel probe requires both host isolation policies"));
            }
            #[cfg(target_os = "linux")]
            {
                use std::os::unix::fs::MetadataExt;
                let private = Path::new(socket_parent);
                let socket_path = private.join("combined-kernel.sock");
                let namespaces = ["user", "net", "ipc", "uts"];
                let before: Vec<u64> = namespaces.iter().map(|name| {
                    std::fs::metadata(format!("/proc/self/ns/{name}"))
                        .map(|m| m.ino())
                }).collect::<std::io::Result<Vec<_>>>()?;
                let parent = parent_liveness_v10::arm_core_parent_from_host()?;
                fd_guard_v10::require_clean_inherited_fds()?;
                if !namespaces_v10::enter_if_requested()? {
                    return Err(Error::msg("combined kernel network namespace not enforced"));
                }
                let after: Vec<u64> = namespaces.iter().map(|name| {
                    std::fs::metadata(format!("/proc/self/ns/{name}"))
                        .map(|m| m.ino())
                }).collect::<std::io::Result<Vec<_>>>()?;
                if after.iter().zip(before.iter()).any(|(new, old)| new == old) {
                    return Err(Error::msg("combined kernel namespace separation failed"));
                }
                external_worker_os_limits()?;
                if !landlock_v10::enforce_if_requested(&socket_path)? {
                    return Err(Error::msg("combined kernel Landlock not enforced"));
                }
                parent_liveness_v10::assert_parent_still_armed(parent)?;
                let secret_denied = matches!(
                    std::fs::read(secret_file),
                    Err(ref e) if e.kind() == std::io::ErrorKind::PermissionDenied
                );
                let tcp = unsafe {libc::socket(libc::AF_INET,libc::SOCK_STREAM,0)};
                let tcp_errno = std::io::Error::last_os_error().raw_os_error();
                let ipv6 = unsafe {libc::socket(libc::AF_INET6,libc::SOCK_STREAM,0)};
                let ipv6_errno = std::io::Error::last_os_error().raw_os_error();
                let connect = unsafe {
                    libc::connect(-1,std::ptr::null(),0)
                };
                let connect_errno = std::io::Error::last_os_error().raw_os_error();
                let unix = std::os::unix::net::UnixListener::bind(&socket_path);
                let unix_allowed = unix.is_ok();
                drop(unix);
                if unix_allowed { let _=std::fs::remove_file(&socket_path); }
                println!("{}",serde_json::json!({
                    "parent_death_sigkill":true,
                    "private_user_namespace":true,
                    "private_network_namespace":true,
                    "private_ipc_namespace":true,
                    "private_uts_namespace":true,
                    "landlock_secret_denied":secret_denied,
                    "private_unix_socket_allowed":unix_allowed,
                    "tcp_denied":tcp == -1 && tcp_errno == Some(libc::EPERM),
                    "ipv6_denied":ipv6 == -1 && ipv6_errno == Some(libc::EPERM),
                    "connect_denied":connect == -1 && connect_errno == Some(libc::EPERM),
                    "no_new_privileges":unsafe {
                        libc::prctl(libc::PR_GET_NO_NEW_PRIVS,0,0,0,0)
                    } == 1,
                    "seccomp_mode":unsafe {
                        libc::prctl(libc::PR_GET_SECCOMP,0,0,0,0)
                    },
                }));
                Ok(())
            }
            #[cfg(not(target_os = "linux"))]
            { Err(Error::msg("combined kernel isolation requires Linux")) }
        }
        [cmd] if cmd == "--namespace-isolation-probe" => {
            development_opt_in()?;
            #[cfg(target_os = "linux")]
            {
                use std::os::unix::fs::MetadataExt;
                // The exact Rust Runner under test must independently
                // prove EVERY namespace, not infer user/ipc/uts from net.
                // This entire probe executes in one disposable child
                // process with no externally supplied guest bytes.
                let names = ["user", "net", "ipc", "uts"];
                let old = names
                    .map(|ns| -> std::io::Result<u64> {
                        Ok(std::fs::metadata(format!("/proc/self/ns/{ns}"))?.ino())
                    })
                    .into_iter()
                    .collect::<std::io::Result<Vec<_>>>()?;
                let isolated = namespaces_v10::enter_if_requested()?;
                external_worker_os_limits()?;
                let new = names
                    .map(|ns| -> std::io::Result<u64> {
                        Ok(std::fs::metadata(format!("/proc/self/ns/{ns}"))?.ino())
                    })
                    .into_iter()
                    .collect::<std::io::Result<Vec<_>>>()?;
                let separated: Vec<bool> = old.iter().zip(new.iter())
                    .map(|(before, after)| before != after)
                    .collect();
                if isolated && !separated.iter().all(|value| *value) {
                    return Err(Error::msg("original Rust Runner namespace probe incomplete"));
                }
                println!("{}",serde_json::json!({
                    "requested":isolated,
                    "user_namespace_isolated":separated[0],
                    "network_isolated":separated[1],
                    "ipc_namespace_isolated":separated[2],
                    "uts_namespace_isolated":separated[3],
                    "uid_gid_mapping_checked":isolated,
                    "seccomp_mode":unsafe {
                        libc::prctl(libc::PR_GET_SECCOMP,0,0,0,0)
                    },
                }));
            }
            Ok(())
        }
        [cmd] if cmd == "--parent-death-policy-probe" => {
            development_opt_in()?;
            let parent = parent_liveness_v10::arm_core_parent_from_host()?;
            parent_liveness_v10::assert_parent_still_armed(parent)?;
            println!("{}", serde_json::json!({
                "kernel_parent_death_signal":libc::SIGKILL,
                "parent_pid_checked":true,
            }));
            Ok(())
        }
        [cmd] if cmd == "--parent-death-hold-probe" => {
            development_opt_in()?;
            let parent = parent_liveness_v10::arm_core_parent_from_host()?;
            parent_liveness_v10::assert_parent_still_armed(parent)?;
            println!("{}", serde_json::json!({"armed":true}));
            io::stdout().flush()?;
            // Isolated CI test only; no guest bytes, socket or network.
            // If the original parent exits, the kernel must kill this child
            // long before the bounded hold completes.
            std::thread::sleep(std::time::Duration::from_secs(12));
            Ok(())
        }
        [cmd] if cmd == "--inherited-fd-policy-probe" => {
            development_opt_in()?;
            fd_guard_v10::require_clean_inherited_fds()?;
            println!("{}", serde_json::json!({"inherited_stdio_only":true}));
            Ok(())
        }
        [cmd] if cmd == "--seccomp-policy-probe" => {
            development_opt_in()?;
            external_worker_os_limits()?;
            // This CLI runs in a throwaway subprocess under real Linux
            // seccomp, with no external guest. A violated execve filter
            // would replace the probe and fail its structured output test.
            #[cfg(target_os = "linux")]
            {
                use std::ffi::CString;
                let tcp = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
                let tcp_errno = std::io::Error::last_os_error().raw_os_error();
                let unix = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
                if unix >= 0 { unsafe { libc::close(unix) }; }
                let cmd = CString::new("/bin/true").unwrap();
                let argv = [cmd.as_ptr(), std::ptr::null()];
                let executed = unsafe {
                    libc::execve(cmd.as_ptr(), argv.as_ptr(), std::ptr::null())
                };
                let exec_errno = std::io::Error::last_os_error().raw_os_error();

                // Real kernel probes, each in a throwaway already-sandboxed
                // child. A mistakenly permitted fork-style clone immediately
                // exits in its child rather than running arbitrary commands.
                let clone_child = unsafe {
                    libc::syscall(
                        libc::SYS_clone,
                        libc::SIGCHLD as libc::c_ulong,
                        0_usize, 0_usize, 0_usize, 0_usize,
                    )
                };
                let clone_errno = std::io::Error::last_os_error().raw_os_error();
                if clone_child == 0 {
                    unsafe {libc::_exit(93)};
                }
                if clone_child > 0 {
                    let mut status = 0_i32;
                    unsafe {libc::waitpid(clone_child as libc::pid_t, &mut status, 0)};
                }
                let clone3_result = unsafe {
                    libc::syscall(libc::SYS_clone3, std::ptr::null::<u8>(), 0_usize)
                };
                let clone3_errno = std::io::Error::last_os_error().raw_os_error();
                // A pointer-free probe is sufficient: the filter must
                // reject the syscall BEFORE the kernel validates arguments.
                // No ring or cross-process fd is created by these checks.
                let ring = unsafe {
                    libc::syscall(libc::SYS_io_uring_setup, 0_u32,
                                  std::ptr::null::<u8>())
                };
                let ring_errno = std::io::Error::last_os_error().raw_os_error();
                let ring_enter = unsafe {
                    libc::syscall(libc::SYS_io_uring_enter, -1_i32,
                                  0_u32, 0_u32, 0_u32,
                                  std::ptr::null::<u8>(), 0_usize)
                };
                let ring_enter_errno = std::io::Error::last_os_error().raw_os_error();
                let ring_register = unsafe {
                    libc::syscall(libc::SYS_io_uring_register, -1_i32,
                                  0_u32, std::ptr::null::<u8>(), 0_u32)
                };
                let ring_register_errno = std::io::Error::last_os_error().raw_os_error();
                let pidfd = unsafe {
                    libc::syscall(libc::SYS_pidfd_getfd, -1_i32, -1_i32, 0_u32)
                };
                let pidfd_errno = std::io::Error::last_os_error().raw_os_error();
                // These intentionally invalid inputs test that Linux BPF
                // denies ancillary descriptor transfer / abstract Unix
                // datagram send before normal argument validation. No
                // message, socketpair or external packet is generated.
                let addressed_target = 1_u8;
                let sendto_addressed = unsafe {
                    libc::syscall(libc::SYS_sendto, -1_i32,
                                  std::ptr::null::<u8>(),0_usize,0_i32,
                                  &addressed_target as *const u8,1_usize)
                };
                let addressed_errno = std::io::Error::last_os_error().raw_os_error();
                // Invalid descriptor proves the unaddressed sendto reached
                // kernel validation, without transmitting any bytes.
                let sendto_unaddressed = unsafe {
                    libc::syscall(libc::SYS_sendto, -1_i32,
                                  std::ptr::null::<u8>(),0_usize,0_i32,
                                  std::ptr::null::<u8>(),0_usize)
                };
                let unaddressed_errno = std::io::Error::last_os_error().raw_os_error();
                let sendmsg = unsafe {
                    libc::syscall(libc::SYS_sendmsg,-1_i32,
                                  std::ptr::null::<u8>(),0_i32)
                };
                let sendmsg_errno = std::io::Error::last_os_error().raw_os_error();
                let recvmsg = unsafe {
                    libc::syscall(libc::SYS_recvmsg,-1_i32,
                                  std::ptr::null::<u8>(),0_i32)
                };
                let recvmsg_errno = std::io::Error::last_os_error().raw_os_error();
                let socketpair = unsafe {
                    libc::syscall(libc::SYS_socketpair,
                                  libc::AF_UNIX,libc::SOCK_STREAM,0_i32,
                                  std::ptr::null_mut::<i32>())
                };
                let socketpair_errno = std::io::Error::last_os_error().raw_os_error();
                // Signal 0 NEVER delivers a signal; if policy regresses
                // the test sees kernel success/error rather than harming
                // the original parent or any sibling process.
                let parent=unsafe {libc::getppid()};
                let signal_parent=unsafe {libc::syscall(libc::SYS_kill,parent,0_i32)};
                let signal_parent_errno=std::io::Error::last_os_error().raw_os_error();
                let thread=unsafe {libc::syscall(libc::SYS_gettid)};
                let thread_signal=unsafe {libc::syscall(libc::SYS_tkill,thread,0_i32)};
                let thread_signal_errno=std::io::Error::last_os_error().raw_os_error();
                let group_signal=unsafe {
                    libc::syscall(libc::SYS_tgkill,libc::getpid(),thread,0_i32)
                };
                let group_signal_errno=std::io::Error::last_os_error().raw_os_error();
                let queued_signal=unsafe {
                    libc::syscall(libc::SYS_rt_sigqueueinfo,parent,0_i32,std::ptr::null::<u8>())
                };
                let queued_signal_errno=std::io::Error::last_os_error().raw_os_error();
                let queued_thread_signal=unsafe {
                    libc::syscall(
                        libc::SYS_rt_tgsigqueueinfo,parent,thread,0_i32,
                        std::ptr::null::<u8>(),
                    )
                };
                let queued_thread_signal_errno=std::io::Error::last_os_error().raw_os_error();
                let pidfd_signal=unsafe {
                    libc::syscall(
                        libc::SYS_pidfd_send_signal,-1_i32,0_i32,
                        std::ptr::null::<u8>(),0_u32,
                    )
                };
                let pidfd_signal_errno=std::io::Error::last_os_error().raw_os_error();
                println!("{}",serde_json::json!({
                    "core_parent_signal_denied":signal_parent == -1 && signal_parent_errno == Some(libc::EPERM),
                    "thread_signal_denied":thread_signal == -1 && thread_signal_errno == Some(libc::EPERM),
                    "thread_group_signal_denied":group_signal == -1 && group_signal_errno == Some(libc::EPERM),
                    "queued_process_signal_denied":queued_signal == -1 && queued_signal_errno == Some(libc::EPERM),
                    "queued_thread_signal_denied":queued_thread_signal == -1 && queued_thread_signal_errno == Some(libc::EPERM),
                    "pidfd_signal_denied":pidfd_signal == -1 && pidfd_signal_errno == Some(libc::EPERM),
                    "unix_sendto_addressed_denied":sendto_addressed == -1 && addressed_errno == Some(libc::EPERM),
                    "unix_sendto_unaddressed_allowed":sendto_unaddressed == -1 && unaddressed_errno == Some(libc::EBADF),
                    "unix_sendmsg_denied":sendmsg == -1 && sendmsg_errno == Some(libc::EPERM),
                    "unix_recvmsg_denied":recvmsg == -1 && recvmsg_errno == Some(libc::EPERM),
                    "unix_socketpair_denied":socketpair == -1 && socketpair_errno == Some(libc::EPERM),
                    "seccomp_mode":unsafe {libc::prctl(libc::PR_GET_SECCOMP,0,0,0,0)},
                    "io_uring_setup_denied":ring == -1 && ring_errno == Some(libc::EPERM),
                    "io_uring_enter_denied":ring_enter == -1 && ring_enter_errno == Some(libc::EPERM),
                    "io_uring_register_denied":ring_register == -1 && ring_register_errno == Some(libc::EPERM),
                    "pidfd_getfd_denied":pidfd == -1 && pidfd_errno == Some(libc::EPERM),
                    "ipv4_socket_denied":tcp == -1 && tcp_errno == Some(libc::EPERM),
                    "unix_socket_allowed":unix >= 0,
                    "execve_denied":executed == -1 && exec_errno == Some(libc::EPERM),
                    "process_clone_denied":clone_child == -1 && clone_errno == Some(libc::EPERM),
                    "clone3_unavailable":clone3_result == -1 && clone3_errno == Some(libc::ENOSYS),
                }));
            }
            Ok(())
        }
        [cmd] if cmd == "--self-test" => {
            let (mut runner, digest) = loaded_runner()?;
            runner.probe_instantiate("inst_smoke123", &digest)?;
            let crm = load_crm_fixture(&mut runner)?;
            assert_eq!(runner.invoke_proposal(
                &crm.installation_id, &crm.artifact_sha256, crm.generation, 2
            )?, 3);
            let extension = load_extension_fixture(&mut runner)?;
            assert_eq!(runner.invoke_extension(
                &extension.installation_id, &extension.artifact_sha256,
                extension.generation, 5, 3,
            )?, 83);
            runner.tick_epoch();
            assert!(runner.unload_exact("inst_smoke123", &digest));
            println!("Postmaster Rust/Wasmtime foundation: typed WIT self-test succeeded");
            Ok(())
        }
        [cmd] if cmd == "--fixture-info" => {
            development_opt_in()?;
            let (mut runner, _) = loaded_runner()?;
            let crm = load_crm_fixture(&mut runner)?;
            // Read-only local fixture metadata for trusted test bootstrap.
            // This is NOT a plugin installation nor a remote attestation API.
            println!("{}", serde_json::json!({
                "plugin_id": crm.plugin_id,
                "installation_id": crm.installation_id,
                "artifact_sha256": crm.artifact_sha256,
                "generation": crm.generation
            }));
            Ok(())
        }
        [cmd] if cmd == "--extension-fixture-info" => {
            development_opt_in()?;
            let (mut runner, _) = loaded_runner()?;
            load_crm_fixture(&mut runner)?;
            let extension = load_extension_fixture(&mut runner)?;
            println!("{}", serde_json::json!({
                "plugin_id": extension.plugin_id,
                "installation_id": extension.installation_id,
                "artifact_sha256": extension.artifact_sha256,
                "generation": extension.generation,
                "supported_kinds": ["event", "filter", "guard", "service", "provider", "ui_slot"]
            }));
            Ok(())
        }
        [cmd] if cmd == "--brokered-fixture-info" => {
            development_opt_in()?;
            let (mut runner, _) = loaded_runner()?;
            load_crm_fixture(&mut runner)?;
            load_extension_fixture(&mut runner)?;
            let brokered = load_brokered_contact_fixture(&mut runner)?;
            println!("{}", serde_json::json!({
                "plugin_id": brokered.plugin_id,
                "installation_id": brokered.installation_id,
                "artifact_sha256": brokered.artifact_sha256,
                "generation": brokered.generation,
                "import": "postmaster:brokered-contact/contact-read@0.1.0#read-engagement",
            }));
            Ok(())
        }
        [cmd] if cmd == "--emit-flex-four-slot-component" => {
            development_opt_in()?;
            let component=wat::parse_str(include_str!(
                "../fixtures/core-flex-four-slot.wat",
            )).map_err(|_|Error::msg("invalid reviewed four-slot Component Model"))?;
            io::stdout().write_all(&component)?;
            Ok(())
        }
        [cmd] if cmd == "--emit-flex-three-slot-component" => {
            development_opt_in()?;
            let component=wat::parse_str(include_str!(
                "../fixtures/core-flex-three-slot.wat",
            )).map_err(|_|Error::msg("invalid signed flex fixture component"))?;
            io::stdout().write_all(&component)?;
            Ok(())
        }
        [cmd] if cmd == "--emit-multi-service-component" => {
            // Developer-controlled fixture byte producer for Ed25519
            // integration tests. Never a plugin signing endpoint.
            development_opt_in()?;
            let component = wat::parse_str(include_str!("../fixtures/core-multi-service.wat"))
                .map_err(|_| Error::msg("invalid fixture component bytes"))?;
            io::stdout().write_all(&component)?;
            Ok(())
        }
        [cmd, socket, uid, connections, plugin_id, installation_id, digest]
            if cmd == "--external-component-ipc-smoke" =>
        {
            serve_external_signed_wasm(
                socket,uid,connections,plugin_id,installation_id,digest,1,
                None,
            )
        }
        [cmd, socket, uid, connections, plugin_id, installation_id, digest, generation]
            if cmd == "--external-component-ipc-smoke" =>
        {
            let generation: u64 = generation.parse()
                .map_err(|_| Error::msg("invalid signed upgrade generation"))?;
            serve_external_signed_wasm(
                socket,uid,connections,plugin_id,installation_id,digest,generation,
                None,
            )
        }
        [cmd,socket,uid,connections,plugin_id,installation_id,digest,
         generation,manifest_sha256,slot_maxima]
            if cmd == "--external-flex-component-ipc-smoke" =>
        {
            let generation:u64=generation.parse()
                .map_err(|_|Error::msg("invalid bounded signed generation"))?;
            serve_external_signed_wasm(
                socket,uid,connections,plugin_id,installation_id,digest,
                generation,Some((manifest_sha256,slot_maxima)),
            )
        }
        [cmd] if cmd == "--multi-service-fixture-info" => {
            development_opt_in()?;
            let (mut runner, _) = loaded_runner()?;
            load_crm_fixture(&mut runner)?;
            load_extension_fixture(&mut runner)?;
            load_brokered_contact_fixture(&mut runner)?;
            let multi = load_multi_service_fixture(&mut runner)?;
            println!("{}", serde_json::json!({
                "plugin_id": multi.plugin_id,
                "installation_id": multi.installation_id,
                "artifact_sha256": multi.artifact_sha256,
                "generation": multi.generation,
                "import": "postmaster:core-services/scalar-services@0.1.0#read-scalar",
                "slots": ["contacts.list_full", "contacts.priority_view"],
            }));
            Ok(())
        }
        [cmd, socket, uid, connections] if cmd == "--ipc-smoke" => {
            development_opt_in()?;
            let allowed_uid: u32 = uid.parse().map_err(|_| Error::msg("invalid Core peer UID"))?;
            let count: usize = connections.parse().map_err(|_| Error::msg("invalid smoke connection count"))?;
            let (mut runner, _) = loaded_runner()?;
            load_crm_fixture(&mut runner)?;
            load_extension_fixture(&mut runner)?;
            load_brokered_contact_fixture(&mut runner)?;
            load_multi_service_fixture(&mut runner)?;
            ipc::serve_smoke_n(Path::new(socket), allowed_uid, count, &runner)?;
            println!("Development-only local IPC/WIT smoke completed");
            Ok(())
        }
        _ => Err(Error::msg(
            "Runner is not production-ready; only --self-test or gated --fixture-info / --ipc-smoke are available",
        )),
    }
}
