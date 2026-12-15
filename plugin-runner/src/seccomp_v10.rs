//! Minimal Linux seccomp-bpf for the explicit signed external WASM worker.
//!
//! Defense in depth, NOT a syscall allowlist / complete sandbox. Host-owned
//! Core services remain brokered; the guest has no WASI/network imports.
//! Restricts creation of non-AF_UNIX sockets and selected privilege /
//! process manipulation syscalls before reading external component bytes.
//! Default allow is intentional for the current Wasmtime JIT; a measured
//! positive syscall allowlist and namespace sandbox are future requirements.
use wasmtime::{Error, Result};

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const AUDIT_ARCH_NATIVE: u32 = 0xc000_003e;
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const AUDIT_ARCH_NATIVE: u32 = 0xc000_00b7;

#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
mod native {
    use super::*;
    use std::io;

    const LD_W_ABS: u16 = 0x20;
    const ALU_AND_K: u16 = 0x54;
    const JMP_JEQ_K: u16 = 0x15;
    const JMP_JGE_K: u16 = 0x35;
    const RET_K: u16 = 0x06;

    // SECCOMP_RET_KILL_PROCESS on unexpected architecture; return EPERM for
    // blocked syscall numbers rather than killing a legitimate host test.
    const KILL: u32 = 0x8000_0000;
    const DENY: u32 = 0x0005_0000 | libc::EPERM as u32;
    // glibc pthread_create first tries clone3 on some Linux systems.
    // ENOSYS here forces a fallback to legacy clone, which is checked
    // below for the CLONE_THREAD bit. Returning EPERM may break JIT
    // worker threading, while allowing clone3 would permit fork-like
    // child creation because seccomp cannot dereference clone_args.
    const CLONE3_FALLBACK: u32 = 0x0005_0000 | libc::ENOSYS as u32;
    const ALLOW: u32 = 0x7fff_0000;

    fn ins(code: u16, jt: u8, jf: u8, k: u32) -> libc::sock_filter {
        libc::sock_filter {code, jt, jf, k}
    }

    fn deny_syscall(filter: &mut Vec<libc::sock_filter>, nr: libc::c_long) {
        filter.push(ins(JMP_JEQ_K, 0, 1, nr as u32));
        filter.push(ins(RET_K, 0, 0, DENY));
    }

    pub(super) fn program() -> Vec<libc::sock_filter> {
        let mut f = vec![
            ins(LD_W_ABS, 0, 0, 4), // seccomp_data.arch
            ins(JMP_JEQ_K, 1, 0, AUDIT_ARCH_NATIVE),
            ins(RET_K, 0, 0, KILL), // never evaluate other-architecture syscalls
            ins(LD_W_ABS, 0, 0, 0), // seccomp_data.nr
        ];

        // Prevent x32 ABI bypass (same AUDIT_ARCH_X86_64, high syscall bit).
        #[cfg(target_arch = "x86_64")]
        {
            f.push(ins(JMP_JGE_K, 0, 1, 0x4000_0000));
            f.push(ins(RET_K, 0, 0, KILL));
        }

        // No child binary execution, cross-process memory/ptrace or privileged
        // host-kernel interfaces. Clone-based threading remains permitted
        // (current Wasmtime JIT may require it), so this is not a full sandbox.
        for nr in [
            libc::SYS_execve, libc::SYS_execveat, libc::SYS_ptrace,
            libc::SYS_mount, libc::SYS_umount2, libc::SYS_unshare,
            libc::SYS_setns, libc::SYS_bpf, libc::SYS_perf_event_open,
            libc::SYS_keyctl, libc::SYS_process_vm_readv,
            libc::SYS_process_vm_writev, libc::SYS_open_by_handle_at,
            // A preexisting io_uring fd can submit kernel work that bypasses
            // this syscall-entry BPF policy. No async kernel ring is required
            // for the original signed Wasmtime guest/AF_UNIX worker.
            libc::SYS_io_uring_setup, libc::SYS_io_uring_enter,
            libc::SYS_io_uring_register,
            // Prevent obtaining other-process descriptors using a pidfd.
            libc::SYS_pidfd_getfd,
            // A same-UID worker must not signal or kill the real Core,
            // other workers or its supervisor. Preserve self-thread
            // tgkill separately for libc/Rust fault and abort machinery.
            libc::SYS_kill, libc::SYS_tkill, libc::SYS_pidfd_send_signal,
            libc::SYS_rt_sigqueueinfo, libc::SYS_rt_tgsigqueueinfo,
            // Abstract AF_UNIX datagram sendto can reach another local
            // process without connect(2). Ancillary sendmsg/recvmsg can
            // transfer SCM_RIGHTS despite the Core-owned typed IPC. The
            // signed worker uses read/write on its authenticated stream;
            // it needs none of these kernel interfaces or socketpair.
            libc::SYS_sendmsg, libc::SYS_sendmmsg,
            libc::SYS_recvmsg, libc::SYS_recvmmsg, libc::SYS_socketpair,
        ] {
            deny_syscall(&mut f, nr);
        }
        #[cfg(target_arch = "x86_64")]
        {
            deny_syscall(&mut f, libc::SYS_fork);
            deny_syscall(&mut f, libc::SYS_vfork);
        }

        // clone3's flags reside BEHIND a userspace pointer, so seccomp BPF
        // cannot inspect them. Return ENOSYS rather than allowing a fork-like
        // child or disrupting libc's safe pthread legacy-clone fallback.
        f.push(ins(JMP_JEQ_K, 0, 1, libc::SYS_clone3 as u32));
        f.push(ins(RET_K, 0, 0, CLONE3_FALLBACK));

        // Legacy clone(2) flags are the first scalar syscall argument on
        // both x86_64 and aarch64. Allow ONLY CLONE_THREAD (same thread
        // group); plain SIGCHLD fork-style clone and another PID/process
        // are denied BEFORE they can run or escape into another namespace.
        //
        // JF=5 skips the exact five instructions which handle SYS_clone.
        f.push(ins(JMP_JEQ_K, 0, 5, libc::SYS_clone as u32));
        f.push(ins(LD_W_ABS, 0, 0, 16)); // low32 seccomp_data.args[0]
        f.push(ins(ALU_AND_K, 0, 0, libc::CLONE_THREAD as u32));
        f.push(ins(JMP_JEQ_K, 1, 0, libc::CLONE_THREAD as u32));
        f.push(ins(RET_K, 0, 0, DENY));
        f.push(ins(RET_K, 0, 0, ALLOW));

        // libc raise/pthread_kill may use tgkill for the current thread
        // group. Only the exact Runner PID is accepted as tgid.
        f.push(ins(JMP_JEQ_K, 0, 4, libc::SYS_tgkill as u32));
        f.push(ins(LD_W_ABS, 0, 0, 16));
        f.push(ins(JMP_JEQ_K, 1, 0, unsafe {libc::getpid()} as u32));
        f.push(ins(RET_K, 0, 0, DENY));
        f.push(ins(RET_K, 0, 0, ALLOW));
        // Once the trusted Core armed PDEATHSIG, native code cannot clear
        // or alter it. GET remains available for the independent check.
        f.push(ins(JMP_JEQ_K, 0, 3, libc::SYS_prctl as u32));
        f.push(ins(LD_W_ABS, 0, 0, 16));
        f.push(ins(JMP_JEQ_K, 0, 1, libc::PR_SET_PDEATHSIG as u32));
        f.push(ins(RET_K, 0, 0, DENY));
        f.push(ins(LD_W_ABS, 0, 0, 0)); // reload syscall number
        // A plugin must not establish an outbound socket connection even if
        // a future host function supplies a descriptor.
        deny_syscall(&mut f, libc::SYS_connect);

        // UnixStream::write uses send(fd, ..., MSG_NOSIGNAL), which reaches
        // sendto(fd, ..., NULL, 0). Blocking all sendto breaks authenticated
        // Core IPC. Permit ONLY zero destination pointer + zero address length,
        // checking both halves of each 64-bit seccomp_data argument.
        // An explicitly addressed AF_UNIX datagram is denied with EPERM.
        // On non-sendto syscalls JF skips the exact ten instruction body.
        f.push(ins(JMP_JEQ_K, 0, 10, libc::SYS_sendto as u32));
        f.push(ins(LD_W_ABS, 0, 0, 48)); // args[4], low32
        f.push(ins(JMP_JEQ_K, 0, 7, 0));
        f.push(ins(LD_W_ABS, 0, 0, 52)); // args[4], high32
        f.push(ins(JMP_JEQ_K, 0, 5, 0));
        f.push(ins(LD_W_ABS, 0, 0, 56)); // args[5], low32
        f.push(ins(JMP_JEQ_K, 0, 3, 0));
        f.push(ins(LD_W_ABS, 0, 0, 60)); // args[5], high32
        f.push(ins(JMP_JEQ_K, 0, 1, 0));
        f.push(ins(RET_K, 0, 0, ALLOW));
        f.push(ins(RET_K, 0, 0, DENY));

        // Only AF_UNIX is needed for the authenticated local IPC listener.
        // On socket() other domains (IPv4, IPv6, AF_PACKET, AF_NETLINK, etc.)
        // fail with EPERM. The four-instruction block ends in RET_ALLOW.
        f.push(ins(JMP_JEQ_K, 0, 3, libc::SYS_socket as u32));
        f.push(ins(LD_W_ABS, 0, 0, 16)); // low32 seccomp_data.args[0]
        f.push(ins(JMP_JEQ_K, 1, 0, libc::AF_UNIX as u32));
        f.push(ins(RET_K, 0, 0, DENY));
        f.push(ins(RET_K, 0, 0, ALLOW));
        f
    }

    pub(super) fn install() -> Result<()> {
        // external_worker_os_limits establishes NO_NEW_PRIVS first.
        if unsafe {libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0)} != 1 {
            return Err(Error::msg("signed seccomp requires no_new_privs"));
        }
        let mut filters = program();
        let size = u16::try_from(filters.len())
            .map_err(|_| Error::msg("signed seccomp filter too large"))?;
        let prog = libc::sock_fprog {len:size, filter:filters.as_mut_ptr()};
        let result = unsafe {
            libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER,
                        &prog as *const libc::sock_fprog)
        };
        if result != 0 {
            return Err(Error::msg(format!(
                "kernel refused signed worker seccomp: {}",
                io::Error::last_os_error(),
            )));
        }
        if unsafe {libc::prctl(libc::PR_GET_SECCOMP, 0, 0, 0, 0)} != 2 {
            return Err(Error::msg("kernel did not enable signed worker seccomp"));
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn program_checks_native_architecture_and_restricts_socket_domain() {
            let f = program();
            assert_eq!(f[0].k, 4);
            assert_eq!(f[1].k, AUDIT_ARCH_NATIVE);
            assert_eq!(f[2].k, KILL);
            let pos = f.iter().position(|x| x.k == libc::SYS_socket as u32
                && x.code == JMP_JEQ_K).unwrap();
            assert_eq!(f[pos].jf, 3);
            assert_eq!(f[pos + 1].k, 16);
            assert_eq!(f[pos + 2].k, libc::AF_UNIX as u32);
            assert_eq!(f[pos + 3].k, DENY);
            assert_eq!(f[pos + 4].k, ALLOW);
        }

        #[test]
        fn clone3_must_not_spawn_processes_and_clone_requires_thread_group() {
            let f = program();
            let idx = f.iter().position(|x| x.k == libc::SYS_clone3 as u32
                && x.code == JMP_JEQ_K).unwrap();
            assert_eq!(f[idx + 1].k, CLONE3_FALLBACK);
            let legacy = f.iter().position(|x| x.k == libc::SYS_clone as u32
                && x.code == JMP_JEQ_K).unwrap();
            assert_eq!(f[legacy].jf, 5);
            assert_eq!(f[legacy + 1].k, 16);
            assert_eq!(f[legacy + 2].code, ALU_AND_K);
            assert_eq!(f[legacy + 2].k, libc::CLONE_THREAD as u32);
            assert_eq!(f[legacy + 3].k, libc::CLONE_THREAD as u32);
            assert_eq!(f[legacy + 4].k, DENY);
            assert_eq!(f[legacy + 5].k, ALLOW);
        }

        #[test]
        fn sendto_requires_zero_destination_pointer_and_length() {
            let f = program();
            let start = f.iter().position(|x|
                x.code == JMP_JEQ_K && x.k == libc::SYS_sendto as u32
            ).unwrap();
            assert_eq!(f[start].jf, 10);
            for (offset, expected) in [(1, 48), (3, 52), (5, 56), (7, 60)] {
                assert_eq!(f[start+offset].code, LD_W_ABS);
                assert_eq!(f[start+offset].k, expected);
            }
            for (offset, skip) in [(2, 7), (4, 5), (6, 3), (8, 1)] {
                assert_eq!(f[start+offset].code, JMP_JEQ_K);
                assert_eq!(f[start+offset].k, 0);
                assert_eq!(f[start+offset].jf, skip);
            }
            assert_eq!(f[start+9].k, ALLOW);
            assert_eq!(f[start+10].k, DENY);
        }

        #[test]
        fn forbidden_syscalls_are_returned_as_errno_not_allowed() {
            let f = program();
            for nr in [
                libc::SYS_execve, libc::SYS_mount, libc::SYS_ptrace,
                libc::SYS_connect, libc::SYS_io_uring_setup,
                libc::SYS_io_uring_enter, libc::SYS_io_uring_register,
                libc::SYS_pidfd_getfd,
                libc::SYS_sendmsg, libc::SYS_sendmmsg,
                libc::SYS_recvmsg, libc::SYS_recvmmsg, libc::SYS_socketpair,
            ] {
                assert!(f.windows(2).any(|p| p[0].k == nr as u32
                    && p[0].code == JMP_JEQ_K && p[1].k == DENY));
            }
        }
    }
}

pub fn install_signed_worker_filter() -> Result<()> {
    #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
    { return native::install(); }
    #[cfg(not(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64"))))]
    { Err(Error::msg("signed seccomp requires supported Linux x86_64/aarch64")) }
}
