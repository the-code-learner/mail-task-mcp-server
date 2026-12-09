/*
 * Development-only original Postmaster v10 Core candidate no-network launcher.
 *
 * The TRUSTED HOST pins the SHA-256 of THIS COMPILED binary independently
 * from the candidate executable SHA-256 before creating either process.
 * Linux x86_64 ONLY. No Docker, CAP_SYS_ADMIN, network namespace, userns,
 * preexec_fn, setuid, sudo, ambient mail credentials, shell or runtime Python
 * permission check. The kernel enforces this inherited seccomp filter for
 * the subsequently exec'd candidate and all forked children.
 *
 * This is a NETWORK-SYSCALL FENCE, NOT a filesystem/network namespace,
 * OCI release isolation, credential sandbox, or complete Core promotion.
 * Its intended use is with the synthetic private v10 candidate supervisor,
 * where the only inherited FDs are a pinned original executable, this
 * pinned launcher and a one-time pipe to the parent. All other FDs are
 * closed by Python Popen(close_fds=True).
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>

#if !defined(__linux__) || !defined(__x86_64__)
#error "v10 Core dev-only socketless candidate requires Linux x86_64"
#endif

#ifndef SECCOMP_RET_KILL_PROCESS
#error "kernel seccomp KILL_PROCESS support mandatory"
#endif

#define DENY(nr) \
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (nr), 0, 1), \
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA))

static const struct sock_filter no_network[] = {
    /* Fail closed on non-x86_64 architecture. x32 ABI shares AUDIT_ARCH. */
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
             offsetof(struct seccomp_data, arch)),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
             offsetof(struct seccomp_data, nr)),
    /* Stop x32 syscall namespace, not just ordinary 64-bit socket(). */
    BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 0x40000000U, 0, 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
    /* Deny even AF_UNIX: a candidate may not call trusted local services.
     * Network socket syscalls cannot be reached through fork/exec either. */
    DENY(__NR_socket),
    DENY(__NR_socketpair),
    DENY(__NR_connect),
    DENY(__NR_bind),
    DENY(__NR_listen),
    DENY(__NR_accept),
    DENY(__NR_accept4),
    DENY(__NR_sendto),
    DENY(__NR_sendmsg),
    DENY(__NR_recvfrom),
    DENY(__NR_recvmsg),
    DENY(__NR_shutdown),
    DENY(__NR_getsockopt),
    DENY(__NR_setsockopt),
    DENY(__NR_getpeername),
    DENY(__NR_getsockname),
#ifdef __NR_sendmmsg
    DENY(__NR_sendmmsg),
#endif
#ifdef __NR_recvmmsg
    DENY(__NR_recvmmsg),
#endif
#ifdef __NR_io_uring_setup
    DENY(__NR_io_uring_setup),
#endif
#ifdef __NR_io_uring_enter
    DENY(__NR_io_uring_enter),
#endif
#ifdef __NR_io_uring_register
    DENY(__NR_io_uring_register),
#endif
#ifdef __NR_bpf
    DENY(__NR_bpf),
#endif
#ifdef __NR_ptrace
    DENY(__NR_ptrace),
#endif
#ifdef __NR_pidfd_getfd
    DENY(__NR_pidfd_getfd),
#endif
#ifdef __NR_process_vm_readv
    DENY(__NR_process_vm_readv),
#endif
#ifdef __NR_process_vm_writev
    DENY(__NR_process_vm_writev),
#endif
#ifdef __NR_userfaultfd
    DENY(__NR_userfaultfd),
#endif
#ifdef __NR_perf_event_open
    DENY(__NR_perf_event_open),
#endif
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
};

static int bounded_fd_path(const char *arg)
{
    static const char prefix[] = "/proc/self/fd/";
    size_t i = sizeof(prefix) - 1;
    unsigned long fd = 0;
    if (strncmp(arg, prefix, i) != 0 || !arg[i]) return -1;
    for (; arg[i]; ++i) {
        if (arg[i] < '0' || arg[i] > '9') return -1;
        fd = fd * 10U + (unsigned long)(arg[i] - '0');
        if (fd > 1048576U) return -1;
    }
    return fd >= 3U ? (int)fd : -1;
}

static int bounded_integer_fd(const char *text)
{
    char *end = NULL;
    long parsed = -1;
    if (!text || !*text) return -1;
    errno = 0;
    parsed = strtol(text, &end, 10);
    if (errno || !end || *end || parsed < 3 || parsed > 1048576)
        return -1;
    return (int)parsed;
}

int main(int argc, char **argv)
{
    struct rlimit zero = {0, 0};
    struct sock_fprog program = {
        .len = (unsigned short)(sizeof(no_network) / sizeof(no_network[0])),
        .filter = (struct sock_filter *)no_network,
    };
    const char *dev = getenv("POSTMASTER_V10_SYNTHETIC_CANDIDATE_ONLY");
    const char *nonce = getenv("POSTMASTER_V10_CANDIDATE_READY_NONCE");
    const char *ready = getenv("POSTMASTER_V10_CANDIDATE_READY_FD");
    const char *prepared = getenv("POSTMASTER_V10_CGROUP_PREPARED_FD");
    const char *release = getenv("POSTMASTER_V10_CGROUP_RELEASE_FD");
    int target_fd = -1;
    int ready_fd = -1;
    int prepared_fd = -1;
    int release_fd = -1;

    if (argc < 2 || !argv[1] ||
        !dev || strcmp(dev, "1") != 0 ||
        !nonce || strlen(nonce) != 48 ||
        !ready || !*ready) return 110;
    /* The parent is the only party allowed to provide the target FD. */
    target_fd = bounded_fd_path(argv[1]);
    if (target_fd < 0) return 111;
    ready_fd = bounded_integer_fd(ready);
    if (ready_fd < 0) return 112;
    if ((prepared != NULL) != (release != NULL)) return 120;
    if (prepared != NULL) {
        prepared_fd = bounded_integer_fd(prepared);
        release_fd = bounded_integer_fd(release);
        if (prepared_fd < 0 || release_fd < 0 ||
            prepared_fd == release_fd ||
            prepared_fd == ready_fd || release_fd == ready_fd ||
            prepared_fd == target_fd || release_fd == target_fd)
            return 121;
    }
    if (ready_fd == target_fd) return 113;
    if (fcntl(target_fd, F_GETFD) < 0 || fcntl(ready_fd, F_GETFD) < 0)
        return 114;
    if (prepared_fd >= 0 &&
        (fcntl(prepared_fd, F_GETFD) < 0 ||
         fcntl(release_fd, F_GETFD) < 0))
        return 122;
    if (setrlimit(RLIMIT_CORE, &zero) != 0)
        return 115;
    if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0)
        return 116;
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
        return 117;
    /* MUST be installed before the target program executes one syscall. */
    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program) != 0)
        return 118;
    /* OPTIONAL pre-exec cgroup admission barrier. The trusted kernel-
     * pinned launcher is the ONLY executable code before the host moves
     * the PID into its previously delegated cgroup v2 directory. No
     * target Python opcode is allowed before receiving an EXACT GO byte.
     * If the parent closes the pipe or placement fails, exit without
     * running the target. This does not grant filesystem access. */
    if (prepared_fd >= 0) {
        const char prepared_byte = 'P';
        char allow = 0;
        ssize_t got = 0;
        if (write(prepared_fd, &prepared_byte, 1) != 1)
            return 123;
        if (close(prepared_fd) != 0)
            return 124;
        do {
            got = read(release_fd, &allow, 1);
        } while (got < 0 && errno == EINTR);
        if (got != 1 || allow != 'G')
            return 125;
        if (close(release_fd) != 0)
            return 126;
    }
    /* A synthetic candidate can exec itself, but every child process
     * inherits the installed socketless seccomp/NNP policy. */
    execv(argv[1], &argv[1]);
    _exit(119);
}
