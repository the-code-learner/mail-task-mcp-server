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
#include <linux/landlock.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>

#if !defined(__linux__) || !defined(__x86_64__)
#error "v10 Core dev-only socketless candidate requires Linux x86_64"
#endif

#ifndef SECCOMP_RET_KILL_PROCESS
#error "kernel seccomp KILL_PROCESS support mandatory"
#endif

#ifndef LANDLOCK_ACCESS_FS_REFER
#define LANDLOCK_ACCESS_FS_REFER (1ULL << 13)
#endif
#ifndef LANDLOCK_ACCESS_FS_TRUNCATE
#define LANDLOCK_ACCESS_FS_TRUNCATE (1ULL << 14)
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

/* Parse host-pinned, private non-secret directory FDs. Never follow
 * a runtime or candidate string path. Empty/repeated/broad IDs deny.
 * At most six directory descriptors are inherited by the C bootstrap. */
#define MAX_READ_ROOTS 6
static int parse_private_read_fds(
    const char *input, int out[MAX_READ_ROOTS], unsigned *count)
{
    size_t i = 0, len = 0, start = 0;
    unsigned n = 0;
    if (!input || !(len = strlen(input)) || len > 48)
        return -1;
    for (i = 0; i <= len; ++i) {
        if (input[i] == ',' || input[i] == '\0') {
            char number[16];
            size_t span = i - start;
            int parsed = -1;
            unsigned j;
            if (span == 0 || span >= sizeof(number) ||
                n >= MAX_READ_ROOTS) return -1;
            memcpy(number, input + start, span);
            number[span] = '\0';
            parsed = bounded_integer_fd(number);
            if (parsed < 0) return -1;
            for (j = 0; j < n; ++j)
                if (out[j] == parsed) return -1;
            out[n++] = parsed;
            start = i + 1;
        } else if (input[i] < '0' || input[i] > '9') {
            return -1;
        }
    }
    *count = n;
    return n ? 0 : -1;
}

/* Landlock version 3+ is mandatory: older ABIs cannot cover file
 * truncation and cross-directory rename/link REFER. Real Linux syscalls,
 * not libc wrappers, apply the immutable ruleset before candidate exec.
 * The file-descriptor is pinned by the Core host to a private 0700,
 * nonsymlinked disposable workdir. No external path is ever allowed. */
static int install_private_write_landlock(
    int workdir_fd, const int read_roots[MAX_READ_ROOTS], unsigned read_count)
{
    struct stat metadata;
    const unsigned long long basic =
        LANDLOCK_ACCESS_FS_WRITE_FILE |
        LANDLOCK_ACCESS_FS_REMOVE_DIR |
        LANDLOCK_ACCESS_FS_REMOVE_FILE |
        LANDLOCK_ACCESS_FS_MAKE_CHAR |
        LANDLOCK_ACCESS_FS_MAKE_DIR |
        LANDLOCK_ACCESS_FS_MAKE_REG |
        LANDLOCK_ACCESS_FS_MAKE_SOCK |
        LANDLOCK_ACCESS_FS_MAKE_FIFO |
        LANDLOCK_ACCESS_FS_MAKE_BLOCK |
        LANDLOCK_ACCESS_FS_MAKE_SYM |
        LANDLOCK_ACCESS_FS_REFER |
        LANDLOCK_ACCESS_FS_TRUNCATE;
    unsigned long long handled = basic;
    unsigned long long granted_private = basic;
    const unsigned long long runtime_read =
        LANDLOCK_ACCESS_FS_READ_FILE |
        LANDLOCK_ACCESS_FS_READ_DIR |
        LANDLOCK_ACCESS_FS_EXECUTE;
    unsigned n = 0;
    struct landlock_ruleset_attr rules;
    struct landlock_path_beneath_attr beneath;
    int abi = -1;
    int policy_fd = -1;
    int rc = -1;

    if (getuid() == 0 || geteuid() == 0)
        return 132;
    if (read_count > MAX_READ_ROOTS)
        return 141;
    if (read_count) {
        handled |= runtime_read;
        granted_private |= LANDLOCK_ACCESS_FS_READ_FILE |
                           LANDLOCK_ACCESS_FS_READ_DIR;
    }
    if (fstat(workdir_fd, &metadata) != 0 ||
        !S_ISDIR(metadata.st_mode) ||
        metadata.st_uid != geteuid() ||
        (metadata.st_mode & 077) != 0)
        return 133;
    abi = (int)syscall(__NR_landlock_create_ruleset,
                       NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
    if (abi < 3)
        return 134;
#ifdef LANDLOCK_ACCESS_FS_IOCTL_DEV
    if (abi >= 5)
        handled |= LANDLOCK_ACCESS_FS_IOCTL_DEV;
#endif
    memset(&rules, 0, sizeof(rules));
    rules.handled_access_fs = handled;
    policy_fd = (int)syscall(__NR_landlock_create_ruleset,
                              &rules, sizeof(rules), 0);
    if (policy_fd < 0)
        return 135;
    memset(&beneath, 0, sizeof(beneath));
    beneath.allowed_access = granted_private;
    beneath.parent_fd = workdir_fd;
    rc = (int)syscall(__NR_landlock_add_rule, policy_fd,
                      LANDLOCK_RULE_PATH_BENEATH, &beneath, 0);
    if (rc != 0) {
        close(policy_fd);
        return 136;
    }
    /* Explicit source/runtime read roots only. Never grant writes,
     * removal, directory creation, REFER or TRUNCATE under system paths.
     * The original writable workspace does NOT receive EXECUTE here. */
    for (n = 0; n < read_count; ++n) {
        struct stat rootmeta;
        if (read_roots[n] == workdir_fd ||
            fstat(read_roots[n], &rootmeta) != 0 ||
            !S_ISDIR(rootmeta.st_mode) ||
            (rootmeta.st_mode & 0022) != 0) {
            close(policy_fd);
            return 142;
        }
        memset(&beneath, 0, sizeof(beneath));
        beneath.allowed_access = runtime_read;
        beneath.parent_fd = read_roots[n];
        if (syscall(__NR_landlock_add_rule, policy_fd,
                    LANDLOCK_RULE_PATH_BENEATH, &beneath, 0) != 0) {
            close(policy_fd);
            return 143;
        }
    }
    rc = (int)syscall(__NR_landlock_restrict_self, policy_fd, 0);
    close(policy_fd);
    if (rc != 0)
        return 137;
    return 0;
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
    const char *writable = getenv("POSTMASTER_V10_WRITABLE_ROOT_FD");
    const char *readroots = getenv("POSTMASTER_V10_READ_ROOT_FDS");
    int runtime_read_fds[MAX_READ_ROOTS] = {0};
    unsigned runtime_read_count = 0;
    unsigned n = 0;
    int target_fd = -1;
    int ready_fd = -1;
    int prepared_fd = -1;
    int release_fd = -1;
    int writable_fd = -1;
    int ll_error = 0;

    if (argc < 2 || !argv[1] ||
        !dev || strcmp(dev, "1") != 0 ||
        !nonce || strlen(nonce) != 48 ||
        !ready || !*ready) return 110;
    /* The parent is the only party allowed to provide the target FD. */
    target_fd = bounded_fd_path(argv[1]);
    if (target_fd < 0) return 111;
    ready_fd = bounded_integer_fd(ready);
    if (ready_fd < 0) return 112;
    if (writable != NULL) {
        writable_fd = bounded_integer_fd(writable);
        if (writable_fd < 0 || writable_fd == target_fd ||
            writable_fd == ready_fd) return 138;
    }
    if (readroots != NULL) {
        if (writable_fd < 0 ||
            parse_private_read_fds(readroots, runtime_read_fds,
                                   &runtime_read_count) != 0)
            return 144;
        for (n = 0; n < runtime_read_count; ++n) {
            if (runtime_read_fds[n] == writable_fd ||
                runtime_read_fds[n] == target_fd ||
                runtime_read_fds[n] == ready_fd ||
                fcntl(runtime_read_fds[n], F_GETFD) < 0)
                return 145;
        }
    }
    if ((prepared != NULL) != (release != NULL)) return 120;
    if (prepared != NULL) {
        prepared_fd = bounded_integer_fd(prepared);
        release_fd = bounded_integer_fd(release);
        if (prepared_fd < 0 || release_fd < 0 ||
            prepared_fd == release_fd ||
            prepared_fd == ready_fd || release_fd == ready_fd ||
            prepared_fd == target_fd || release_fd == target_fd ||
            prepared_fd == writable_fd || release_fd == writable_fd)
            return 121;
    }
    if (ready_fd == target_fd) return 113;
    if (fcntl(target_fd, F_GETFD) < 0 || fcntl(ready_fd, F_GETFD) < 0)
        return 114;
    for (n = 0; n < runtime_read_count; ++n) {
        if (runtime_read_fds[n] == prepared_fd ||
            runtime_read_fds[n] == release_fd) return 146;
    }
    if (writable_fd >= 0 && fcntl(writable_fd, F_GETFD) < 0)
        return 139;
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
    /* The original nonroot private-root Landlock WRITE fence is installed
     * before seccomp and before any target code. Kernel failure exits. */
    if (writable_fd >= 0) {
        ll_error = install_private_write_landlock(
            writable_fd, runtime_read_fds, runtime_read_count);
        if (ll_error != 0) return ll_error;
        if (close(writable_fd) != 0) return 140;
        for (n = 0; n < runtime_read_count; ++n)
            if (close(runtime_read_fds[n]) != 0) return 147;
    }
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
