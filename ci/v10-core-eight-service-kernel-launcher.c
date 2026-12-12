/*
 * Development-only original eight-service Postmaster v10 Core:
 * kernel-enforced IPv4/IPv6 socket denial + Landlock write-root confinement.
 *
 * The older original v10-core-no-network-launcher.c is deliberately UNCHANGED:
 * it is fully socketless and suitable for socket-free guests, but cannot run
 * Python asyncio, which needs AF_UNIX socketpair for local event-loop wakeup.
 *
 * This independent CI-only profile allows AF_UNIX SOCK_STREAM socket/socketpair ONLY.
 * It DENIES connect/bind/listen/accept/sendmsg/recvmsg, IP sockets, and
 * hostile introspection syscalls before exec of the exact host-opened Python
 * ELF. sendto/recvfrom are retained solely for local socketpair self-pipes:
 * with no inherited network FDs and no IP socket() creation they cannot
 * communicate with external IP services. Docker additionally uses --network
 * none, --read-only, --cap-drop ALL, NNP and no host mounts.
 *
 * Landlock ABI >= 3 applies a write fence allowing writes ONLY within the
 * pinned private 0700 /tmp workdir; system root is read/execute only.
 * Read access to "/" is deliberate: this is NOT a confidential-data read
 * isolation boundary or a full production policy. Never use outside
 * source-pinned disposable GitHub CI.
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
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#if !defined(__linux__) || !defined(__x86_64__)
#error "Postmaster v10 original Core kernel profile requires Linux x86_64"
#endif
#if !defined(SECCOMP_RET_KILL_PROCESS) || !defined(__NR_landlock_create_ruleset)
#error "mandatory seccomp kill and Landlock kernel interfaces absent"
#endif
#ifndef LANDLOCK_ACCESS_FS_REFER
#define LANDLOCK_ACCESS_FS_REFER (1ULL << 13)
#endif
#ifndef LANDLOCK_ACCESS_FS_TRUNCATE
#define LANDLOCK_ACCESS_FS_TRUNCATE (1ULL << 14)
#endif

#define DROP_NR(nr) \
    BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, (nr), 0, 1), \
    BPF_STMT(BPF_RET|BPF_K, SECCOMP_RET_ERRNO|(EPERM & SECCOMP_RET_DATA))

/* Check the socket family as a *kernel syscall argument*, never via a
 * userland Python string. A new IPv4/IPv6 socket cannot be created. */
#ifndef SOCK_TYPE_MASK
#define SOCK_TYPE_MASK 0x0f
#endif

#define CHECK_UNIX_SOCKET(syscall_number) \
    BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, (syscall_number), 0, 8), \
    BPF_STMT(BPF_LD|BPF_W|BPF_ABS, offsetof(struct seccomp_data,args[0])), \
    BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, AF_UNIX, 1, 0), \
    BPF_STMT(BPF_RET|BPF_K, SECCOMP_RET_ERRNO|(EPERM & SECCOMP_RET_DATA)), \
    BPF_STMT(BPF_LD|BPF_W|BPF_ABS, offsetof(struct seccomp_data,args[1])), \
    BPF_STMT(BPF_ALU|BPF_AND|BPF_K, SOCK_TYPE_MASK), \
    BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, SOCK_STREAM, 1, 0), \
    BPF_STMT(BPF_RET|BPF_K, SECCOMP_RET_ERRNO|(EPERM & SECCOMP_RET_DATA)), \
    BPF_STMT(BPF_RET|BPF_K, SECCOMP_RET_ALLOW), \
    BPF_STMT(BPF_LD|BPF_W|BPF_ABS, offsetof(struct seccomp_data,nr))

static const struct sock_filter no_ip_and_no_unix_connect[] = {
    BPF_STMT(BPF_LD|BPF_W|BPF_ABS, offsetof(struct seccomp_data,arch)),
    BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, AUDIT_ARCH_X86_64, 1, 0),
    BPF_STMT(BPF_RET|BPF_K, SECCOMP_RET_KILL_PROCESS),
    BPF_STMT(BPF_LD|BPF_W|BPF_ABS, offsetof(struct seccomp_data,nr)),
    BPF_JUMP(BPF_JMP|BPF_JGE|BPF_K, 0x40000000U, 0, 1),
    BPF_STMT(BPF_RET|BPF_K, SECCOMP_RET_KILL_PROCESS),
    CHECK_UNIX_SOCKET(__NR_socket),
    CHECK_UNIX_SOCKET(__NR_socketpair),
    DROP_NR(__NR_connect),
    DROP_NR(__NR_bind),
    DROP_NR(__NR_listen),
    DROP_NR(__NR_accept),
    DROP_NR(__NR_accept4),
    DROP_NR(__NR_sendmsg),
    DROP_NR(__NR_recvmsg),
    DROP_NR(__NR_sendmmsg),
    DROP_NR(__NR_recvmmsg),
#ifdef __NR_io_uring_setup
    DROP_NR(__NR_io_uring_setup),
    DROP_NR(__NR_io_uring_enter),
    DROP_NR(__NR_io_uring_register),
#endif
#ifdef __NR_bpf
    DROP_NR(__NR_bpf),
#endif
#ifdef __NR_ptrace
    DROP_NR(__NR_ptrace),
#endif
#ifdef __NR_pidfd_getfd
    DROP_NR(__NR_pidfd_getfd),
#endif
#ifdef __NR_process_vm_readv
    DROP_NR(__NR_process_vm_readv),
#endif
#ifdef __NR_process_vm_writev
    DROP_NR(__NR_process_vm_writev),
#endif
#ifdef __NR_userfaultfd
    DROP_NR(__NR_userfaultfd),
#endif
#ifdef __NR_perf_event_open
    DROP_NR(__NR_perf_event_open),
#endif
    BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW),
};

static int bounded_fd(const char *text) {
    long v=0;
    char *end=NULL;
    if (!text || !*text || strlen(text)>7) return -1;
    errno=0;
    v=strtol(text,&end,10);
    if (errno || !end || *end || v<3 || v>1048576) return -1;
    return (int)v;
}

static int bounded_exec_fd(const char *text) {
    const char prefix[]="/proc/self/fd/";
    size_t i=sizeof(prefix)-1;
    if (!text || strncmp(text,prefix,i)!=0) return -1;
    return bounded_fd(text+i);
}

static int install_landlock(int writable,int readonly) {
    struct stat w, r;
    struct landlock_ruleset_attr rules;
    struct landlock_path_beneath_attr beneath;
    const unsigned long long write_bits =
        LANDLOCK_ACCESS_FS_WRITE_FILE|
        LANDLOCK_ACCESS_FS_REMOVE_DIR|
        LANDLOCK_ACCESS_FS_REMOVE_FILE|
        LANDLOCK_ACCESS_FS_MAKE_CHAR|
        LANDLOCK_ACCESS_FS_MAKE_DIR|
        LANDLOCK_ACCESS_FS_MAKE_REG|
        LANDLOCK_ACCESS_FS_MAKE_SOCK|
        LANDLOCK_ACCESS_FS_MAKE_FIFO|
        LANDLOCK_ACCESS_FS_MAKE_BLOCK|
        LANDLOCK_ACCESS_FS_MAKE_SYM|
        LANDLOCK_ACCESS_FS_REFER|
        LANDLOCK_ACCESS_FS_TRUNCATE;
    const unsigned long long read_bits =
        LANDLOCK_ACCESS_FS_READ_FILE|
        LANDLOCK_ACCESS_FS_READ_DIR|
        LANDLOCK_ACCESS_FS_EXECUTE;
    int abi=-1, fd=-1, result=-1;
    if (fstat(writable,&w)!=0 || fstat(readonly,&r)!=0) return 132;
    if (!S_ISDIR(w.st_mode) || w.st_uid!=geteuid() ||
        (w.st_mode&077)!=0 || !S_ISDIR(r.st_mode) ||
        (r.st_mode&0022)!=0 || w.st_dev==0 || r.st_dev==0) return 133;
    abi=(int)syscall(__NR_landlock_create_ruleset,NULL,0,
                     LANDLOCK_CREATE_RULESET_VERSION);
    if (abi<3) return 134;
    memset(&rules,0,sizeof(rules));
    rules.handled_access_fs=write_bits|read_bits;
#ifdef LANDLOCK_ACCESS_FS_IOCTL_DEV
    if (abi>=5) rules.handled_access_fs|=LANDLOCK_ACCESS_FS_IOCTL_DEV;
#endif
    fd=(int)syscall(__NR_landlock_create_ruleset,&rules,sizeof(rules),0);
    if (fd<0) return 135;
    memset(&beneath,0,sizeof(beneath));
    beneath.parent_fd=readonly;
    beneath.allowed_access=read_bits;
    result=(int)syscall(__NR_landlock_add_rule,fd,
                        LANDLOCK_RULE_PATH_BENEATH,&beneath,0);
    if (result!=0) {close(fd);return 136;}
    memset(&beneath,0,sizeof(beneath));
    beneath.parent_fd=writable;
    beneath.allowed_access=write_bits|
                           LANDLOCK_ACCESS_FS_READ_FILE|
                           LANDLOCK_ACCESS_FS_READ_DIR;
    result=(int)syscall(__NR_landlock_add_rule,fd,
                        LANDLOCK_RULE_PATH_BENEATH,&beneath,0);
    if (result!=0) {close(fd);return 137;}
    result=(int)syscall(__NR_landlock_restrict_self,fd,0);
    close(fd);
    if (result!=0) return 138;
    return 0;
}

int main(int argc,char **argv) {
    struct rlimit zero={0,0};
    struct sock_fprog program={
        .len=(unsigned short)(sizeof(no_ip_and_no_unix_connect)/
                              sizeof(no_ip_and_no_unix_connect[0])),
        .filter=(struct sock_filter *)no_ip_and_no_unix_connect,
    };
    const char *opt=getenv("POSTMASTER_V10_SYNTHETIC_CANDIDATE_ONLY");
    const char *nonce=getenv("POSTMASTER_V10_CANDIDATE_READY_NONCE");
    const char *ready=getenv("POSTMASTER_V10_KERNEL_FILTER_READY_FD");
    const char *writable=getenv("POSTMASTER_V10_WRITABLE_ROOT_FD");
    const char *readonly=getenv("POSTMASTER_V10_READONLY_ROOT_FD");
    int exe=-1,readyfd=-1,workfd=-1,rootfd=-1;
    struct stat executable;
    const char proof='K';
    /* This separate, pinned, read-only rollback process is ONLY an offline
     * source audit and a negative socket syscall probe. It is not a legacy
     * scheduled worker. Both allowed child profiles inherit IDENTICAL
     * seccomp and Landlock filters, no broader kernel networking access. */
    const int original_core=
        argc==4 &&
        strcmp(argv[2],"/opt/postmaster/ci/v10_container_supervised_child.py")==0 &&
        strcmp(argv[3],"--ci-original-eight-service-child")==0;
    const int original_rollback_readonly=
        argc==4 &&
        strcmp(argv[2],"/opt/postmaster/ci/v10_container_rollback_mail_egress_child.py")==0 &&
        strcmp(argv[3],"--ci-rollback-legacy-mail-fenced-child")==0;
    /* A third exact, kernel-confined host-only broker child can read one
     * inherited private IPC control frame. NO wildcard script, MCP-supplied
     * executable, arbitrary argv, network family or new syscall allowed. */
    const int original_broker_dispatch=
        argc==4 &&
        strcmp(argv[2],"/opt/postmaster/ci/v10_container_original_mail_broker_child.py")==0 &&
        strcmp(argv[3],"--ci-original-mail-egress-broker-child")==0;
    if (argc!=4 || (!(original_core || original_rollback_readonly) &&
                    !original_broker_dispatch) ||
        !opt || strcmp(opt,"1")!=0 ||
        !nonce || strlen(nonce)!=48 ||
        !ready || !writable || !readonly ||
        getuid()==0 || geteuid()==0) return 110;
    exe=bounded_exec_fd(argv[1]);
    readyfd=bounded_fd(ready);
    workfd=bounded_fd(writable);
    rootfd=bounded_fd(readonly);
    if (exe<3 || readyfd<3 || workfd<3 || rootfd<3 ||
        exe==readyfd || exe==workfd || exe==rootfd ||
        readyfd==workfd || readyfd==rootfd || workfd==rootfd)
        return 111;
    if (fstat(exe,&executable)!=0 || !S_ISREG(executable.st_mode) ||
        !(executable.st_mode&S_IXUSR) ||
        (executable.st_mode&(S_IWGRP|S_IWOTH))!=0)
        return 112;
    if (fcntl(readyfd,F_GETFD)<0 ||
        fcntl(workfd,F_GETFD)<0 || fcntl(rootfd,F_GETFD)<0)
        return 113;
    if (setrlimit(RLIMIT_CORE,&zero)!=0 ||
        prctl(PR_SET_DUMPABLE,0,0,0,0)!=0 ||
        prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0)!=0)
        return 114;
    if (install_landlock(workfd,rootfd)!=0) return 115;
    if (close(workfd)!=0 || close(rootfd)!=0) return 116;
    if (prctl(PR_SET_SECCOMP,SECCOMP_MODE_FILTER,&program)!=0) return 117;
    /* The only proof byte is emitted AFTER real kernel seccomp + Landlock.
     * The parent additionally checks /proc/<pid>/status and the child
     * proves syscall-denied IP and forbidden-path writes. */
    if (write(readyfd,&proof,1)!=1 || close(readyfd)!=0) return 118;
    execv(argv[1],&argv[1]);
    _exit(119);
}
