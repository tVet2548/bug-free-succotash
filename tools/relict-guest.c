// Only executes the fixed assembly linked into this executable. Not a sandbox
// for arbitrary native code. Never runs the Rust dispatcher in a signal handler.
#define _GNU_SOURCE
#include <asm/unistd.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <ucontext.h>
#include <unistd.h>

enum { tag = 43, sys_seccomp = 1 };
struct reply { uint64_t value, action; };
extern bool relict_fixture_init(void);
extern struct reply relict_fixture_dispatch(int32_t, uint64_t, uint64_t, uint64_t);
extern int relict_guest_entry(void);
extern void relict_guest_crash(void);
extern const char relict_svc_resume[];

static _Alignas(16) unsigned char signal_stack[64 * 1024];
static volatile sig_atomic_t pending;

static void trap(int signo, siginfo_t *info, void *opaque) {
    const ucontext_t *ctx = opaque;
    volatile unsigned char frame = 0;
    if (pending || (uintptr_t)&frame - (uintptr_t)signal_stack >= sizeof(signal_stack) ||
        signo != SIGSYS || info->si_code != sys_seccomp || info->si_errno != tag ||
        info->si_arch != AUDIT_ARCH_AARCH64 || info->si_syscall != __NR_getpid ||
        ctx->uc_mcontext.pc != (uintptr_t)relict_svc_resume) {
        _exit(125);
    }
    pending = 1;
}

__attribute__((visibility("hidden")))
struct reply relict_complete_trap(int32_t n, uint64_t a0, uint64_t a1, uint64_t a2) {
    if (!pending) {
        fputs("FAIL: fixture syscall did not trap\n", stderr);
        exit(1);
    }
    pending = 0;
    struct reply reply = relict_fixture_dispatch(n, a0, a1, a2);
    if (reply.action == 2) {
        puts("PASS: ENOSYS continued; EFAULT; write and exit");
        exit((int)reply.value);
    }
    if (reply.action > 1) {
        fputs("FAIL: shim rejected fixture state\n", stderr);
        exit(1);
    }
    return reply;
}

static bool setup(void) {
    const stack_t stack = {.ss_sp = signal_stack, .ss_size = sizeof(signal_stack)};
    struct sigaction sa = {.sa_sigaction = trap, .sa_flags = SA_SIGINFO | SA_ONSTACK};
    sigset_t unblocked;
    sigemptyset(&sa.sa_mask);
    sigemptyset(&unblocked);
    sigaddset(&unblocked, SIGSYS);

    struct sock_filter insns[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_AARCH64, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_getpid, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP | tag),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog filter = {
        .len = sizeof(insns) / sizeof(insns[0]),
        .filter = insns,
    };
    return sigaltstack(&stack, NULL) == 0 && sigaction(SIGSYS, &sa, NULL) == 0 &&
        sigprocmask(SIG_UNBLOCK, &unblocked, NULL) == 0 &&
        prctl(PR_SET_NO_NEW_PRIVS, 1L, 0L, 0L, 0L) == 0 &&
        prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &filter) == 0;
}

int main(int argc, char **argv) {
    bool crash = argc == 2 && strcmp(argv[1], "--crash-test") == 0;
    if (argc != 1 && !crash) return 2;
    if (crash && setrlimit(RLIMIT_CORE, &(struct rlimit){0, 0}) != 0) {
        perror("FAIL: could not disable core dumps");
        return 1;
    }
    if (!relict_fixture_init()) return 1;
    if (!setup()) {
        perror("FAIL: fixture startup refused");
        return 1;
    }
    if (crash) {
        fputs("Child entering intentional fault\n", stderr);
        relict_guest_crash();
        return 1;
    }
    int status = relict_guest_entry();
    fputs("FAIL: fixture did not exit through the shim\n", stderr);
    return status;
}
