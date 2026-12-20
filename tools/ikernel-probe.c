// A single harmless syscall in this process; never attach to another process.
#define _GNU_SOURCE
#include <asm/unistd.h>
#include <errno.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/system_properties.h>
#include <sys/utsname.h>
#include <ucontext.h>

#define DARWIN_GETPID 20
#define PROBE_RETURN 12345
#define PROBE_TAG 42
#define SYS_SECCOMP_CODE 1

static volatile sig_atomic_t observed;

static void trap(int signo, siginfo_t *info, void *opaque) {
    ucontext_t *context = opaque;
    if (signo == SIGSYS && info->si_code == SYS_SECCOMP_CODE &&
        info->si_errno == PROBE_TAG && info->si_arch == AUDIT_ARCH_AARCH64 &&
        info->si_syscall == __NR_getpid &&
        context->uc_mcontext.regs[16] == DARWIN_GETPID) {
        observed = 1;
        context->uc_mcontext.regs[0] = PROBE_RETURN;
    } else {
        observed = -1;
        context->uc_mcontext.regs[0] = (unsigned long)-ENOSYS;
    }
}

static long issue_svc(void) {
    register long result __asm__("x0") = 0;
    register long linux_number __asm__("x8") = __NR_getpid;
    register long darwin_number __asm__("x16") = DARWIN_GETPID;
    __asm__ volatile("svc #0x80" : "+r"(result)
                     : "r"(linux_number), "r"(darwin_number) : "memory", "cc");
    return result;
}

int main(void) {
    char release[PROP_VALUE_MAX] = "unknown", sdk[PROP_VALUE_MAX] = "unknown";
    struct utsname kernel;
    const char *kernel_release = uname(&kernel) == 0 ? kernel.release : "unknown";
    __system_property_get("ro.build.version.release", release);
    __system_property_get("ro.build.version.sdk", sdk);
    printf("Android=%s SDK=%s kernel=%s\n", release, sdk, kernel_release);
    fflush(stdout);

    struct sigaction sa = {.sa_sigaction = trap, .sa_flags = SA_SIGINFO};
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGSYS, &sa, NULL) == -1) {
        printf("FAIL: sigaction: %s\n", strerror(errno));
        return 1;
    }

    struct sock_filter instructions[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_AARCH64, 0, 2),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_getpid, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP | PROBE_TAG),
    };
    struct sock_fprog filter = {
        .len = sizeof(instructions) / sizeof(instructions[0]),
        .filter = instructions,
    };
    if (prctl(PR_SET_NO_NEW_PRIVS, 1L, 0L, 0L, 0L) == -1) {
        printf("FAIL: no_new_privs: %s\n", strerror(errno));
        return 1;
    }
    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &filter) == -1) {
        printf("FAIL: seccomp filter: %s\n", strerror(errno));
        return 1;
    }
    long result = issue_svc();
    if (observed != 1 || result != PROBE_RETURN) {
        printf("FAIL: SIGSYS observation=%d return=%ld\n", observed, result);
        return 1;
    }
    puts("PASS: SIGSYS saw Darwin x16 and restored x0");
    return 0;
}
