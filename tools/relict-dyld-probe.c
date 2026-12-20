// Linux/AArch64 milestone harness. The traced child cannot make host syscalls.
#define _GNU_SOURCE
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

enum { MAX_SEGMENTS = 64, DARWIN_PAGE = 16384, TASK_PORT = 1 };
struct file { const uint8_t *data; size_t size; int fd; };
struct segment { uint64_t va, size, off, bytes; int prot; };
struct image {
    struct segment segments[MAX_SEGMENTS];
    size_t count;
    uint64_t low, high, entry;
    uintptr_t base, header;
};
static long page;

static void fail(const char *message) {
    fprintf(stderr, "FAIL: %s\n", message);
    exit(1);
}
static void sysfail(const char *message) {
    perror(message);
    exit(1);
}
static uint32_t u32(const uint8_t *p) {
    uint32_t n;
    memcpy(&n, p, sizeof(n));
    return n;
}
static uint64_t u64(const uint8_t *p) {
    uint64_t n;
    memcpy(&n, p, sizeof(n));
    return n;
}
static bool fits(uint64_t off, uint64_t n, uint64_t size) {
    return off <= size && n <= size - off;
}
static bool valid_protections(uint32_t maximum, uint32_t initial) {
    // The supported profile uses Darwin's R/W/X bits. Initial permissions
    // cannot grant more than the image declares as its maximum.
    return !(maximum & ~7u) && !(initial & ~maximum);
}
static struct file open_image(const char *path) {
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) sysfail(path);
    struct stat st;
    if (fstat(fd, &st) < 0) sysfail(path);
    if (!S_ISREG(st.st_mode) || st.st_size < 32 || st.st_size > INT64_C(4)*1024*1024*1024)
        fail("expected a regular Mach-O/cache file with a supported size");
    void *p = mmap(NULL, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    if (p == MAP_FAILED) sysfail(path);
    return (struct file){p, (size_t)st.st_size, fd};
}
static void close_image(struct file file) {
    munmap((void *)file.data, file.size);
    close(file.fd);
}
static void add_segment(struct image *im, struct segment s, struct file file) {
    if (im->count == MAX_SEGMENTS || !s.size || s.va % page || s.off % page ||
        s.size > UINT64_MAX - (page - 1) || s.bytes > s.size ||
        !fits(s.off, s.bytes, file.size) || (s.prot & ~7) ||
        ((s.prot & 6) == 6))
        fail("invalid segment range, page alignment or permissions");
    s.size = (s.size + page - 1) & ~(uint64_t)(page - 1);
    if (!fits(s.va, s.size, UINTPTR_MAX))
        fail("segment address overflow");
    for (size_t i = 0; i < im->count; ++i) {
        struct segment t = im->segments[i];
        if (s.va < t.va + t.size && t.va < s.va + s.size)
            fail("overlapping mapped segments");
    }
    im->segments[im->count++] = s;
    if (s.va < im->low) im->low = s.va;
    if (s.va + s.size > im->high) im->high = s.va + s.size;
}
static void *reserve_at(uint64_t va, size_t size) {
    if (!va) fail("refusing a fixed mapping at address zero");
    // A hint, not MAP_FIXED: never replace unrelated host mappings.
    void *p = mmap((void *)(uintptr_t)va, size, PROT_NONE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) sysfail("reserve fixed guest window");
    if ((uintptr_t)p != va) {
        munmap(p, size);
        fail("requested guest window unavailable");
    }
    return p;
}
static void map_darwin_commpage(void) {
    // XNU 4570 osfmk/arm/cpu_capabilities.h and arm/commpage/commpage.c.
    // Advertise the Darwin AArch64 16 KiB profile, not Linux's host page size.
    const uint64_t base = UINT64_C(0xfffffc000);
    uint8_t *p = reserve_at(base, DARWIN_PAGE);
    if (mprotect(p, DARWIN_PAGE, PROT_READ | PROT_WRITE) < 0)
        sysfail("initialize Darwin commpage");
    const uint16_t version = 3;
    const uint32_t spin_count = 1;
    memcpy(p + 0x01e, &version, sizeof(version));
    p[0x025] = 14;  // ARM64 user page shift
    memcpy(p + 0x02c, &spin_count, sizeof(spin_count));
    p[0x037] = 14;  // D10AP kernel page shift
    // Leave runtime features and clocks unadvertised in this startup probe.
    if (mprotect(p, DARWIN_PAGE, PROT_READ) < 0)
        sysfail("protect Darwin commpage");
    printf("Commpage: %#" PRIx64 " read-only, version %u, ARM64/kernel page shift %u/%u\n",
           base, (unsigned)p[0x01e], (unsigned)p[0x025], (unsigned)p[0x037]);
}
static bool exec_contains(struct image im, uintptr_t pc, size_t n) {
    for (size_t i = 0; i < im.count; ++i) {
        struct segment s = im.segments[i];
        uintptr_t base = im.base + (s.va - im.low);
        if ((s.prot & PROT_EXEC) && pc >= base && fits(pc - base, n, s.bytes))
            return true;
    }
    return false;
}
enum image_role { DYLINKER, FIXTURE, LAUNCHD, FRESH_FIXTURE };

static struct image map_macho(const char *path, enum image_role role) {
    bool dylinker = role == DYLINKER;
    bool relative_entry = false;
    struct file file = open_image(path);
    if (role == FRESH_FIXTURE) {
        struct stat st;
        if (fstat(file.fd, &st)) sysfail("fixture credentials");
        if (st.st_mode & (S_ISUID | S_ISGID)) fail("set-ID fixture unsupported");
    }
    const uint8_t *p = file.data;
    uint32_t n = u32(p + 16), cmds = u32(p + 20), type = u32(p + 12);
    if (u32(p) != 0xfeedfacf || u32(p + 4) != 0x0100000c ||
        (u32(p + 8) & 0xffffff) > 1 || type != (dylinker ? 7u : 2u) ||
        !fits(32, cmds, file.size) || n > cmds / 8)
        fail("unsupported thin ARM64 Mach-O header");
    struct image im = {.low = UINT64_MAX};
    bool has_dyld_path = false, has_entry = false;
    uint64_t off = 32;
    for (uint32_t i = 0; i < n; ++i) {
        if (!fits(off, 8, 32u + (uint64_t)cmds))
            fail("truncated Mach-O command");
        const uint8_t *cmd = p + off;
        uint32_t kind = u32(cmd), length = u32(cmd + 4);
        if (length < 8 || length % 8 || !fits(off, length, 32u + (uint64_t)cmds))
            fail("bad Mach-O command length");
        if (kind == 0x19) {  // LC_SEGMENT_64
            if (length < 72 || u32(cmd + 64) > (length - 72) / 80)
                fail("truncated Mach-O segment");
            if (!valid_protections(u32(cmd + 56), u32(cmd + 60)))
                fail("invalid Mach-O segment protection limits");
            struct segment s = {u64(cmd + 24), u64(cmd + 32), u64(cmd + 40),
                                u64(cmd + 48), (int)u32(cmd + 60)};
            if (!s.size && s.bytes) fail("file bytes without virtual segment");
            if (s.size && (s.prot || s.bytes)) add_segment(&im, s, file);
        } else if ((dylinker || role == LAUNCHD) && kind == 5) {  // LC_UNIXTHREAD
            if (has_entry || length != 288 || u32(cmd + 8) != 6 || u32(cmd + 12) != 68)
                fail("unsupported ARM64 thread state");
            has_entry = true;
            im.entry = u64(cmd + 272);
        } else if (role == LAUNCHD && kind == 0x80000028) {  // LC_MAIN
            if (length != 24 || has_entry) fail("invalid launchd entry command");
            has_entry = relative_entry = true;
            im.entry = u64(cmd + 8);
        } else if (!dylinker && kind == 0xe) {  // LC_LOAD_DYLINKER
            static const char expected[] = "/usr/lib/dyld";
            if (length < 12) fail("truncated dylinker path");
            uint32_t pathoff = u32(cmd + 8);
            if (has_dyld_path || pathoff < 12 || !fits(pathoff, sizeof(expected), length) ||
                memcmp(cmd + pathoff, expected, sizeof(expected)))
                fail("unsupported dylinker path");
            has_dyld_path = true;
        }
        off += length;
    }
    if (off != 32u + (uint64_t)cmds || !im.count ||
        im.high - im.low > UINT64_C(128)*1024*1024 ||
        (dylinker ? (!has_entry || im.entry % 4 || im.entry < im.low || im.entry >= im.high)
                  : !has_dyld_path))
        fail("missing or unsupported Mach-O load layout");
    size_t span = im.high - im.low;
    if (dylinker) {
        void *p = mmap(NULL, span + DARWIN_PAGE, PROT_NONE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) sysfail("reserve dyld");
        im.base = ((uintptr_t)p + DARWIN_PAGE - 1) & ~(uintptr_t)(DARWIN_PAGE - 1);
        size_t prefix = im.base - (uintptr_t)p;
        if (prefix) munmap(p, prefix);
        munmap((void *)(im.base + span), DARWIN_PAGE - prefix);
    } else {
        im.base = (uintptr_t)reserve_at(im.low, span);
    }
    for (size_t i = 0; i < im.count; ++i) {
        struct segment s = im.segments[i];
        uint8_t *p = (uint8_t *)(im.base + (s.va - im.low));
        if (mprotect(p, s.size, PROT_READ | PROT_WRITE) < 0) sysfail("stage segment");
        memcpy(p, file.data + s.off, s.bytes);
        if (s.prot & PROT_EXEC) __builtin___clear_cache((char *)p, (char *)p + s.bytes);
        if (mprotect(p, s.size, s.prot) < 0) sysfail("protect Mach-O segment");
        if (!s.off && s.bytes >= 32u + (uint64_t)cmds && (s.prot & PROT_READ)) {
            if (im.header) fail("ambiguous Mach-O header mapping");
            im.header = (uintptr_t)p;
        }
    }
    if (!im.header) fail("Mach-O header is not readable in guest");
    if (dylinker) {
        im.entry = im.base + (im.entry - im.low);
        if (!exec_contains(im, im.entry, 4)) fail("dyld entry outside executable segment");
    } else if (role == LAUNCHD) {
        // dyld 551 getThreadPC uses the mapped header; getMain uses an
        // ARM_THREAD_STATE64 PC. The main image here has zero slide.
        if (!has_entry) fail("missing launchd entry");
        if (relative_entry) {
            if (im.entry > UINTPTR_MAX - im.header) fail("launchd entry overflow");
            im.entry += im.header;
        }
        if (im.entry % 4 || !exec_contains(im, im.entry, 4) ||
            (im.entry >= im.header && im.entry - im.header < 32ULL + cmds))
            fail("invalid launchd entry address");
        printf("Launchd %s entry=%#" PRIx64 " (map only)\n",
               relative_entry ? "LC_MAIN" : "LC_UNIXTHREAD", im.entry);
    }
    close_image(file);
    return im;
}
static struct image map_cache(const char *path) {
    struct file file = open_image(path);
    const uint8_t *p = file.data;
    size_t arch = 7;
    while (arch < 16 && p[arch] == ' ') ++arch;
    uint32_t off = u32(p + 16), count = u32(p + 20);
    if (memcmp(p, "dyld_v1", 7) || arch > 10 || memcmp(p + arch, "arm64", 5) ||
        (p[arch + 5] != 0 && p[arch + 5] != ' ') || off < 32 ||
        !count || count > MAX_SEGMENTS || !fits(off, (uint64_t)count * 32, file.size))
        fail("unsupported 15G77 shared-cache mapping table");
    struct image im = {.low = UINT64_MAX};
    for (size_t i = 0; i < count; ++i) {
        const uint8_t *m = p + off + i * 32;
        if (!valid_protections(u32(m + 24), u32(m + 28)))
            fail("invalid shared-cache protection limits");
        uint64_t sz = u64(m + 8);
        if (sz % page) fail("unaligned shared-cache range");
        add_segment(&im, (struct segment){u64(m), sz, u64(m + 16), sz,
                                        (int)u32(m + 28)}, file);
    }
    if (im.high - im.low > UINT64_C(4)*1024*1024*1024)
        fail("cache window exceeds the milestone limit");
    im.base = (uintptr_t)reserve_at(im.low, im.high - im.low);
    for (size_t i = 0; i < im.count; ++i) {
        struct segment s = im.segments[i];
        // Preserve original bytes. Cache activation/fixups are the next milestone.
        if (mmap((void *)(uintptr_t)s.va, s.size, s.prot & PROT_READ,
                 MAP_PRIVATE | MAP_FIXED, file.fd, s.off) == MAP_FAILED)
            sysfail("map inactive cache segment");
    }
    close_image(file);
    return im;
}

struct trace_options {
    bool denial, credentials, region;
    uintptr_t stack_low, stack_high;
    uint64_t cache_base;
};

static uintptr_t build_stack(uintptr_t header, const char *path, struct trace_options *opts) {
    const char prefix[] = "executable_path=";
    size_t path_bytes = strlen(path) + 1;
    if (path_bytes > 1024) fail("startup path too long");
    const size_t stack_size = 1024 * 1024;
    unsigned char *guard = mmap(NULL, (size_t)page + stack_size, PROT_NONE,
                                MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (guard == MAP_FAILED) sysfail("reserve guest stack");
    unsigned char *bottom = guard + page;
    if (mprotect(bottom, stack_size, PROT_READ | PROT_WRITE) < 0) sysfail("protect guest stack");
    uint64_t random;
    if (getrandom(&random, sizeof(random), 0) != sizeof(random)) sysfail("getrandom");
    char canary[40];
    snprintf(canary, sizeof(canary), "stack_guard=0x%016" PRIx64, random & ~UINT64_C(0xff));
    unsigned char *top = bottom + stack_size;
    opts->stack_low = (uintptr_t)bottom;
    opts->stack_high = (uintptr_t)top;
    top -= path_bytes;
    memcpy(top, path, path_bytes);
    uintptr_t argv0 = (uintptr_t)top;
    top -= path_bytes;
    memcpy(top, path, path_bytes);
    top -= sizeof(prefix) - 1;
    memcpy(top, prefix, sizeof(prefix) - 1);
    uintptr_t apple0 = (uintptr_t)top;
    top -= strlen(canary) + 1;
    memcpy(top, canary, strlen(canary) + 1);
    // xnu enters dyld with the main Mach header, argc, then NULL-terminated
    // argv, envp and apple vectors. The hardware stack pointer is 16-byte aligned.
    uint64_t words[] = {header, 1, argv0, 0, 0, apple0, (uintptr_t)top, 0};
    uintptr_t sp = ((uintptr_t)top - sizeof(words)) & ~(uintptr_t)15;
    memcpy((void *)sp, words, sizeof(words));
    return sp;
}

#ifdef __aarch64__
#include <asm/ptrace.h>
#include <linux/audit.h>

extern const char relict_dyld_entry_stop[];

static int wait_child(pid_t child) {
    int status;
    while (waitpid(child, &status, 0) < 0) {
        if (errno != EINTR) sysfail("wait for probe");
    }
    return status;
}
static siginfo_t stop_info(pid_t child) {
    siginfo_t si;
    if (ptrace(PTRACE_GETSIGINFO, child, 0, &si) < 0) sysfail("get stop reason");
    return si;
}
static siginfo_t stopped(pid_t child, int expected) {
    int status = wait_child(child);
    if (!WIFSTOPPED(status) || WSTOPSIG(status) != expected) {
        fprintf(stderr, "FAIL: expected stop %d; wait status %#x\n", expected, status);
        exit(1);
    }
    return stop_info(child);
}
static struct user_pt_regs read_regs(pid_t child) {
    struct user_pt_regs r = {0};
    struct iovec iov = {&r, sizeof(r)};
    if (ptrace(PTRACE_GETREGSET, child, NT_PRSTATUS, &iov) < 0) sysfail("read guest registers");
    if (iov.iov_len != sizeof(r)) fail("short register reply");
    return r;
}
static void write_regs(pid_t child, struct user_pt_regs *r) {
    struct iovec iov = {r, sizeof(*r)};
    if (ptrace(PTRACE_SETREGSET, child, NT_PRSTATUS, &iov) < 0) sysfail("set guest registers");
}

static void run_child(void) {
    if (prctl(PR_SET_PDEATHSIG, SIGKILL) < 0 || ptrace(PTRACE_TRACEME, 0, 0, 0) < 0 ||
        raise(SIGSTOP)) _exit(125);
    // After this filter is installed, the process has no permitted syscalls.
    // The controller replies to modeled traps without granting any host syscall.
    struct sock_filter insn[] = {BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP)};
    struct sock_fprog filter = {1, insn};
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0 ||
        prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &filter) < 0) _exit(126);
    __asm__ volatile(".global relict_dyld_entry_stop\n"
                     "relict_dyld_entry_stop:\n"
                     "brk #0x456");
    __builtin_unreachable();
}

// With no deallocation in this probe, the allocated reply names are the
// contiguous interval [TASK_PORT + 1, next). Never wrap into reserved names.
struct port_space { uint32_t next; };

static uint32_t allocate_reply_port(struct port_space *ports) {
    if (ports->next == UINT32_MAX) fail("guest reply port namespace exhausted");
    return ports->next++;
}

static bool decode_stop(pid_t child, const struct image *dyld, const char *label,
                        int status, struct user_pt_regs *regs) {
    if (!WIFSTOPPED(status)) {
        fprintf(stderr, "%s trap: child wait status %#x\n", label, status);
        fail("child exited before the expected trap");
    }
    siginfo_t si = stop_info(child);
    struct user_pt_regs r = read_regs(child);
    if (WSTOPSIG(status) != SIGSYS) {
        fprintf(stderr, "%s trap: stopped with signal %d (code %d) at pc=%#" PRIx64 "\n",
                label, WSTOPSIG(status), si.si_code, (uint64_t)r.pc);
        if (WSTOPSIG(status) == SIGSEGV || WSTOPSIG(status) == SIGBUS)
            fprintf(stderr, "Fault address: %p\n", si.si_addr);
        if (exec_contains(*dyld, r.pc, 4))
            fprintf(stderr, "dyld+%#" PRIx64 " instruction=%08" PRIx32 "\n",
                    (uint64_t)(r.pc - dyld->base), u32((const uint8_t *)(uintptr_t)r.pc));
        return false;
    }
    if (si.si_code != 1 || si.si_arch != AUDIT_ARCH_AARCH64 || r.pc < 4 ||
        !exec_contains(*dyld, r.pc - 4, 4) ||
        u32((const uint8_t *)(uintptr_t)(r.pc - 4)) != 0xd4001001u)
        fail("syscall stop is not a Darwin SVC in dyld");
    printf("%s trap: x16=%" PRId64 " (%" PRId32 ") x8=%" PRIu64 " dyld+%#" PRIx64,
           label, (int64_t)r.regs[16], (int32_t)r.regs[16], (uint64_t)r.regs[8],
           (uint64_t)(r.pc - 4 - dyld->base));
    printf(" pc=%#" PRIx64, (uint64_t)(r.pc - 4));
    for (unsigned i = 0; i < 8; ++i)
        printf(" x%u=0x%" PRIx64, i, (uint64_t)r.regs[i]);
    putchar('\n');
    *regs = r;
    return true;
}

static struct user_pt_regs capture_trap(pid_t child, const struct image *dyld, const char *label) {
    struct user_pt_regs r;
    if (!decode_stop(child, dyld, label, wait_child(child), &r))
        fail("child stopped before the expected Darwin syscall");
    return r;
}

static bool mach_selector(struct user_pt_regs r, int32_t selector) {
    return r.regs[16] == (uint64_t)(int64_t)selector || r.regs[16] == (uint32_t)selector;
}

static void reply_and_step(pid_t child, struct image dyld, struct user_pt_regs r,
                           uint64_t value, const char *trap_name, bool bsd) {
    uintptr_t resumed_at = r.pc;
    if (!exec_contains(dyld, resumed_at, 4) ||
        (u32((const uint8_t *)resumed_at) & 0xffe0001fu) == 0xd4000001u)
        fail("cannot prove resume without taking another SVC");
    // XNU's arm64 _SYSCALL_RET_UINT64_T path writes x0, zeros x1,
    // and clears CPSR.C on entry (bsd/dev/arm/systemcalls.c).
    const uint64_t carry = UINT64_C(1) << 29;
    r.regs[0] = value;
    if (bsd) {
        r.regs[1] = 0;
        r.pstate &= ~carry;
    }
    write_regs(child, &r);
    struct user_pt_regs returned = read_regs(child);
    if (returned.regs[0] != value ||
        (bsd && (returned.regs[1] != 0 || returned.pstate & carry)))
        fail("guest syscall writeback mismatch");
    if (ptrace(PTRACE_SINGLESTEP, child, 0, 0) < 0) sysfail("resume one guest instruction");
    siginfo_t si = stopped(child, SIGTRAP);
    r = read_regs(child);
    if (si.si_code != TRAP_TRACE || r.pc == resumed_at || !exec_contains(dyld, r.pc, 4))
        fail("dyld resume did not produce a single-step stop in its text");
    printf("PASS: %s returned guest %s %" PRIu64 "; dyld executed its next instruction",
           trap_name, bsd ? "thread ID" : "port", value);
    printf(" result=0x%" PRIx64, (uint64_t)returned.regs[0]);
    if (bsd) printf(" x1=0x%" PRIx64 " carry=%u", (uint64_t)returned.regs[1],
                    (unsigned)!!(returned.pstate & carry));
    putchar('\n');
}

static void describe_next_message(pid_t child, struct user_pt_regs r, uint32_t reply_port) {
    if (!mach_selector(r, -31) && !mach_selector(r, -32)) return;
    printf("Mach message: options=%#" PRIx64 " send_size=%" PRIu64
           " receive_size=%" PRIu64 " receive_name=%" PRIu64 "\n", (uint64_t)r.regs[1],
           (uint64_t)r.regs[2], (uint64_t)r.regs[3], (uint64_t)r.regs[4]);
    if ((r.regs[1] & 2) && r.regs[4] == reply_port)
        puts("Mach message receives on the allocated reply port");
    // For a send, inspect only the fixed Darwin message header, never the
    // message payload or the tracee's pointer in the controller address space.
    uint32_t header[6];
    if (!(r.regs[1] & 1) || r.regs[2] < sizeof(header)) return;
    struct iovec local = {header, sizeof(header)};
    struct iovec remote = {(void *)(uintptr_t)r.regs[0], sizeof(header)};
    if (process_vm_readv(child, &local, 1, &remote, 1, 0) == sizeof(header) &&
        header[1] >= sizeof(header) && header[1] <= r.regs[2])
        printf("Mach message header: id=%" PRIu32 " remote=%" PRIu32 " local=%" PRIu32
               "%s\n", header[5], header[2], header[3],
               header[3] == reply_port ? " (allocated reply port)" : "");
}

struct guest_thread {
    uint64_t tpidrro;
};

static void set_thread_pointer(struct guest_thread *thread, struct user_pt_regs r) {
    // XNU platform_syscall() takes the subcode from w3 and the base from x0.
    // Its current-thread PCB setter reserves the low three bits for a CPU
    // number. This one-thread probe exposes virtual CPU 0. XNU's setter does
    // not modify the saved general registers or condition flags.
    if (r.regs[16] != UINT64_C(0x80000000) || (uint32_t)r.regs[3] != 2)
        fail("fourth trap is not set cthread self; no reply was written");
    if (r.regs[0] & 7) fail("unaligned cthread base; no reply was written");
    thread->tpidrro = r.regs[0];
}

static bool emulate_thread_pointer_read(struct user_pt_regs *r, uint32_t instruction,
                                        struct guest_thread thread) {
    // MRS Xt, TPIDRRO_EL0. Linux's NT_ARM_TLS would instead expose
    // TPIDR_EL0 to a native 64-bit process, so do not change host TLS.
    if ((instruction & UINT32_C(0xffffffe0)) != UINT32_C(0xd53bd060)) return false;
    unsigned dst = instruction & 31;
    if (dst != 31) r->regs[dst] = thread.tpidrro;
    r->pc += 4;
    return true;
}

// XNU bsd/vm/vm_unix.c: shared_region_check_np copies out one mach_vm_offset_t.
// Only the fixture stack is eligible for this diagnostic's copyout.
static void copy_cache_base(pid_t child, const struct trace_options *opts, uint64_t address) {
    if (address < opts->stack_low || address > opts->stack_high - sizeof(uint64_t))
        fail("cache result outside guest stack");
    uint64_t word = opts->cache_base;
    struct iovec local = {&word, sizeof(word)};
    struct iovec remote = {(void *)(uintptr_t)address, sizeof(word)};
    if (process_vm_writev(child, &local, 1, &remote, 1, 0) != sizeof(word))
        fail("cache base copyout failed");
    word = 0;
    if (process_vm_readv(child, &local, 1, &remote, 1, 0) != sizeof(word) ||
        word != opts->cache_base)
        fail("cache base readback mismatch");
}

static void trace_after_set_cthread(pid_t child, const struct image *dyld,
                                    struct user_pt_regs r, uint32_t reply_port,
                                    const struct trace_options *opts) {
    enum { STATUS, CREDENTIALS, REGION, NEXT } event = STATUS;
    const char *labels[] = {"Fifth", "Sixth", "Seventh", "Eighth"};
    bool pending_step = false;
    struct guest_thread thread = {0};
    set_thread_pointer(&thread, r);
    uintptr_t return_pc = r.pc;
    if (!exec_contains(*dyld, return_pc, 4) ||
        u32((const uint8_t *)return_pc) != UINT32_C(0xd65f03c0)) // ret
        fail("expected the original platform syscall's ret instruction");
    const uint64_t nzcv = UINT64_C(0xf0000000);
    uint64_t x0 = r.regs[0], flags = r.pstate & nzcv;
    // Explicitly write the original state back at the Linux syscall stop:
    // the platform syscall has no Darwin return-register changes.
    write_regs(child, &r);
    if (ptrace(PTRACE_SINGLESTEP, child, 0, 0) < 0) sysfail("resume after setting cthread");
    siginfo_t si = stopped(child, SIGTRAP);
    r = read_regs(child);
    if (si.si_code != TRAP_TRACE || r.pc == return_pc || !exec_contains(*dyld, r.pc, 4) ||
        r.regs[0] != x0 || (r.pstate & nzcv) != flags)
        fail("set cthread did not resume with unchanged return registers");
    printf("PASS: set cthread self recorded guest TPIDRRO_EL0=%#" PRIx64
           "; dyld returned with unchanged x0 and condition flags\n", thread.tpidrro);

    // Observe at most one more actual guest trap or fault. Single-step so we
    // can supply Darwin's read-only register value whenever dyld reads it,
    // without patching firmware text or touching Linux's TLS registers.
    unsigned reads = 0;
    for (unsigned step = 0; step < 65536; ++step) {
        if (!exec_contains(*dyld, r.pc, 4))
            fail("execution left dyld text before the observation boundary");
        if (emulate_thread_pointer_read(&r, u32((const uint8_t *)(uintptr_t)r.pc), thread)) {
            write_regs(child, &r);
            ++reads;
            continue;
        }
        if (ptrace(PTRACE_SINGLESTEP, child, 0, 0) < 0) sysfail("step to next trap");
        uintptr_t previous_pc = r.pc;
        int status = wait_child(child);
        // A stepped SVC may deliver a pending SIGTRAP after SIGSYS.
        // Consume at most one, only before the return instruction runs.
        if (pending_step) {
            pending_step = false;
            if (WIFSTOPPED(status) && WSTOPSIG(status) == SIGTRAP &&
                stop_info(child).si_code == SI_USER) {
                struct user_pt_regs pending = read_regs(child);
                // Linux can normalize SSBS (bit 12). Preserve the kernel state.
                if (pending.pc != previous_pc || ((pending.pstate ^ r.pstate) & ~UINT64_C(0x1000)) ||
                    pending.sp != r.sp || memcmp(pending.regs, r.regs, sizeof(r.regs)))
                    fail("unexpected register change during pending syscall step");
                r = pending;
                puts("Pending step stop at unchanged PC after SIGSYS");
                continue;
            }
        }
        if (!WIFSTOPPED(status) || WSTOPSIG(status) != SIGTRAP ||
            stop_info(child).si_code != TRAP_TRACE) {
            printf("Emulated TPIDRRO_EL0 reads after set cthread: %u\n", reads);
            if (decode_stop(child, dyld, labels[event], status, &r)) {
                if (r.regs[16] == 169)
                    printf("csops operands: pid=%" PRId32 " op=%" PRIu32 " output=%#" PRIx64
                           " size=%" PRIu64 "\n", (int32_t)r.regs[0], (uint32_t)r.regs[1],
                           (uint64_t)r.regs[2], (uint64_t)r.regs[3]);
                const uint64_t carry = UINT64_C(1) << 29;
                if (opts->denial && event == STATUS) {
                    if (r.regs[16] != 169 || r.regs[0] || r.regs[1] || r.regs[3] != 4)
                        fail("unexpected status request; no reply written");
                    // No authenticated process state. Deny the request without
                    // touching the output pointer or returning any signing flags.
                    r.regs[0] = 1;  // Darwin EPERM
                    r.regs[1] = 0;
                    r.pstate |= carry;
                    write_regs(child, &r);
                    r = read_regs(child);
                    if (r.regs[0] != 1 || r.regs[1] || !(r.pstate & carry))
                        fail("csops denial writeback mismatch");
                    puts("csops denied: EPERM x0=1 x1=0 carry=1; no status written");
                    event = CREDENTIALS;
                    pending_step = true;
                    continue;
                }
                if (opts->credentials && event == CREDENTIALS && r.regs[16] == 327) {
                    // This fresh, non-set-ID guest has had no credential-changing
                    // calls. XNU issetugid reports P_SUGID, independent of csops.
                    r.regs[0] = 0;
                    r.regs[1] = 0;
                    r.pstate &= ~carry;
                    write_regs(child, &r);
                    r = read_regs(child);
                    if (r.regs[0] || r.regs[1] || (r.pstate & carry))
                        fail("issetugid reply mismatch");
                    puts("issetugid: fresh guest x0=0 x1=0 carry=0");
                    event = REGION;
                    pending_step = true;
                    continue;
                }
                if (opts->region && event == REGION && r.regs[16] == 294) {
                    copy_cache_base(child, opts, r.regs[0]);
                    r.regs[0] = r.regs[1] = 0;
                    r.pstate &= ~carry;
                    write_regs(child, &r);
                    r = read_regs(child);
                    if (r.regs[0] || r.regs[1] || (r.pstate & carry))
                        fail("shared region reply mismatch");
                    printf("shared_region_check_np: base=%#" PRIx64 " readback OK x0=0 x1=0 carry=0\n",
                           opts->cache_base);
                    event = NEXT;
                    pending_step = true;
                    continue;
                }
                describe_next_message(child, r, reply_port);
            }
            puts("Stopped at the next dyld event without a reply");
            return;
        }
        r = read_regs(child);
    }
    fail("instruction budget exhausted before the next dyld event");
}

static void probe(struct image dyld, uintptr_t sp, bool trace_reply_port, bool trace_thread_id,
                  bool trace_thread_pointer, const struct trace_options *opts) {
    fflush(stdout);
    alarm(20);
    pid_t child = fork();
    if (child < 0) sysfail("fork probe");
    if (!child) run_child();
    stopped(child, SIGSTOP);
    if (ptrace(PTRACE_SETOPTIONS, child, 0, PTRACE_O_EXITKILL) < 0 ||
        ptrace(PTRACE_CONT, child, 0, 0) < 0) sysfail("start isolated child");
    siginfo_t si = stopped(child, SIGTRAP);
    struct user_pt_regs r = read_regs(child);
    if (si.si_code != TRAP_BRKPT || r.pc != (uintptr_t)relict_dyld_entry_stop)
        fail("child did not reach its post-filter entry stop");
    // Preserve only the host's user-mode PSTATE. Darwin gets a clean register
    // file and the exact entry stack, with neither a host return address nor TLS register.
    r = (struct user_pt_regs){.pc = dyld.entry, .sp = sp, .pstate = r.pstate};
    write_regs(child, &r);
    if (ptrace(PTRACE_CONT, child, 0, 0) < 0) sysfail("enter dyld");
    r = capture_trap(child, &dyld, "First");
    if (!mach_selector(r, -28)) fail("first trap is not task_self_trap; no reply was written");
    reply_and_step(child, dyld, r, TASK_PORT, "task_self_trap", false);
    if (trace_reply_port) {
        if (ptrace(PTRACE_CONT, child, 0, 0) < 0) sysfail("continue to second trap");
        r = capture_trap(child, &dyld, "Second");
        if (!mach_selector(r, -26)) fail("second trap is not mach_reply_port; no reply was written");
        struct port_space ports = {.next = TASK_PORT + 1};
        uint32_t reply_port = allocate_reply_port(&ports);
        reply_and_step(child, dyld, r, reply_port, "mach_reply_port", false);
        if (ptrace(PTRACE_CONT, child, 0, 0) < 0) sysfail("continue to third trap");
        r = capture_trap(child, &dyld, "Third");
        describe_next_message(child, r, reply_port);
        if (trace_thread_id) {
            // This child has exactly one guest thread; its ID never changes.
            const uint64_t main_thread_id = 1;
            if (r.regs[16] != 372) fail("third trap is not thread_selfid; no reply was written");
            reply_and_step(child, dyld, r, main_thread_id, "thread_selfid", true);
            if (ptrace(PTRACE_CONT, child, 0, 0) < 0) sysfail("continue to fourth trap");
            r = capture_trap(child, &dyld, "Fourth");
            if (trace_thread_pointer)
                trace_after_set_cthread(child, &dyld, r, reply_port, opts);
            else
                puts("Stopped at fourth trap without a reply");
        } else {
            puts("Stopped at third trap without a reply");
        }
    }
    kill(child, SIGKILL);
    wait_child(child);
    alarm(0);
}
#endif

int main(int argc, char **argv) {
    bool launchd = argc == 3 && !strcmp(argv[2], "--map-launchd");
    bool map_only = argc == 4 && !strcmp(argv[3], "--map-only");
    bool trace_reply_port = argc == 4 && !strcmp(argv[3], "--reply-port");
    bool trace_thread_id = argc == 4 && !strcmp(argv[3], "--thread-id");
    bool region = argc == 4 && !strcmp(argv[3], "--region");
    bool credentials = region || (argc == 4 && !strcmp(argv[3], "--credentials"));
    bool test_denial = credentials || (argc == 4 && !strcmp(argv[3], "--test-csops-denial"));
    bool trace_thread_pointer = test_denial || (argc == 4 && !strcmp(argv[3], "--thread-pointer"));
    if (argc != 3 && !map_only && !trace_reply_port && !trace_thread_id && !trace_thread_pointer) {
        fprintf(stderr, "usage: %s PREPARED_ROOT --map-launchd | IOS_MAIN_MACHO "
                        "[--map-only|--reply-port|--thread-id|--thread-pointer|--test-csops-denial|--credentials|--region]\n", argv[0]);
        return 2;
    }
    page = sysconf(_SC_PAGESIZE);
    if (page < 4096 || page > DARWIN_PAGE || (page & (page - 1)))
        fail("unsupported host page size");
    char *dyld_path, *cache_path;
    if (asprintf(&dyld_path, "%s/usr/lib/dyld", argv[1]) < 0 ||
        asprintf(&cache_path, "%s/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64", argv[1]) < 0)
        sysfail("construct firmware paths");
    struct image dyld = map_macho(dyld_path, DYLINKER);
    char *launchd_path = NULL;
    if (launchd && asprintf(&launchd_path, "%s/sbin/launchd", argv[1]) < 0)
        sysfail("construct launchd path");
    struct image main = map_macho(launchd ? launchd_path : argv[2], launchd ? LAUNCHD : credentials ? FRESH_FIXTURE : FIXTURE);
    free(launchd_path);
    struct image cache = map_cache(cache_path);
    map_darwin_commpage();
    free(dyld_path);
    free(cache_path);
    struct trace_options opts = {
        .denial = test_denial, .credentials = credentials, .region = region, .cache_base = cache.base
    };
    if (region && (cache.segments[0].va != cache.base || cache.segments[0].off ||
                   !(cache.segments[0].prot & PROT_READ)))
        fail("cache header is not the first readable mapping");
    uintptr_t sp = build_stack(main.header, launchd ? "/sbin/launchd" : "/relict/entry-probe", &opts);
    printf("Mapped: dyld=%zu main=%zu cache=%zu (inactive) entry=%#" PRIx64 " stack=%#" PRIxPTR "\n",
           dyld.count, main.count, cache.count, dyld.entry, sp);
    if (launchd) {
        const uint64_t *words = (const uint64_t *)sp;
        printf("Map only: argv[0]=%s apple[0]=%s\n",
               (const char *)(uintptr_t)words[2], (const char *)(uintptr_t)words[5]);
        return 0;
    }
    if (map_only) return 0;
#ifdef __aarch64__
    probe(dyld, sp, trace_reply_port || trace_thread_id || trace_thread_pointer,
          trace_thread_id || trace_thread_pointer, trace_thread_pointer, &opts);
#else
    fail("dyld execution requires Linux AArch64");
#endif
    return 0;
}
