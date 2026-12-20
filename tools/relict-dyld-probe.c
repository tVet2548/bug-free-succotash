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
static bool exec_contains(struct image im, uintptr_t pc, size_t n) {
    for (size_t i = 0; i < im.count; ++i) {
        struct segment s = im.segments[i];
        uintptr_t base = im.base + (s.va - im.low);
        if ((s.prot & PROT_EXEC) && pc >= base && fits(pc - base, n, s.bytes))
            return true;
    }
    return false;
}
static struct image map_macho(const char *path, bool dylinker) {
    struct file file = open_image(path);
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
            struct segment s = {u64(cmd + 24), u64(cmd + 32), u64(cmd + 40),
                                u64(cmd + 48), (int)u32(cmd + 60)};
            if (!s.size && s.bytes) fail("file bytes without virtual segment");
            if (s.size && (s.prot || s.bytes)) add_segment(&im, s, file);
        } else if (dylinker && kind == 5) {  // LC_UNIXTHREAD
            if (has_entry || length != 288 || u32(cmd + 8) != 6 || u32(cmd + 12) != 68)
                fail("unsupported dyld thread state");
            has_entry = true;
            im.entry = u64(cmd + 272);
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

static uintptr_t build_stack(uintptr_t header) {
    static const char path[] = "/relict/entry-probe";
    static const char exec[] = "executable_path=/relict/entry-probe";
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
    top -= sizeof(path);
    memcpy(top, path, sizeof(path));
    uintptr_t argv0 = (uintptr_t)top;
    top -= sizeof(exec);
    memcpy(top, exec, sizeof(exec));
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
static siginfo_t stopped(pid_t child, int expected) {
    int status = wait_child(child);
    if (!WIFSTOPPED(status) || WSTOPSIG(status) != expected) {
        fprintf(stderr, "FAIL: expected stop %d; wait status %#x\n", expected, status);
        exit(1);
    }
    siginfo_t si;
    if (ptrace(PTRACE_GETSIGINFO, child, 0, &si) < 0) sysfail("get stop reason");
    return si;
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
    // The controller handles one SIGSYS without granting any host syscall.
    struct sock_filter insn[] = {BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP)};
    struct sock_fprog filter = {1, insn};
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0 ||
        prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &filter) < 0) _exit(126);
    __asm__ volatile(".global relict_dyld_entry_stop\n"
                     "relict_dyld_entry_stop:\n"
                     "brk #0x456");
    __builtin_unreachable();
}

static void probe(struct image dyld, uintptr_t sp) {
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
    si = stopped(child, SIGSYS);
    r = read_regs(child);
    if (si.si_code != 1 || si.si_arch != AUDIT_ARCH_AARCH64 || r.pc < 4 ||
        !exec_contains(dyld, r.pc - 4, 4) ||
        u32((const uint8_t *)(uintptr_t)(r.pc - 4)) != 0xd4001001u)
        fail("first syscall stop is not a Darwin SVC in dyld");
    int32_t number = (int32_t)r.regs[16];
    printf("First trap: x16=%" PRId64 " (%" PRId32 ") x8=%" PRIu64 " dyld+%#" PRIx64 "\n",
           (int64_t)r.regs[16], number, (uint64_t)r.regs[8], (uint64_t)(r.pc - 4 - dyld.base));
    if (number != -28 || (r.regs[16] != UINT64_C(0xffffffffffffffe4) &&
                          r.regs[16] != UINT64_C(0x00000000ffffffe4)))
        fail("first trap is not task_self_trap; no reply was written");
    uintptr_t resumed_at = r.pc;
    if (!exec_contains(dyld, resumed_at, 4) ||
        (u32((const uint8_t *)resumed_at) & 0xffe0001fu) == 0xd4000001u)
        fail("cannot prove resume without taking another SVC");
    r.regs[0] = TASK_PORT;  // Same modeled task name as the Rust fixture.
    write_regs(child, &r);
    if (read_regs(child).regs[0] != TASK_PORT) fail("guest task port writeback mismatch");
    if (ptrace(PTRACE_SINGLESTEP, child, 0, 0) < 0) sysfail("resume one guest instruction");
    si = stopped(child, SIGTRAP);
    r = read_regs(child);
    if (si.si_code != TRAP_TRACE || r.pc == resumed_at || !exec_contains(dyld, r.pc, 4))
        fail("dyld resume did not produce a single-step stop in its text");
    printf("PASS: task_self_trap returned guest port %u; dyld executed its next instruction\n",
           TASK_PORT);
    kill(child, SIGKILL);
    wait_child(child);
    alarm(0);
}
#endif

int main(int argc, char **argv) {
    if (argc != 3 && (argc != 4 || strcmp(argv[3], "--map-only"))) {
        fprintf(stderr, "usage: %s PREPARED_ROOT IOS_MAIN_MACHO [--map-only]\n", argv[0]);
        return 2;
    }
    page = sysconf(_SC_PAGESIZE);
    if (page < 4096 || page > DARWIN_PAGE || (page & (page - 1)))
        fail("unsupported host page size");
    char *dyld_path, *cache_path;
    if (asprintf(&dyld_path, "%s/usr/lib/dyld", argv[1]) < 0 ||
        asprintf(&cache_path, "%s/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64", argv[1]) < 0)
        sysfail("construct firmware paths");
    struct image dyld = map_macho(dyld_path, true);
    struct image main = map_macho(argv[2], false);
    struct image cache = map_cache(cache_path);
    free(dyld_path);
    free(cache_path);
    uintptr_t sp = build_stack(main.header);
    printf("Mapped: dyld=%zu main=%zu cache=%zu (inactive) entry=%#" PRIx64 " stack=%#" PRIxPTR "\n",
           dyld.count, main.count, cache.count, dyld.entry, sp);
    if (argc == 4) return 0;
#ifdef __aarch64__
    probe(dyld, sp);
#else
    fail("dyld execution requires Linux AArch64");
#endif
    return 0;
}
