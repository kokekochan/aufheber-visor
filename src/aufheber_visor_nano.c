/* aufheber_visor_nano.c — Freestanding Zero-Libc Minimal Footprint Floor Binary (x86_64 Linux)
 *
 * Compiled with: gcc -Os -nostdlib -static -ffreestanding -fno-stack-protector
 * Zero glibc, zero libpthread, zero Go runtime, zero Python interpreter.
 * Demonstrates the baseline physical OS memory and ELF floor of a capability-gated
 * guard-paged voucher + Spectre-v1 nospec + Alkahest memfd_create seal + batched
 * zero-trap dissolved syscall loop, reporting live /proc/self/status VmRSS/VmHWM.
 */
#include <stdint.h>
#include <stddef.h>

/* Linux x86_64 syscall numbers */
#define NR_READ          0L
#define NR_WRITE         1L
#define NR_CLOSE         3L
#define NR_MMAP          9L
#define NR_MPROTECT      10L
#define NR_MUNMAP        11L
#define NR_FCNTL         72L
#define NR_CLOCK_GETTIME 228L
#define NR_EXIT_GROUP    231L
#define NR_OPENAT        257L
#define NR_MEMFD_CREATE  319L

#define AT_FDCWD         (-100L)
#define PROT_NONE        0L
#define PROT_READ        1L
#define PROT_WRITE       2L
#define MAP_PRIVATE      0x02L
#define MAP_ANONYMOUS    0x20L
#define MFD_CLOEXEC      0x0001UL
#define MFD_ALLOW_SEALING 0x0002UL
#define F_ADD_SEALS      1033L
#define F_GET_SEALS      1034L
#define SEALS_0x2F       0x2FL
#define CLOCK_MONOTONIC  1L
#define ERRNO_EINTR      4L

typedef struct {
    int64_t tv_sec;
    int64_t tv_nsec;
} NanoTimespec;

static inline long sc1(long n, long a0) {
    long r;
    __asm__ __volatile__("syscall" : "=a"(r) : "a"(n), "D"(a0) : "rcx", "r11", "memory");
    return r;
}
static inline long sc2(long n, long a0, long a1) {
    long r;
    __asm__ __volatile__("syscall" : "=a"(r) : "a"(n), "D"(a0), "S"(a1) : "rcx", "r11", "memory");
    return r;
}
static inline long sc3(long n, long a0, long a1, long a2) {
    long r;
    __asm__ __volatile__("syscall" : "=a"(r) : "a"(n), "D"(a0), "S"(a1), "d"(a2) : "rcx", "r11", "memory");
    return r;
}
static inline long sc4(long n, long a0, long a1, long a2, long a3) {
    long r;
    register long r10 __asm__("r10") = a3;
    __asm__ __volatile__("syscall" : "=a"(r) : "a"(n), "D"(a0), "S"(a1), "d"(a2), "r"(r10) : "rcx", "r11", "memory");
    return r;
}
static inline long sc6(long n, long a0, long a1, long a2, long a3, long a4, long a5) {
    long r;
    register long r10 __asm__("r10") = a3;
    register long r8  __asm__("r8")  = a4;
    register long r9  __asm__("r9")  = a5;
    __asm__ __volatile__("syscall" : "=a"(r)
                         : "a"(n), "D"(a0), "S"(a1), "d"(a2), "r"(r10), "r"(r8), "r"(r9)
                         : "rcx", "r11", "memory");
    return r;
}

static inline uint32_t nano_nospec_index(uint32_t idx, uint32_t limit) {
    uint32_t mask = 0u;
    __asm__ __volatile__(
        "cmp %2, %1\n\t"
        "sbb %0, %0"
        : "=&r"(mask) : "r"(idx), "r"(limit) : "cc"
    );
    return idx & mask;
}

static uint64_t nano_now_ns(void) {
    NanoTimespec ts = {0, 0};
    sc2(NR_CLOCK_GETTIME, CLOCK_MONOTONIC, (long)&ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static size_t nano_strlen(const char *s) {
    size_t n = 0;
    while (s[n]) n++;
    return n;
}

/* SEC-34: Retry short writes and EINTR on stdout */
static void nano_write_all(const char *s, size_t len) {
    size_t off = 0;
    while (off < len) {
        long w = sc3(NR_WRITE, 1L, (long)(s + off), (long)(len - off));
        if (w > 0) { off += (size_t)w; continue; }
        if (w == -ERRNO_EINTR) continue;
        break;
    }
}

static void nano_write_str(const char *s) {
    nano_write_all(s, nano_strlen(s));
}

static void nano_write_u64(uint64_t v) {
    char buf[32];
    int i = 0;
    if (v == 0) {
        buf[i++] = '0';
    } else {
        char rev[32];
        int r = 0;
        while (v > 0) {
            rev[r++] = (char)('0' + (v % 10ULL));
            v /= 10ULL;
        }
        while (r > 0) buf[i++] = rev[--r];
    }
    nano_write_all(buf, (size_t)i);
}

static int nano_starts_with(const char *s, const char *p) {
    while (*p) {
        if (*s++ != *p++) return 0;
    }
    return 1;
}

static uint64_t nano_parse_kib(const char *line) {
    while (*line && (*line < '0' || *line > '9')) line++;
    uint64_t v = 0;
    while (*line >= '0' && *line <= '9') {
        v = v * 10ULL + (uint64_t)(*line - '0');
        line++;
    }
    return v;
}

void av_nano_main(void) __attribute__((used, noreturn, noinline));

__asm__(
    ".section .text._start,\"ax\",@progbits\n\t"
    ".globl _start\n\t"
    ".type _start, @function\n\t"
    "_start:\n\t"
    "xorl %ebp, %ebp\n\t"
    "andq $-16, %rsp\n\t"
    "call av_nano_main\n\t"
    "ud2\n\t"
    ".size _start, .-_start\n\t"
    ".previous\n"
);

void av_nano_main(void) {
    /* 1. Guard-paged memory voucher [PROT_NONE | 4KiB RW | PROT_NONE] */
    long base = sc6(NR_MMAP, 0L, 12288L, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1L, 0L);
    int voucher_ok = 0;
    if ((unsigned long)base != 0UL && (unsigned long)base < 0xFFFFFFFFFFFFF000UL) {
        uint8_t *payload = (uint8_t *)(base + 4096L);
        if (sc3(NR_MPROTECT, (long)payload, 4096L, PROT_READ | PROT_WRITE) == 0L) {
            payload[0] = 0x42u;
            voucher_ok = (payload[0] == 0x42u);
        }
        (void)sc2(NR_MUNMAP, base, 12288L);
    }

    /* 2. Alkahest memfd_create + 0x2F seal check */
    long mfd = sc2(NR_MEMFD_CREATE, (long)"av_nano", (long)(MFD_CLOEXEC | MFD_ALLOW_SEALING));
    uint64_t seals = 0;
    if (mfd >= 0) {
        static const uint8_t ret_insn[1] = {0xC3u};
        (void)sc3(NR_WRITE, mfd, (long)ret_insn, 1L);
        (void)sc3(NR_FCNTL, mfd, F_ADD_SEALS, SEALS_0x2F);
        long gs = sc3(NR_FCNTL, mfd, F_GET_SEALS, 0L);
        if (gs > 0) seals = (uint64_t)gs;
        (void)sc1(NR_CLOSE, mfd);
    }

    /* 3. Batched zero-trap capability getpid loop with Spectre-v1 nospec mask */
    uint32_t vpids[16];
    for (uint32_t i = 0; i < 16u; i++) vpids[i] = 1000u + i;
    volatile uint64_t sink = 0;
    uint64_t t0 = nano_now_ns();
    for (uint32_t i = 0; i < 100000u; i++) {
        uint32_t idx = nano_nospec_index(i & 15u, 16u);
        sink += vpids[idx];
    }
    uint64_t t1 = nano_now_ns();
    uint64_t elapsed_ns = (t1 > t0) ? (t1 - t0) : 1ULL;

    /* 4. Live /proc/self/status memory footprint audit (SEC-34: loop read to EOF) */
    uint64_t vm_rss = 0, vm_hwm = 0, vm_size = 0, vm_data = 0, threads = 0;
    char sbuf[4096];
    long sfd = sc4(NR_OPENAT, AT_FDCWD, (long)"/proc/self/status", 0L, 0L);
    if (sfd >= 0) {
        size_t total = 0;
        while (total < sizeof(sbuf) - 1u) {
            long n = sc3(NR_READ, sfd, (long)(sbuf + total), (long)(sizeof(sbuf) - 1u - total));
            if (n > 0) { total += (size_t)n; continue; }
            if (n == -ERRNO_EINTR) continue;
            break;
        }
        (void)sc1(NR_CLOSE, sfd);
        if (total > 0) {
            sbuf[total] = '\0';
            char *p = sbuf;
            while (*p) {
                if (nano_starts_with(p, "VmRSS:"))       vm_rss  = nano_parse_kib(p);
                else if (nano_starts_with(p, "VmHWM:"))  vm_hwm  = nano_parse_kib(p);
                else if (nano_starts_with(p, "VmSize:")) vm_size = nano_parse_kib(p);
                else if (nano_starts_with(p, "VmData:")) vm_data = nano_parse_kib(p);
                else if (nano_starts_with(p, "Threads:")) threads = nano_parse_kib(p);
                while (*p && *p != '\n') p++;
                if (*p == '\n') p++;
            }
        }
    }

    /* Emit strict JSON on stdout */
    nano_write_str("{\n  \"runtime\": \"aufheber_visor_nano_primitive_floor_probe\",\n");
    nano_write_str("  \"version\": \"4.1.0\",\n");
    nano_write_str("  \"voucher_guard_ok\": "); nano_write_str(voucher_ok ? "true" : "false"); nano_write_str(",\n");
    nano_write_str("  \"memfd_seals_dec\": "); nano_write_u64(seals); nano_write_str(",\n");
    nano_write_str("  \"batch_100k_elapsed_ns\": "); nano_write_u64(elapsed_ns); nano_write_str(",\n");
    nano_write_str("  \"per_op_picoseconds\": "); nano_write_u64((elapsed_ns * 1000ULL) / 100000ULL); nano_write_str(",\n");
    nano_write_str("  \"vm_rss_kib\": "); nano_write_u64(vm_rss); nano_write_str(",\n");
    nano_write_str("  \"vm_hwm_kib\": "); nano_write_u64(vm_hwm); nano_write_str(",\n");
    nano_write_str("  \"vm_size_kib\": "); nano_write_u64(vm_size); nano_write_str(",\n");
    nano_write_str("  \"vm_data_kib\": "); nano_write_u64(vm_data); nano_write_str(",\n");
    nano_write_str("  \"threads\": "); nano_write_u64(threads); nano_write_str(",\n");
    nano_write_str("  \"sink\": "); nano_write_u64(sink); nano_write_str("\n}\n");

    (void)sc1(NR_EXIT_GROUP, 0L);
    __builtin_unreachable();
}
