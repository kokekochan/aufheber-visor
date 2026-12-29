/* alkahest_seal.c — Integrateable Kernel-Immutable Sealing & MDWE Library
 * Authors: Marceline Henseler & Argon
 * C11 clean (-std=c11 -O2 -Wall -Wextra -Werror), zero external dependencies.
 */
#define _GNU_SOURCE
#include "alkahest_seal.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef MFD_ALLOW_SEALING
#define MFD_ALLOW_SEALING 0x0002U
#endif
#ifndef MFD_NOEXEC_SEAL
#define MFD_NOEXEC_SEAL 0x0008U
#endif
#ifndef MFD_EXEC
#define MFD_EXEC 0x0010U
#endif
#ifndef F_SEAL_FUTURE_WRITE
#define F_SEAL_FUTURE_WRITE 0x0010
#endif
#ifndef F_SEAL_EXEC
#define F_SEAL_EXEC 0x0020
#endif
#ifndef PR_SET_MDWE
#define PR_SET_MDWE 65
#endif
#ifndef PR_GET_MDWE
#define PR_GET_MDWE 66
#endif
#ifndef PR_MDWE_REFUSE_EXEC_GAIN
#define PR_MDWE_REFUSE_EXEC_GAIN (1UL << 0)
#endif
#ifndef SYS_mseal
#ifdef __NR_mseal
#define SYS_mseal __NR_mseal
#else
#define SYS_mseal 462
#endif
#endif

static uint64_t fnv1a_64(const uint8_t *data, size_t len) {
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < len; i++) {
        h ^= (uint64_t)data[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static void probe_cpuid_pku(bool *out_pku, bool *out_ospke) {
    *out_pku = false;
    *out_ospke = false;
#if defined(__x86_64__) || defined(__i386__)
    uint32_t eax = 0, ebx = 0, ecx = 0, edx = 0;
    __asm__ __volatile__("cpuid"
                         : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx)
                         : "a"(0), "c"(0));
    if (eax >= 7U) {
        __asm__ __volatile__("cpuid"
                             : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx)
                             : "a"(7), "c"(0));
        *out_pku   = ((ecx >> 3) & 1U) != 0U;
        *out_ospke = ((ecx >> 4) & 1U) != 0U;
    }
#endif
}

static int create_exec_sealable_memfd(const char *label, bool *used_mfd_exec) {
    *used_mfd_exec = false;
    /* Linux 6.3+ explicitly supports MFD_EXEC | MFD_ALLOW_SEALING (works even under vm.memfd_noexec=1).
     * Fallback to MFD_ALLOW_SEALING on older kernels / gVisor where MFD_EXEC returns EINVAL. */
    int fd = (int)syscall(SYS_memfd_create, label ? label : "alkahest_rx",
                          MFD_CLOEXEC | MFD_ALLOW_SEALING | MFD_EXEC);
    if (fd >= 0) {
        *used_mfd_exec = true;
        return fd;
    }
    return (int)syscall(SYS_memfd_create, label ? label : "alkahest_rx",
                        MFD_CLOEXEC | MFD_ALLOW_SEALING);
}

int alkahest_seal_enable_mdwe(void) {
    if (prctl(PR_SET_MDWE, PR_MDWE_REFUSE_EXEC_GAIN, 0UL, 0UL, 0UL) == 0) {
        return 0;
    }
    return -errno;
}

int alkahest_seal_get_mdwe(void) {
    int rc = prctl(PR_GET_MDWE, 0UL, 0UL, 0UL, 0UL);
    if (rc < 0) return -errno;
    return rc;
}

AlkahestKernelPosture alkahest_seal_probe_kernel(void) {
    AlkahestKernelPosture p;
    memset(&p, 0, sizeof(p));
    probe_cpuid_pku(&p.cpuid_pku, &p.cpuid_ospke);

    /* 1. Probe memfd + F_SEAL_EXEC (0x2F) */
    bool used_exec = false;
    int fd = create_exec_sealable_memfd("alkahest_probe", &used_exec);
    p.mfd_exec_flag_supported = used_exec;
    if (fd >= 0) {
        size_t pgsz = (size_t)sysconf(_SC_PAGESIZE);
        if (ftruncate(fd, (off_t)pgsz) == 0) {
            /* Ensure executable mode bits before sealing F_SEAL_EXEC on strict Linux 6.3+ */
            (void)fchmod(fd, 0700);
            int base = F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE;
            if (fcntl(fd, F_ADD_SEALS, base | F_SEAL_EXEC) == 0) {
                (void)fcntl(fd, F_ADD_SEALS, F_SEAL_SEAL);
                p.observed_seals_hex = fcntl(fd, F_GET_SEALS);
                if ((p.observed_seals_hex & (base | F_SEAL_EXEC | F_SEAL_SEAL)) ==
                    (base | F_SEAL_EXEC | F_SEAL_SEAL)) {
                    p.f_seal_exec_supported = true;
                }
            } else {
                (void)fcntl(fd, F_ADD_SEALS, base | F_SEAL_SEAL);
                p.observed_seals_hex = fcntl(fd, F_GET_SEALS);
            }
        }
        close(fd);
    }

    /* 2. Probe mseal(2) safely inside a forked child so the sealed page never leaks in parent */
    pid_t pid = fork();
    if (pid == 0) {
        size_t pgsz = (size_t)sysconf(_SC_PAGESIZE);
        void *pg = mmap(NULL, pgsz, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (pg == MAP_FAILED) _exit(100);
        long rc = syscall(SYS_mseal, pg, pgsz, 0UL);
        if (rc != 0) _exit(errno > 0 && errno < 120 ? errno : 121);
        /* Verify mprotect(RW) and munmap() BOTH fail with EPERM */
        if (mprotect(pg, pgsz, PROT_READ | PROT_WRITE) == 0) _exit(122);
        if (errno != EPERM) _exit(123);
        if (munmap(pg, pgsz) == 0) _exit(124);
        if (errno != EPERM) _exit(125);
        _exit(0);
    } else if (pid > 0) {
        int st = 0;
        pid_t wr;
        do { wr = waitpid(pid, &st, 0); } while (wr < 0 && errno == EINTR);
        if (wr > 0 && WIFEXITED(st) && WEXITSTATUS(st) == 0) {
            p.mseal_supported = true;
            p.mseal_errno = 0;
        } else if (wr > 0 && WIFEXITED(st)) {
            p.mseal_supported = false;
            p.mseal_errno = WEXITSTATUS(st);
        }
    }

    /* 3. Probe PR_SET_MDWE safely inside a forked child (irreversible per-process!) */
    pid = fork();
    if (pid == 0) {
        int rc = alkahest_seal_enable_mdwe();
        if (rc != 0) {
            int e = -rc;
            _exit(e > 0 && e < 120 ? e : 121);
        }
        size_t pgsz = (size_t)sysconf(_SC_PAGESIZE);
        void *rwx = mmap(NULL, pgsz, PROT_READ | PROT_WRITE | PROT_EXEC,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (rwx != MAP_FAILED) _exit(122);
        _exit(0);
    } else if (pid > 0) {
        int st = 0;
        pid_t wr;
        do { wr = waitpid(pid, &st, 0); } while (wr < 0 && errno == EINTR);
        if (wr > 0 && WIFEXITED(st) && WEXITSTATUS(st) == 0) {
            p.mdwe_supported = true;
            p.mdwe_errno = 0;
        } else if (wr > 0 && WIFEXITED(st)) {
            p.mdwe_supported = false;
            p.mdwe_errno = WEXITSTATUS(st);
        }
    }

    if (p.f_seal_exec_supported && p.mseal_supported && p.mdwe_supported) {
        snprintf(p.posture_tag, sizeof(p.posture_tag), "STRICT_0x2F_MSEAL_MDWE");
    } else if (p.f_seal_exec_supported && p.mseal_supported) {
        snprintf(p.posture_tag, sizeof(p.posture_tag), "STRICT_0x2F_MSEAL");
    } else if (p.f_seal_exec_supported) {
        snprintf(p.posture_tag, sizeof(p.posture_tag), "COMPAT_0x2F_NO_MSEAL");
    } else {
        snprintf(p.posture_tag, sizeof(p.posture_tag), "COMPAT_0x0F_NO_MSEAL");
    }
    return p;
}

AlkahestSealedCode alkahest_seal_admit_rx(const char *label,
                                          const uint8_t *raw_bytes,
                                          uint32_t code_len,
                                          AlkahestVerifyFn verify_fn,
                                          void *verify_ctx,
                                          bool require_strict_mseal) {
    AlkahestSealedCode sc;
    memset(&sc, 0, sizeof(sc));
    sc.memfd = -1;
    sc.verify_status = -1;
    sc.code_len = code_len;

    /* SEC-33: Reject oversized code_len before allocating memfd/mmap backing memory (64 KiB cap) */
    if (!raw_bytes || code_len == 0U || code_len > 65536U || !verify_fn) {
        snprintf(sc.diag, sizeof(sc.diag), "INVALID_ARGS");
        return sc;
    }

    long ps_l = sysconf(_SC_PAGESIZE);
    size_t pgsz = (ps_l > 0) ? (size_t)ps_l : 4096U;
    size_t map_len = ((size_t)code_len + pgsz - 1U) / pgsz * pgsz;
    sc.map_len = map_len;

    bool used_exec = false;
    int fd = create_exec_sealable_memfd(label, &used_exec);
    if (fd < 0) {
        snprintf(sc.diag, sizeof(sc.diag), "memfd_create failed errno=%d", errno);
        return sc;
    }
    if (ftruncate(fd, (off_t)map_len) != 0) {
        snprintf(sc.diag, sizeof(sc.diag), "ftruncate failed errno=%d", errno);
        close(fd);
        return sc;
    }
    (void)fchmod(fd, 0700);

    void *wr = mmap(NULL, map_len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (wr == MAP_FAILED) {
        snprintf(sc.diag, sizeof(sc.diag), "mmap RW failed errno=%d", errno);
        close(fd);
        return sc;
    }
    memset(wr, 0xCC, map_len);
    memcpy(wr, raw_bytes, code_len);
    munmap(wr, map_len);

    /* SEAL-BEFORE-VERIFY: Lock backing bytes immutable BEFORE the verifier reads a single byte.
     * SEC-44: Explicitly request F_SEAL_FUTURE_WRITE (0x10) alongside F_SEAL_EXEC (0x20) -> 0x3F
     * when supported by the host kernel, falling back cleanly to 0x2F on older kernels/gVisor. */
    int base_seals = F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE;
    if (fcntl(fd, F_ADD_SEALS, base_seals | F_SEAL_FUTURE_WRITE | F_SEAL_EXEC) == 0) {
        sc.f_seal_exec_applied = true;
    } else if (fcntl(fd, F_ADD_SEALS, base_seals | F_SEAL_EXEC) == 0) {
        sc.f_seal_exec_applied = true;
    } else if (require_strict_mseal) {
        snprintf(sc.diag, sizeof(sc.diag), "STRICT_F_SEAL_EXEC_FAILED(errno=%d)", errno);
        close(fd);
        return sc;
    } else if (fcntl(fd, F_ADD_SEALS, base_seals | F_SEAL_FUTURE_WRITE) != 0 &&
               fcntl(fd, F_ADD_SEALS, base_seals) != 0) {
        snprintf(sc.diag, sizeof(sc.diag), "F_ADD_SEALS failed errno=%d", errno);
        close(fd);
        return sc;
    }
    if (fcntl(fd, F_ADD_SEALS, F_SEAL_SEAL) != 0) {
        snprintf(sc.diag, sizeof(sc.diag), "F_SEAL_SEAL failed errno=%d", errno);
        close(fd);
        return sc;
    }
    sc.seals_verified = fcntl(fd, F_GET_SEALS);
    int required_seals = base_seals | F_SEAL_SEAL | (require_strict_mseal ? F_SEAL_EXEC : 0);
    if ((sc.seals_verified & required_seals) != required_seals) {
        snprintf(sc.diag, sizeof(sc.diag), "F_GET_SEALS mismatch 0x%x", sc.seals_verified);
        close(fd);
        return sc;
    }

    /* Verify strictly over kernel-sealed PROT_READ view (zero TOCTOU window) */
    const uint8_t *ro = (const uint8_t *)mmap(NULL, map_len, PROT_READ, MAP_SHARED, fd, 0);
    if (ro == MAP_FAILED) {
        snprintf(sc.diag, sizeof(sc.diag), "mmap RO failed errno=%d", errno);
        close(fd);
        return sc;
    }
    sc.fnv64_digest = fnv1a_64(ro, code_len);
    const char *vreason = NULL;
    sc.verify_status = verify_fn(ro, code_len, verify_ctx, &vreason);
    munmap((void *)ro, map_len);

    if (sc.verify_status != 0) {
        snprintf(sc.diag, sizeof(sc.diag), "VERIFY_REJECT(%d): %s",
                 sc.verify_status, vreason ? vreason : "rejected");
        close(fd);
        return sc;
    }

    /* Map RX and apply mseal(2) to lock VMA permissions permanently */
    void *rx = mmap(NULL, map_len, PROT_READ | PROT_EXEC, MAP_SHARED, fd, 0);
    if (rx == MAP_FAILED) {
        snprintf(sc.diag, sizeof(sc.diag), "mmap RX failed errno=%d", errno);
        close(fd);
        return sc;
    }

    if (syscall(SYS_mseal, rx, map_len, 0UL) == 0) {
        sc.mseal_applied = true;
        sc.mseal_errno = 0;
    } else {
        sc.mseal_applied = false;
        sc.mseal_errno = errno;
        if (require_strict_mseal) {
            snprintf(sc.diag, sizeof(sc.diag), "STRICT_MSEAL_REQUIRED_FAILED(errno=%d)", sc.mseal_errno);
            munmap(rx, map_len);
            close(fd);
            return sc;
        }
    }

    sc.admitted = true;
    sc.memfd = fd;
    sc.rx_addr = rx;
    snprintf(sc.diag, sizeof(sc.diag), "ADMITTED(seals=0x%x, mseal=%d, bytes=%u)",
             sc.seals_verified, (int)sc.mseal_applied, code_len);
    return sc;
}

AlkahestArenaLockResult alkahest_seal_lock_arena_immutable(uint8_t *arena_base,
                                                           size_t stub_len,
                                                           size_t const_off,
                                                           size_t const_len,
                                                           void *guard_start,
                                                           size_t guard_len) {
    AlkahestArenaLockResult r;
    memset(&r, 0, sizeof(r));
    if (!arena_base) return r;

    if (stub_len > 0U) {
        if (mprotect(arena_base, stub_len, PROT_READ) == 0) {
            r.stub_ro_ok = true;
            if (syscall(SYS_mseal, arena_base, stub_len, 0UL) == 0) {
                r.stub_msealed = true;
            } else {
                r.last_errno = errno;
            }
        } else {
            r.last_errno = errno;
        }
    }

    if (const_len > 0U) {
        if (mprotect(arena_base + const_off, const_len, PROT_READ) == 0) {
            r.const_ro_ok = true;
            if (syscall(SYS_mseal, arena_base + const_off, const_len, 0UL) == 0) {
                r.const_msealed = true;
            } else {
                r.last_errno = errno;
            }
        } else {
            r.last_errno = errno;
        }
    }

    if (guard_start && guard_len > 0U) {
        if (syscall(SYS_mseal, guard_start, guard_len, 0UL) == 0) {
            r.guard_msealed = true;
        } else {
            r.last_errno = errno;
        }
    }
    return r;
}

int alkahest_seal_release(AlkahestSealedCode *sc) {
    if (!sc) return -EINVAL;
    int rc = 0;
    if (sc->rx_addr && sc->rx_addr != MAP_FAILED && sc->map_len > 0U) {
        if (munmap(sc->rx_addr, sc->map_len) != 0) {
            rc = -errno; /* Expected -EPERM when mseal_applied == true */
        } else {
            sc->rx_addr = NULL;
        }
    }
    if (sc->memfd >= 0) {
        close(sc->memfd);
        sc->memfd = -1;
    }
    return rc;
}
