/* stella_v5_verifier.c — Reentrant Zero-Static-State Stella v5 x86-64 Verifier
 * Author: Marceline Henseler | Campaign: v-SOL-STELLA-V5-UNIFIED (Track U1 / Horizon H1)
 *
 * Pure ISO C99 (-std=c99 -D_POSIX_C_SOURCE=200809L -O2 -Wall -Wextra -Werror).
 * STRICTLY ZERO static mutable globals or function-local static arrays.
 * All working state is allocated per-call and freed before return.
 */
#define _POSIX_C_SOURCE 200809L
#include "stella_v5_verifier.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static double v5_now_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e6 + (double)ts.tv_nsec * 1e-3;
}

const char *stella_v5_error_name(int32_t err) {
    switch (err) {
    case V5_DEC_OK:                   return "V5_DEC_OK";
    case V5_ERR_EMPTY:                return "V5_ERR_EMPTY";
    case V5_ERR_TOO_LARGE:            return "V5_ERR_TOO_LARGE";
    case V5_ERR_TRUNCATED:            return "V5_ERR_TRUNCATED";
    case V5_ERR_INSN_TOO_LONG:        return "V5_ERR_INSN_TOO_LONG";
    case V5_ERR_BANNED_PREFIX:        return "V5_ERR_BANNED_PREFIX";
    case V5_ERR_NONCANONICAL_REX:     return "V5_ERR_NONCANONICAL_REX";
    case V5_ERR_BANNED_OPCODE:        return "V5_ERR_BANNED_OPCODE";
    case V5_ERR_SYSCALL_OR_INT:       return "V5_ERR_SYSCALL_OR_INT";
    case V5_ERR_INDIRECT_CF:          return "V5_ERR_INDIRECT_CF";
    case V5_ERR_RIP_RELATIVE:         return "V5_ERR_RIP_RELATIVE";
    case V5_ERR_HIGH_BYTE_REG:        return "V5_ERR_HIGH_BYTE_REG";
    case V5_ERR_CALLEE_SAVED_CLOBBER: return "V5_ERR_CALLEE_SAVED_CLOBBER";
    case V5_ERR_CFI_OOB_TARGET:       return "V5_ERR_CFI_OOB_TARGET";
    case V5_ERR_CFI_MID_INSN:         return "V5_ERR_CFI_MID_INSN";
    case V5_ERR_FALLTHROUGH_EOF:      return "V5_ERR_FALLTHROUGH_EOF";
    case V5_ERR_TOO_MANY_INSNS:       return "V5_ERR_TOO_MANY_INSNS";
    case V5_ERR_UNSUPPORTED_SIB:      return "V5_ERR_UNSUPPORTED_SIB";
    case V5_ERR_FUEL_MISSING:         return "V5_ERR_FUEL_MISSING";
    case V5_ERR_FUEL_IDIOM_SPLIT:     return "V5_ERR_FUEL_IDIOM_SPLIT";
    case V5_ERR_FUEL_CLOBBER:         return "V5_ERR_FUEL_CLOBBER";
    case V5_ERR_STACK_IMBALANCE:      return "V5_ERR_STACK_IMBALANCE";
    case V5_ERR_STACK_OOB:            return "V5_ERR_STACK_OOB";
    case V5_ERR_CAP_OOB:              return "V5_ERR_CAP_OOB";
    case V5_ERR_RO_VIOLATION:         return "V5_ERR_RO_VIOLATION";
    case V5_ERR_UNVERIFIED_BASE:      return "V5_ERR_UNVERIFIED_BASE";
    case V5_ERR_OOM:                  return "V5_ERR_OOM";
    case V5_ERR_PTR_LEAK:             return "V5_ERR_PTR_LEAK";
    default:                          return "V5_ERR_UNKNOWN";
    }
}

const char *stella_v5_op_name(uint8_t op) {
    switch (op) {
    case V5_OP_NOP:          return "NOP";
    case V5_OP_MOV:          return "MOV";
    case V5_OP_MOVI:         return "MOVI";
    case V5_OP_MOVZX:        return "MOVZX";
    case V5_OP_MOVSX:        return "MOVSX";
    case V5_OP_ADD:          return "ADD";
    case V5_OP_ADDI:         return "ADDI";
    case V5_OP_SUB:          return "SUB";
    case V5_OP_SUBI:         return "SUBI";
    case V5_OP_INC:          return "INC";
    case V5_OP_DEC:          return "DEC";
    case V5_OP_IMUL:         return "IMUL";
    case V5_OP_IMULI:        return "IMULI";
    case V5_OP_NEG:          return "NEG";
    case V5_OP_NOT:          return "NOT";
    case V5_OP_CQO:          return "CQO";
    case V5_OP_IDIV:         return "IDIV";
    case V5_OP_SHL:          return "SHL";
    case V5_OP_SHR:          return "SHR";
    case V5_OP_SAR:          return "SAR";
    case V5_OP_AND:          return "AND";
    case V5_OP_ANDI:         return "ANDI";
    case V5_OP_OR:           return "OR";
    case V5_OP_ORI:          return "ORI";
    case V5_OP_XOR:          return "XOR";
    case V5_OP_XORI:         return "XORI";
    case V5_OP_LEA:          return "LEA";
    case V5_OP_CMP:          return "CMP";
    case V5_OP_CMPI:         return "CMPI";
    case V5_OP_TEST:         return "TEST";
    case V5_OP_TESTI:        return "TESTI";
    case V5_OP_CMOV:         return "CMOV";
    case V5_OP_SETCC:        return "SETCC";
    case V5_OP_LOAD:         return "LOAD";
    case V5_OP_STORE:        return "STORE";
    case V5_OP_PUSH:         return "PUSH";
    case V5_OP_POP:          return "POP";
    case V5_OP_JMP:          return "JMP";
    case V5_OP_JCC:          return "JCC";
    case V5_OP_RET:          return "RET";
    case V5_OP_MOVSD_LOAD:   return "MOVSD_LOAD";
    case V5_OP_MOVSD_STORE:  return "MOVSD_STORE";
    case V5_OP_MOVSD_REG:    return "MOVSD_REG";
    case V5_OP_ADDSD:        return "ADDSD";
    case V5_OP_SUBSD:        return "SUBSD";
    case V5_OP_MULSD:        return "MULSD";
    case V5_OP_DIVSD:        return "DIVSD";
    case V5_OP_SQRTSD:       return "SQRTSD";
    case V5_OP_UCOMISD:      return "UCOMISD";
    case V5_OP_CVTSI2SD:     return "CVTSI2SD";
    case V5_OP_CVTTSD2SI:    return "CVTTSD2SI";
    case V5_OP_XORPD:        return "XORPD";
    case V5_OP_MOVQ_XMM_GPR: return "MOVQ_XMM_GPR";
    case V5_OP_MOVQ_GPR_XMM: return "MOVQ_GPR_XMM";
    default:                 return "UNKNOWN";
    }
}

void stella_v5_default_contract(StellaV5Contract *ct) {
    if (!ct) return;
    memset(ct, 0, sizeof(*ct));
    ct->n_slices = V5_MAX_SLICES;
    ct->n_dicts = V5_MAX_DICTS;
    for (int i = 0; i < V5_MAX_SLICES; i++) {
        ct->slice_is_ro[i] = 0;
        ct->slice_elem_size[i] = 8;
        ct->slice_cap_bytes[i] = (1LL << 30);
    }
    ct->require_fuel_on_backedges = 1;
    ct->allow_callee_saved_prologue = 1;
    ct->decode_only_mode = 0;
}

static bool is_callee_saved_gpr(int8_t r) {
    return (r == 3 || r == 5 || r == 12 || r == 13 || r == 14 || r == 15);
}

static int32_t read_le32(const uint8_t *p) {
    uint32_t u = (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
                 ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
    int32_t s;
    memcpy(&s, &u, sizeof(s));
    return s;
}

static int64_t read_le64(const uint8_t *p) {
    uint64_t u = 0;
    for (int i = 0; i < 8; i++) u |= ((uint64_t)p[i] << (8 * i));
    int64_t s;
    memcpy(&s, &u, sizeof(s));
    return s;
}

static bool is_always_banned_prefix(uint8_t b) {
    switch (b) {
    case 0xF0: case 0xF3: case 0x67:
    case 0x26: case 0x2E: case 0x36: case 0x3E:
    case 0x64: case 0x65:
        return true;
    default:
        return false;
    }
}

static bool is_forbidden_1b_sys(uint8_t b) {
    switch (b) {
    case 0xCC: case 0xCD: case 0xCE: case 0xCF:
    case 0xF4: case 0xFA: case 0xFB:
    case 0xE4: case 0xE5: case 0xE6: case 0xE7:
    case 0xEC: case 0xED: case 0xEE: case 0xEF:
        return true;
    default:
        return false;
    }
}

static bool is_forbidden_2b_sys(uint8_t b2) {
    switch (b2) {
    case 0x01: case 0x05: case 0x06: case 0x07:
    case 0x08: case 0x09: case 0x0B: case 0x20:
    case 0x21: case 0x22: case 0x23: case 0x30:
    case 0x31: case 0x32: case 0x33: case 0x34:
    case 0x35: case 0xA2: case 0xAE: case 0xC7:
        return true;
    default:
        return false;
    }
}

/* Exact C99 extraction of SolStellaV5TCB.isCanonicalRex */
static bool is_canonical_rex(uint8_t rex, bool allow_rex,
                             bool use_w, bool use_r, bool use_x, bool use_b,
                             bool is_8bit_spl_sil) {
    if (rex == 0) return true;
    if (!allow_rex) return false;
    bool w = (rex & 0x08u) != 0;
    bool r = (rex & 0x04u) != 0;
    bool x = (rex & 0x02u) != 0;
    bool b = (rex & 0x01u) != 0;
    if ((w && !use_w) || (r && !use_r) || (x && !use_x) || (b && !use_b)) {
        return false;
    }
    if (!w && !r && !x && !b && !is_8bit_spl_sil) {
        return false;
    }
    return true;
}

typedef struct {
    uint8_t mod;
    uint8_t reg_raw;
    uint8_t rm_raw;
    uint8_t reg_full;
    uint8_t rm_full;
    uint8_t has_mem;
    uint8_t has_sib;
    uint8_t has_idx;
    uint8_t scale;
    int8_t  base;
    int8_t  idx;
    int32_t disp;
    bool    use_x;
    bool    use_b;
} ModRmInfo;

static StellaV5Error decode_modrm(const uint8_t *code, size_t len, size_t *pos,
                                  uint8_t rex, ModRmInfo *m) {
    memset(m, 0, sizeof(*m));
    m->base = -1;
    m->idx = -1;
    m->scale = 1;
    if (*pos >= len) return V5_ERR_TRUNCATED;

    uint8_t modrm = code[(*pos)++];
    uint8_t mod = (modrm >> 6) & 3u;
    uint8_t reg = (modrm >> 3) & 7u;
    uint8_t rm  = modrm & 7u;
    uint8_t rex_r = (rex & 0x04u) ? 8u : 0u;
    uint8_t rex_x = (rex & 0x02u) ? 8u : 0u;
    uint8_t rex_b = (rex & 0x01u) ? 8u : 0u;

    m->mod = mod;
    m->reg_raw = reg;
    m->rm_raw = rm;
    m->reg_full = (uint8_t)(reg | rex_r);
    m->rm_full  = (uint8_t)(rm  | rex_b);

    if (mod == 3u) {
        m->has_mem = 0;
        m->base = (int8_t)m->rm_full;
        m->use_x = false;
        m->use_b = true;
        return V5_DEC_OK;
    }

    m->has_mem = 1;
    if (rm == 4u) {
        /* SIB byte present */
        if (*pos >= len) return V5_ERR_TRUNCATED;
        uint8_t sib = code[(*pos)++];
        uint8_t ss = (sib >> 6) & 3u;
        uint8_t idx_raw = (sib >> 3) & 7u;
        uint8_t base_raw = sib & 7u;

        if (mod == 0u && base_raw == 5u) {
            /* Absolute disp32 with no base register: forbidden in Stella v5 */
            return V5_ERR_UNSUPPORTED_SIB;
        }
        m->has_sib = 1;
        m->base = (int8_t)(base_raw | rex_b);
        m->use_b = true;

        if (idx_raw == 4u && rex_x == 0u) {
            /* No index register (RSP encoding). Non-unit scale is non-canonical. */
            if (ss != 0u) return V5_ERR_UNSUPPORTED_SIB;
            m->has_idx = 0;
            m->idx = -1;
            m->scale = 1;
            m->use_x = false;
        } else {
            m->has_idx = 1;
            m->idx = (int8_t)(idx_raw | rex_x);
            m->scale = (uint8_t)(1u << ss);
            m->use_x = true;
        }
    } else {
        if (mod == 0u && rm == 5u) {
            return V5_ERR_RIP_RELATIVE;
        }
        m->has_sib = 0;
        m->base = (int8_t)(rm | rex_b);
        m->use_x = false;
        m->use_b = true;
    }

    if (mod == 1u) {
        if (*pos + 1u > len) return V5_ERR_TRUNCATED;
        m->disp = (int8_t)code[(*pos)++];
    } else if (mod == 2u) {
        if (*pos + 4u > len) return V5_ERR_TRUNCATED;
        m->disp = read_le32(code + *pos);
        *pos += 4u;
    }
    return V5_DEC_OK;
}

static void fail_res(StellaV5VerifyResult *res, StellaV5Error err, uint32_t off,
                     uint8_t byte_val, const char *msg) {
    res->accepted = 0;
    res->err = (int32_t)err;
    res->err_offset = off;
    res->err_byte = byte_val;
    snprintf(res->err_name, sizeof(res->err_name), "%s", stella_v5_error_name(err));
    snprintf(res->diag, sizeof(res->diag), "%s", msg);
}

/* Decode one x86-64 instruction strictly within Stella v5 allowlist + canonical REX */
static StellaV5Error decode_one_insn(const uint8_t *code, size_t len, size_t start,
                                     StellaV5Insn *out, size_t *next_pos,
                                     uint8_t *err_byte, char *diag, size_t diag_sz) {
    memset(out, 0, sizeof(*out));
    out->offset = (uint32_t)start;
    out->dst = -1;
    out->src = -1;
    out->idx = -1;
    out->mem_base_reg = -1;
    out->scale = 1;
    out->target_off = -1;

    size_t pos = start;
    if (pos >= len) return V5_ERR_TRUNCATED;

    uint8_t simd_pfx = 0;
    uint8_t rex = 0;
    uint8_t b0 = code[pos];

    if (is_always_banned_prefix(b0)) {
        *err_byte = b0;
        snprintf(diag, diag_sz, "banned legacy prefix 0x%02x at %zu", b0, start);
        return V5_ERR_BANNED_PREFIX;
    }

    /* Optional mandatory SSE2 prefix (0xF2 or 0x66) MUST precede optional REX + 0x0F */
    if (b0 == 0xF2u || b0 == 0x66u) {
        simd_pfx = b0;
        pos++;
        if (pos >= len) return V5_ERR_TRUNCATED;
        b0 = code[pos];
        if (is_always_banned_prefix(b0) || b0 == 0xF2u || b0 == 0x66u) {
            *err_byte = b0;
            snprintf(diag, diag_sz, "duplicate/banned prefix 0x%02x after 0x%02x", b0, simd_pfx);
            return V5_ERR_BANNED_PREFIX;
        }
    }

    /* Optional single REX prefix (0x40..0x4F) */
    if (b0 >= 0x40u && b0 <= 0x4Fu) {
        rex = b0;
        out->rex = rex;
        pos++;
        if (pos >= len) return V5_ERR_TRUNCATED;
        b0 = code[pos];
        if (b0 >= 0x40u && b0 <= 0x4Fu) {
            *err_byte = b0;
            snprintf(diag, diag_sz, "redundant/multiple REX prefix 0x%02x", b0);
            return V5_ERR_NONCANONICAL_REX;
        }
        if (is_always_banned_prefix(b0) || b0 == 0xF2u || b0 == 0x66u) {
            *err_byte = b0;
            snprintf(diag, diag_sz, "misordered prefix 0x%02x after REX", b0);
            return V5_ERR_BANNED_PREFIX;
        }
    }

    bool rex_w = (rex & 0x08u) != 0;
    uint8_t rex_b = (rex & 0x01u) ? 8u : 0u;
    uint8_t op1 = code[pos++];

    /* ---- Scalar SSE2 f64 branch (simd_pfx == 0xF2 or 0x66) ---- */
    if (simd_pfx != 0) {
        if (op1 != 0x0Fu) {
            *err_byte = op1;
            snprintf(diag, diag_sz, "prefix 0x%02x banned on non-0x0F opcode 0x%02x", simd_pfx, op1);
            return V5_ERR_BANNED_PREFIX;
        }
        if (pos >= len) return V5_ERR_TRUNCATED;
        uint8_t op2 = code[pos++];
        if (is_forbidden_2b_sys(op2)) {
            *err_byte = op2;
            snprintf(diag, diag_sz, "forbidden 0x0F 0x%02x", op2);
            return V5_ERR_SYSCALL_OR_INT;
        }

        ModRmInfo m;
        StellaV5Error me = decode_modrm(code, len, &pos, rex, &m);
        if (me != V5_DEC_OK) {
            *err_byte = op2;
            snprintf(diag, diag_sz, "SSE2 ModRM/SIB error %s", stella_v5_error_name(me));
            return me;
        }

        bool use_w = false;
        bool allow_mem = true;
        uint8_t vop = 0;
        bool is_store = false;

        if (simd_pfx == 0xF2u) {
            switch (op2) {
            case 0x10u: vop = m.has_mem ? V5_OP_MOVSD_LOAD : V5_OP_MOVSD_REG; break;
            case 0x11u:
                if (m.has_mem) { vop = V5_OP_MOVSD_STORE; is_store = true; }
                else { vop = V5_OP_MOVSD_REG; }
                break;
            case 0x58u: vop = V5_OP_ADDSD; break;
            case 0x5Cu: vop = V5_OP_SUBSD; break;
            case 0x59u: vop = V5_OP_MULSD; break;
            case 0x5Eu: vop = V5_OP_DIVSD; break;
            case 0x51u: vop = V5_OP_SQRTSD; break;
            case 0x2Au: vop = V5_OP_CVTSI2SD; use_w = true; break;
            case 0x2Cu: vop = V5_OP_CVTTSD2SI; use_w = true; break;
            default:
                *err_byte = op2;
                snprintf(diag, diag_sz, "banned F2 0F 0x%02x", op2);
                return V5_ERR_BANNED_OPCODE;
            }
        } else { /* simd_pfx == 0x66u */
            switch (op2) {
            case 0x2Eu: vop = V5_OP_UCOMISD; break;
            case 0x57u: vop = V5_OP_XORPD; allow_mem = false; break;
            case 0x6Eu:
                if (!rex_w) {
                    *err_byte = op2;
                    snprintf(diag, diag_sz, "66 0F 6E requires REX.W=1 (MOVQ)");
                    return V5_ERR_BANNED_OPCODE;
                }
                vop = V5_OP_MOVQ_XMM_GPR; use_w = true; allow_mem = false; break;
            case 0x7Eu:
                if (!rex_w) {
                    *err_byte = op2;
                    snprintf(diag, diag_sz, "66 0F 7E requires REX.W=1 (MOVQ)");
                    return V5_ERR_BANNED_OPCODE;
                }
                vop = V5_OP_MOVQ_GPR_XMM; use_w = true; allow_mem = false; break;
            default:
                *err_byte = op2;
                snprintf(diag, diag_sz, "banned 66 0F 0x%02x", op2);
                return V5_ERR_BANNED_OPCODE;
            }
        }

        if (!allow_mem && m.has_mem) {
            *err_byte = op2;
            snprintf(diag, diag_sz, "SSE2 op 0x%02x forbids memory operand", op2);
            return V5_ERR_BANNED_OPCODE;
        }
        if (!is_canonical_rex(rex, true, use_w, true, m.use_x, m.use_b, false)) {
            *err_byte = rex;
            snprintf(diag, diag_sz, "non-canonical REX 0x%02x on SSE2 0F %02x", rex, op2);
            return V5_ERR_NONCANONICAL_REX;
        }
        if (pos - start > V5_MAX_INSN_LEN) return V5_ERR_INSN_TOO_LONG;

        out->len = (uint8_t)(pos - start);
        out->op = vop;
        /* U1-P5-3: CVTSI2SD reads m32/m64 per REX.W, whereas CVTTSD2SI ALWAYS reads m64 (8 B) */
        out->width = (vop == V5_OP_CVTSI2SD) ? (rex_w ? 8 : 4) : 8;
        out->has_mem = m.has_mem;
        out->is_store = is_store ? 1 : 0;
        out->has_sib = m.has_sib;
        out->scale = m.scale;
        out->disp = m.disp;
        out->idx = m.idx;
        out->mem_base_reg = m.has_mem ? m.base : -1;
        if (vop == V5_OP_MOVSD_STORE) {
            out->dst = m.base;
            out->src = (int8_t)m.reg_full;
        } else if (vop == V5_OP_MOVQ_GPR_XMM) {
            out->dst = m.base;
            out->src = (int8_t)m.reg_full;
        } else {
            out->dst = (int8_t)m.reg_full;
            out->src = m.base;
        }
        *next_pos = pos;
        return V5_DEC_OK;
    }

    /* ---- 1-byte & 2-byte GPR x86-64 subset ---- */
    if (is_forbidden_1b_sys(op1)) {
        *err_byte = op1;
        snprintf(diag, diag_sz, "forbidden privileged/int opcode 0x%02x", op1);
        return V5_ERR_SYSCALL_OR_INT;
    }

    /* Direct/indirect CALL or indirect JMP/CALL -> rejected */
    if (op1 == 0xE8u || op1 == 0x9Au || op1 == 0xEAu) {
        *err_byte = op1;
        snprintf(diag, diag_sz, "external call/far-jmp 0x%02x banned", op1);
        return V5_ERR_INDIRECT_CF;
    }

    /* 0x90 NOP */
    if (op1 == 0x90u) {
        if (!is_canonical_rex(rex, false, false, false, false, false, false)) {
            *err_byte = rex;
            snprintf(diag, diag_sz, "non-canonical REX 0x%02x on NOP", rex);
            return V5_ERR_NONCANONICAL_REX;
        }
        out->len = (uint8_t)(pos - start);
        out->op = V5_OP_NOP;
        *next_pos = pos;
        return V5_DEC_OK;
    }

    /* 0xC3 RET */
    if (op1 == 0xC3u) {
        if (!is_canonical_rex(rex, false, false, false, false, false, false)) {
            *err_byte = rex;
            snprintf(diag, diag_sz, "non-canonical REX 0x%02x on RET", rex);
            return V5_ERR_NONCANONICAL_REX;
        }
        out->len = (uint8_t)(pos - start);
        out->op = V5_OP_RET;
        *next_pos = pos;
        return V5_DEC_OK;
    }

    /* 0x99 CQO (strictly 48 99) */
    if (op1 == 0x99u) {
        if (rex != 0x48u) {
            *err_byte = rex ? rex : op1;
            snprintf(diag, diag_sz, "0x99 requires exact REX=0x48 (CQO)");
            return rex ? V5_ERR_NONCANONICAL_REX : V5_ERR_BANNED_OPCODE;
        }
        out->len = (uint8_t)(pos - start);
        out->op = V5_OP_CQO;
        out->width = 8;
        out->dst = 2; /* rdx */
        out->src = 0; /* rax */
        *next_pos = pos;
        return V5_DEC_OK;
    }

    /* 0x50..0x57 PUSH r64, 0x58..0x5F POP r64 */
    if (op1 >= 0x50u && op1 <= 0x5Fu) {
        if (!is_canonical_rex(rex, true, false, false, false, true, false)) {
            *err_byte = rex;
            snprintf(diag, diag_sz, "non-canonical REX 0x%02x on PUSH/POP", rex);
            return V5_ERR_NONCANONICAL_REX;
        }
        out->len = (uint8_t)(pos - start);
        out->op = (op1 < 0x58u) ? V5_OP_PUSH : V5_OP_POP;
        out->width = 8;
        out->dst = (int8_t)((op1 & 7u) | rex_b);
        *next_pos = pos;
        return V5_DEC_OK;
    }

    /* 0xB8..0xBF MOV r32, imm32 / MOVABS r64, imm64 */
    if (op1 >= 0xB8u && op1 <= 0xBFu) {
        if (!is_canonical_rex(rex, true, true, false, false, true, false)) {
            *err_byte = rex;
            snprintf(diag, diag_sz, "non-canonical REX 0x%02x on MOV imm", rex);
            return V5_ERR_NONCANONICAL_REX;
        }
        if (rex_w) {
            if (pos + 8u > len) return V5_ERR_TRUNCATED;
            out->imm = read_le64(code + pos);
            pos += 8u;
            out->width = 8;
        } else {
            if (pos + 4u > len) return V5_ERR_TRUNCATED;
            out->imm = (int64_t)(uint32_t)read_le32(code + pos);
            pos += 4u;
            out->width = 4;
        }
        out->len = (uint8_t)(pos - start);
        out->op = V5_OP_MOVI;
        out->dst = (int8_t)((op1 & 7u) | rex_b);
        *next_pos = pos;
        return V5_DEC_OK;
    }

    /* 0xEB JMP rel8 */
    if (op1 == 0xEBu) {
        if (!is_canonical_rex(rex, false, false, false, false, false, false)) {
            *err_byte = rex;
            snprintf(diag, diag_sz, "non-canonical REX on JMP rel8");
            return V5_ERR_NONCANONICAL_REX;
        }
        if (pos + 1u > len) return V5_ERR_TRUNCATED;
        int8_t rel = (int8_t)code[pos++];
        int64_t tgt = (int64_t)pos + (int64_t)rel;
        out->len = (uint8_t)(pos - start);
        out->op = V5_OP_JMP;
        out->target_off = (tgt >= 0 && tgt < (int64_t)V5_MAX_CODE_BYTES) ? (int32_t)tgt : -2;
        *next_pos = pos;
        return V5_DEC_OK;
    }

    /* 0xE9 JMP rel32 */
    if (op1 == 0xE9u) {
        if (!is_canonical_rex(rex, false, false, false, false, false, false)) {
            *err_byte = rex;
            snprintf(diag, diag_sz, "non-canonical REX on JMP rel32");
            return V5_ERR_NONCANONICAL_REX;
        }
        if (pos + 4u > len) return V5_ERR_TRUNCATED;
        int32_t rel = read_le32(code + pos);
        pos += 4u;
        int64_t tgt = (int64_t)pos + (int64_t)rel;
        out->len = (uint8_t)(pos - start);
        out->op = V5_OP_JMP;
        out->target_off = (tgt >= 0 && tgt < (int64_t)V5_MAX_CODE_BYTES) ? (int32_t)tgt : -2;
        *next_pos = pos;
        return V5_DEC_OK;
    }

    /* 0x70..0x7F Jcc rel8 */
    if (op1 >= 0x70u && op1 <= 0x7Fu) {
        if (!is_canonical_rex(rex, false, false, false, false, false, false)) {
            *err_byte = rex;
            snprintf(diag, diag_sz, "non-canonical REX on Jcc rel8");
            return V5_ERR_NONCANONICAL_REX;
        }
        if (pos + 1u > len) return V5_ERR_TRUNCATED;
        int8_t rel = (int8_t)code[pos++];
        int64_t tgt = (int64_t)pos + (int64_t)rel;
        out->len = (uint8_t)(pos - start);
        out->op = V5_OP_JCC;
        out->cc = op1 & 0x0Fu;
        out->target_off = (tgt >= 0 && tgt < (int64_t)V5_MAX_CODE_BYTES) ? (int32_t)tgt : -2;
        *next_pos = pos;
        return V5_DEC_OK;
    }

    /* Two-byte 0x0F opcodes */
    if (op1 == 0x0Fu) {
        if (pos >= len) return V5_ERR_TRUNCATED;
        uint8_t op2 = code[pos++];
        if (is_forbidden_2b_sys(op2)) {
            *err_byte = op2;
            snprintf(diag, diag_sz, "forbidden 0x0F 0x%02x sys/pku opcode", op2);
            return V5_ERR_SYSCALL_OR_INT;
        }

        /* 0F 80..8F Jcc rel32 */
        if (op2 >= 0x80u && op2 <= 0x8Fu) {
            if (!is_canonical_rex(rex, false, false, false, false, false, false)) {
                *err_byte = rex;
                snprintf(diag, diag_sz, "non-canonical REX on Jcc rel32");
                return V5_ERR_NONCANONICAL_REX;
            }
            if (pos + 4u > len) return V5_ERR_TRUNCATED;
            int32_t rel = read_le32(code + pos);
            pos += 4u;
            int64_t tgt = (int64_t)pos + (int64_t)rel;
            out->len = (uint8_t)(pos - start);
            out->op = V5_OP_JCC;
            out->cc = op2 & 0x0Fu;
            out->target_off = (tgt >= 0 && tgt < (int64_t)V5_MAX_CODE_BYTES) ? (int32_t)tgt : -2;
            *next_pos = pos;
            return V5_DEC_OK;
        }

        /* 0F 40..4F CMOVcc r, r/m */
        if (op2 >= 0x40u && op2 <= 0x4Fu) {
            ModRmInfo m;
            StellaV5Error me = decode_modrm(code, len, &pos, rex, &m);
            if (me != V5_DEC_OK) return me;
            if (!is_canonical_rex(rex, true, true, true, m.use_x, m.use_b, false)) {
                *err_byte = rex;
                return V5_ERR_NONCANONICAL_REX;
            }
            if (pos - start > V5_MAX_INSN_LEN) return V5_ERR_INSN_TOO_LONG;
            out->len = (uint8_t)(pos - start);
            out->op = V5_OP_CMOV;
            out->cc = op2 & 0x0Fu;
            out->width = rex_w ? 8 : 4;
            out->has_mem = m.has_mem;
            out->has_sib = m.has_sib;
            out->scale = m.scale;
            out->disp = m.disp;
            out->dst = (int8_t)m.reg_full;
            out->src = m.base;
            out->idx = m.idx;
            out->mem_base_reg = m.has_mem ? m.base : -1;
            *next_pos = pos;
            return V5_DEC_OK;
        }

        /* 0F 90..9F SETcc r8 (mod == 3, reg_raw == 0) */
        if (op2 >= 0x90u && op2 <= 0x9Fu) {
            ModRmInfo m;
            StellaV5Error me = decode_modrm(code, len, &pos, rex, &m);
            if (me != V5_DEC_OK) return me;
            if (m.mod != 3u || m.reg_raw != 0u) return V5_ERR_BANNED_OPCODE;
            if (rex == 0u && m.rm_raw >= 4u) return V5_ERR_HIGH_BYTE_REG;
            bool is_spl = (m.rm_raw >= 4u);
            if (!is_canonical_rex(rex, true, false, false, false, true, is_spl)) {
                *err_byte = rex;
                return V5_ERR_NONCANONICAL_REX;
            }
            out->len = (uint8_t)(pos - start);
            out->op = V5_OP_SETCC;
            out->cc = op2 & 0x0Fu;
            out->width = 1;
            out->dst = m.base;
            *next_pos = pos;
            return V5_DEC_OK;
        }

        /* 0F AF IMUL r, r/m */
        if (op2 == 0xAFu) {
            ModRmInfo m;
            StellaV5Error me = decode_modrm(code, len, &pos, rex, &m);
            if (me != V5_DEC_OK) return me;
            if (!is_canonical_rex(rex, true, true, true, m.use_x, m.use_b, false)) {
                *err_byte = rex;
                return V5_ERR_NONCANONICAL_REX;
            }
            if (pos - start > V5_MAX_INSN_LEN) return V5_ERR_INSN_TOO_LONG;
            out->len = (uint8_t)(pos - start);
            out->op = V5_OP_IMUL;
            out->width = rex_w ? 8 : 4;
            out->has_mem = m.has_mem;
            out->has_sib = m.has_sib;
            out->scale = m.scale;
            out->disp = m.disp;
            out->dst = (int8_t)m.reg_full;
            out->src = m.base;
            out->idx = m.idx;
            out->mem_base_reg = m.has_mem ? m.base : -1;
            *next_pos = pos;
            return V5_DEC_OK;
        }

        /* 0F B6/B7 MOVZX, 0F BE/BF MOVSX */
        if (op2 == 0xB6u || op2 == 0xB7u || op2 == 0xBEu || op2 == 0xBFu) {
            ModRmInfo m;
            StellaV5Error me = decode_modrm(code, len, &pos, rex, &m);
            if (me != V5_DEC_OK) return me;
            bool src_is_8b = (op2 == 0xB6u || op2 == 0xBEu);
            if (src_is_8b && m.mod == 3u && rex == 0u && m.rm_raw >= 4u) {
                return V5_ERR_HIGH_BYTE_REG;
            }
            bool is_spl = (src_is_8b && m.mod == 3u && m.rm_raw >= 4u);
            if (!is_canonical_rex(rex, true, true, true, m.use_x, m.use_b, is_spl)) {
                *err_byte = rex;
                return V5_ERR_NONCANONICAL_REX;
            }
            if (pos - start > V5_MAX_INSN_LEN) return V5_ERR_INSN_TOO_LONG;
            out->len = (uint8_t)(pos - start);
            out->op = (op2 == 0xB6u || op2 == 0xB7u) ? (m.has_mem ? V5_OP_LOAD : V5_OP_MOVZX)
                                                    : (m.has_mem ? V5_OP_LOAD : V5_OP_MOVSX);
            out->width = src_is_8b ? 1 : 2;
            out->has_mem = m.has_mem;
            out->has_sib = m.has_sib;
            out->scale = m.scale;
            out->disp = m.disp;
            out->dst = (int8_t)m.reg_full;
            out->src = m.base;
            out->idx = m.idx;
            out->mem_base_reg = m.has_mem ? m.base : -1;
            *next_pos = pos;
            return V5_DEC_OK;
        }

        *err_byte = op2;
        snprintf(diag, diag_sz, "banned 2-byte opcode 0F 0x%02x", op2);
        return V5_ERR_BANNED_OPCODE;
    }

    /* ---- 1-byte ModRM opcodes ---- */
    /* 0xFF: forbid indirect JMP/CALL (/2,/3,/4,/5); allow INC/DEC reg (/0,/1) only if mod==3 */
    if (op1 == 0xFFu) {
        ModRmInfo m;
        StellaV5Error me = decode_modrm(code, len, &pos, rex, &m);
        if (me != V5_DEC_OK) return me;
        if (m.reg_raw == 2u || m.reg_raw == 3u || m.reg_raw == 4u || m.reg_raw == 5u) {
            *err_byte = op1;
            snprintf(diag, diag_sz, "indirect JMP/CALL 0xFF /%u banned", m.reg_raw);
            return V5_ERR_INDIRECT_CF;
        }
        if ((m.reg_raw == 0u || m.reg_raw == 1u) && m.mod == 3u) {
            if (!is_canonical_rex(rex, true, true, false, false, true, false)) {
                *err_byte = rex;
                return V5_ERR_NONCANONICAL_REX;
            }
            out->len = (uint8_t)(pos - start);
            out->op = (m.reg_raw == 0u) ? V5_OP_INC : V5_OP_DEC;
            out->width = rex_w ? 8 : 4;
            out->dst = m.base;
            out->src = m.base;
            *next_pos = pos;
            return V5_DEC_OK;
        }
        return V5_ERR_BANNED_OPCODE;
    }

    /* 0x88 MOV r/m8, r8  and  0x8A MOV r8, r/m8 */
    if (op1 == 0x88u || op1 == 0x8Au) {
        ModRmInfo m;
        StellaV5Error me = decode_modrm(code, len, &pos, rex, &m);
        if (me != V5_DEC_OK) return me;
        if (rex == 0u && (m.reg_raw >= 4u || (m.mod == 3u && m.rm_raw >= 4u))) {
            return V5_ERR_HIGH_BYTE_REG;
        }
        bool is_spl = (m.reg_raw >= 4u) || (m.mod == 3u && m.rm_raw >= 4u);
        if (!is_canonical_rex(rex, true, false, true, m.use_x, m.use_b, is_spl)) {
            *err_byte = rex;
            return V5_ERR_NONCANONICAL_REX;
        }
        if (pos - start > V5_MAX_INSN_LEN) return V5_ERR_INSN_TOO_LONG;
        out->len = (uint8_t)(pos - start);
        out->width = 1;
        out->has_mem = m.has_mem;
        out->has_sib = m.has_sib;
        out->scale = m.scale;
        out->disp = m.disp;
        out->idx = m.idx;
        out->mem_base_reg = m.has_mem ? m.base : -1;
        if (op1 == 0x88u) {
            out->op = m.has_mem ? V5_OP_STORE : V5_OP_MOV;
            out->is_store = m.has_mem;
            out->dst = m.base;
            out->src = (int8_t)m.reg_full;
        } else {
            out->op = m.has_mem ? V5_OP_LOAD : V5_OP_MOV;
            out->dst = (int8_t)m.reg_full;
            out->src = m.base;
        }
        *next_pos = pos;
        return V5_DEC_OK;
    }

    /* 0x89 MOV r/m, r  and  0x8B MOV r, r/m */
    if (op1 == 0x89u || op1 == 0x8Bu) {
        ModRmInfo m;
        StellaV5Error me = decode_modrm(code, len, &pos, rex, &m);
        if (me != V5_DEC_OK) return me;
        if (!is_canonical_rex(rex, true, true, true, m.use_x, m.use_b, false)) {
            *err_byte = rex;
            return V5_ERR_NONCANONICAL_REX;
        }
        if (pos - start > V5_MAX_INSN_LEN) return V5_ERR_INSN_TOO_LONG;
        out->len = (uint8_t)(pos - start);
        out->width = rex_w ? 8 : 4;
        out->has_mem = m.has_mem;
        out->has_sib = m.has_sib;
        out->scale = m.scale;
        out->disp = m.disp;
        out->idx = m.idx;
        out->mem_base_reg = m.has_mem ? m.base : -1;
        if (op1 == 0x89u) {
            out->op = m.has_mem ? V5_OP_STORE : V5_OP_MOV;
            out->is_store = m.has_mem;
            out->dst = m.base;
            out->src = (int8_t)m.reg_full;
        } else {
            out->op = m.has_mem ? V5_OP_LOAD : V5_OP_MOV;
            out->dst = (int8_t)m.reg_full;
            out->src = m.base;
        }
        *next_pos = pos;
        return V5_DEC_OK;
    }

    /* 0x63 MOVSXD r64, r/m32 (strictly REX.W=1) */
    if (op1 == 0x63u) {
        if (!rex_w) {
            *err_byte = rex ? rex : op1;
            return rex ? V5_ERR_NONCANONICAL_REX : V5_ERR_BANNED_OPCODE;
        }
        ModRmInfo m;
        StellaV5Error me = decode_modrm(code, len, &pos, rex, &m);
        if (me != V5_DEC_OK) return me;
        if (!is_canonical_rex(rex, true, true, true, m.use_x, m.use_b, false)) {
            *err_byte = rex;
            return V5_ERR_NONCANONICAL_REX;
        }
        if (pos - start > V5_MAX_INSN_LEN) return V5_ERR_INSN_TOO_LONG;
        out->len = (uint8_t)(pos - start);
        out->op = m.has_mem ? V5_OP_LOAD : V5_OP_MOVSX;
        out->width = 4;
        out->has_mem = m.has_mem;
        out->has_sib = m.has_sib;
        out->scale = m.scale;
        out->disp = m.disp;
        out->dst = (int8_t)m.reg_full;
        out->src = m.base;
        out->idx = m.idx;
        out->mem_base_reg = m.has_mem ? m.base : -1;
        *next_pos = pos;
        return V5_DEC_OK;
    }

    /* 0x8D LEA r, m (mod != 3) */
    if (op1 == 0x8Du) {
        ModRmInfo m;
        StellaV5Error me = decode_modrm(code, len, &pos, rex, &m);
        if (me != V5_DEC_OK) return me;
        if (m.mod == 3u) return V5_ERR_BANNED_OPCODE; /* LEA reg, reg is #UD */
        if (!is_canonical_rex(rex, true, true, true, m.use_x, m.use_b, false)) {
            *err_byte = rex;
            return V5_ERR_NONCANONICAL_REX;
        }
        if (pos - start > V5_MAX_INSN_LEN) return V5_ERR_INSN_TOO_LONG;
        out->len = (uint8_t)(pos - start);
        out->op = V5_OP_LEA;
        out->width = rex_w ? 8 : 4;
        out->has_mem = 0; /* LEA computes address, does not dereference memory */
        out->has_sib = m.has_sib;
        out->scale = m.scale;
        out->disp = m.disp;
        out->dst = (int8_t)m.reg_full;
        out->src = m.base;
        out->idx = m.idx;
        *next_pos = pos;
        return V5_DEC_OK;
    }

    /* 0xC7 /0 MOV r/m, imm32 (FINDING-DEC-01: REX.R must be 0, reg_raw == 0) */
    if (op1 == 0xC7u) {
        ModRmInfo m;
        StellaV5Error me = decode_modrm(code, len, &pos, rex, &m);
        if (me != V5_DEC_OK) return me;
        if (m.reg_raw != 0u) return V5_ERR_BANNED_OPCODE;
        if (!is_canonical_rex(rex, true, true, false, m.use_x, m.use_b, false)) {
            *err_byte = rex;
            return V5_ERR_NONCANONICAL_REX;
        }
        if (pos + 4u > len) return V5_ERR_TRUNCATED;
        int32_t imm = read_le32(code + pos);
        pos += 4u;
        if (pos - start > V5_MAX_INSN_LEN) return V5_ERR_INSN_TOO_LONG;
        out->len = (uint8_t)(pos - start);
        out->op = m.has_mem ? V5_OP_STORE : V5_OP_MOVI;
        out->width = rex_w ? 8 : 4;
        out->has_mem = m.has_mem;
        out->is_store = m.has_mem;
        out->has_sib = m.has_sib;
        out->scale = m.scale;
        out->disp = m.disp;
        out->dst = m.base;
        out->idx = m.idx;
        out->mem_base_reg = m.has_mem ? m.base : -1;
        out->imm = (int64_t)imm;
        *next_pos = pos;
        return V5_DEC_OK;
    }

    /* Standard 2-operand ALU & CMP/TEST (reg-reg or reg-mem load; no RMW mem stores) */
    if (op1 == 0x01u || op1 == 0x03u || op1 == 0x09u || op1 == 0x0Bu ||
        op1 == 0x21u || op1 == 0x23u || op1 == 0x29u || op1 == 0x2Bu ||
        op1 == 0x31u || op1 == 0x33u || op1 == 0x39u || op1 == 0x3Bu ||
        op1 == 0x85u) {
        ModRmInfo m;
        StellaV5Error me = decode_modrm(code, len, &pos, rex, &m);
        if (me != V5_DEC_OK) return me;
        bool dir_rm_dst = (op1 == 0x01u || op1 == 0x09u || op1 == 0x21u ||
                           op1 == 0x29u || op1 == 0x31u || op1 == 0x39u || op1 == 0x85u);
        /* Forbid RMW memory ALU writes (e.g., add [mem], reg) to keep SFI memory model clean */
        if (dir_rm_dst && m.has_mem && op1 != 0x39u && op1 != 0x85u) {
            return V5_ERR_BANNED_OPCODE;
        }
        if (!is_canonical_rex(rex, true, true, true, m.use_x, m.use_b, false)) {
            *err_byte = rex;
            return V5_ERR_NONCANONICAL_REX;
        }
        if (pos - start > V5_MAX_INSN_LEN) return V5_ERR_INSN_TOO_LONG;
        uint8_t vop = V5_OP_ADD;
        switch (op1) {
        case 0x01u: case 0x03u: vop = V5_OP_ADD; break;
        case 0x09u: case 0x0Bu: vop = V5_OP_OR;  break;
        case 0x21u: case 0x23u: vop = V5_OP_AND; break;
        case 0x29u: case 0x2Bu: vop = V5_OP_SUB; break;
        case 0x31u: case 0x33u: vop = V5_OP_XOR; break;
        case 0x39u: case 0x3Bu: vop = V5_OP_CMP; break;
        case 0x85u: vop = V5_OP_TEST; break;
        default: break;
        }
        out->len = (uint8_t)(pos - start);
        out->op = vop;
        out->width = rex_w ? 8 : 4;
        out->has_mem = m.has_mem;
        out->has_sib = m.has_sib;
        out->scale = m.scale;
        out->disp = m.disp;
        out->idx = m.idx;
        out->mem_base_reg = m.has_mem ? m.base : -1;
        if (dir_rm_dst) {
            out->dst = m.base;
            out->src = (int8_t)m.reg_full;
        } else {
            out->dst = (int8_t)m.reg_full;
            out->src = m.base;
        }
        *next_pos = pos;
        return V5_DEC_OK;
    }

    /* 0x81 (imm32) and 0x83 (imm8 sign-ext) ALU/CMP immediate on reg (or CMP mem) */
    if (op1 == 0x81u || op1 == 0x83u) {
        ModRmInfo m;
        StellaV5Error me = decode_modrm(code, len, &pos, rex, &m);
        if (me != V5_DEC_OK) return me;
        uint8_t vop = 0;
        switch (m.reg_raw) {
        case 0u: vop = V5_OP_ADDI; break;
        case 1u: vop = V5_OP_ORI;  break;
        case 4u: vop = V5_OP_ANDI; break;
        case 5u: vop = V5_OP_SUBI; break;
        case 6u: vop = V5_OP_XORI; break;
        case 7u: vop = V5_OP_CMPI; break;
        default: return V5_ERR_BANNED_OPCODE; /* reject ADC/SBB (/2,/3) */
        }
        if (m.has_mem && vop != V5_OP_CMPI) return V5_ERR_BANNED_OPCODE;
        if (!is_canonical_rex(rex, true, true, false, m.use_x, m.use_b, false)) {
            *err_byte = rex;
            return V5_ERR_NONCANONICAL_REX;
        }
        int64_t imm = 0;
        if (op1 == 0x83u) {
            if (pos + 1u > len) return V5_ERR_TRUNCATED;
            imm = (int8_t)code[pos++];
        } else {
            if (pos + 4u > len) return V5_ERR_TRUNCATED;
            imm = (int64_t)read_le32(code + pos);
            pos += 4u;
        }
        if (pos - start > V5_MAX_INSN_LEN) return V5_ERR_INSN_TOO_LONG;
        out->len = (uint8_t)(pos - start);
        out->op = vop;
        out->width = rex_w ? 8 : 4;
        out->has_mem = m.has_mem;
        out->has_sib = m.has_sib;
        out->scale = m.scale;
        out->disp = m.disp;
        out->dst = m.base;
        out->src = m.base;
        out->idx = m.idx;
        out->mem_base_reg = m.has_mem ? m.base : -1;
        out->imm = imm;
        *next_pos = pos;
        return V5_DEC_OK;
    }

    /* 0x69 IMUL r, r/m, imm32  and  0x6B IMUL r, r/m, imm8 */
    if (op1 == 0x69u || op1 == 0x6Bu) {
        ModRmInfo m;
        StellaV5Error me = decode_modrm(code, len, &pos, rex, &m);
        if (me != V5_DEC_OK) return me;
        if (!is_canonical_rex(rex, true, true, true, m.use_x, m.use_b, false)) {
            *err_byte = rex;
            return V5_ERR_NONCANONICAL_REX;
        }
        int64_t imm = 0;
        if (op1 == 0x6Bu) {
            if (pos + 1u > len) return V5_ERR_TRUNCATED;
            imm = (int8_t)code[pos++];
        } else {
            if (pos + 4u > len) return V5_ERR_TRUNCATED;
            imm = (int64_t)read_le32(code + pos);
            pos += 4u;
        }
        if (pos - start > V5_MAX_INSN_LEN) return V5_ERR_INSN_TOO_LONG;
        out->len = (uint8_t)(pos - start);
        out->op = V5_OP_IMULI;
        out->width = rex_w ? 8 : 4;
        out->has_mem = m.has_mem;
        out->has_sib = m.has_sib;
        out->scale = m.scale;
        out->disp = m.disp;
        out->dst = (int8_t)m.reg_full;
        out->src = m.base;
        out->idx = m.idx;
        out->mem_base_reg = m.has_mem ? m.base : -1;
        out->imm = imm;
        *next_pos = pos;
        return V5_DEC_OK;
    }

    /* 0xC1 (shift by imm8) and 0xD3 (shift by CL) on registers only */
    if (op1 == 0xC1u || op1 == 0xD3u) {
        ModRmInfo m;
        StellaV5Error me = decode_modrm(code, len, &pos, rex, &m);
        if (me != V5_DEC_OK) return me;
        if (m.mod != 3u) return V5_ERR_BANNED_OPCODE;
        uint8_t vop = 0;
        switch (m.reg_raw) {
        case 4u: vop = V5_OP_SHL; break;
        case 5u: vop = V5_OP_SHR; break;
        case 7u: vop = V5_OP_SAR; break;
        default: return V5_ERR_BANNED_OPCODE;
        }
        if (!is_canonical_rex(rex, true, true, false, false, true, false)) {
            *err_byte = rex;
            return V5_ERR_NONCANONICAL_REX;
        }
        int64_t imm = -1;
        if (op1 == 0xC1u) {
            if (pos + 1u > len) return V5_ERR_TRUNCATED;
            imm = (int64_t)code[pos++];
        }
        out->len = (uint8_t)(pos - start);
        out->op = vop;
        out->width = rex_w ? 8 : 4;
        out->dst = m.base;
        out->src = (op1 == 0xD3u) ? 1 : m.base; /* rcx/cl */
        out->imm = imm;
        *next_pos = pos;
        return V5_DEC_OK;
    }

    /* 0xF7 Group 3: /0 TEST r, imm32; /2 NOT r; /3 NEG r; /7 IDIV r (register only) */
    if (op1 == 0xF7u) {
        ModRmInfo m;
        StellaV5Error me = decode_modrm(code, len, &pos, rex, &m);
        if (me != V5_DEC_OK) return me;
        if (m.mod != 3u) return V5_ERR_BANNED_OPCODE;
        if (!is_canonical_rex(rex, true, true, false, false, true, false)) {
            *err_byte = rex;
            return V5_ERR_NONCANONICAL_REX;
        }
        uint8_t vop = 0;
        int64_t imm = 0;
        if (m.reg_raw == 0u) {
            if (pos + 4u > len) return V5_ERR_TRUNCATED;
            imm = (int64_t)read_le32(code + pos);
            pos += 4u;
            vop = V5_OP_TESTI; /* U1-P5-1: distinct from 0x85 V5_OP_TEST */
        } else if (m.reg_raw == 2u) {
            vop = V5_OP_NOT;
        } else if (m.reg_raw == 3u) {
            vop = V5_OP_NEG;
        } else if (m.reg_raw == 7u) {
            /* SEC-23: Unguarded x86-64 IDIV traps with #DE (SIGFPE) on divisor==0 or INT64_MIN/-1
             * (or arbitrary RDX:RAX quotient overflow), crashing the host process and all tenants. */
            *err_byte = op1;
            snprintf(diag, diag_sz, "unguarded IDIV (0xF7 /7) banned to prevent #DE/SIGFPE DoS");
            return V5_ERR_BANNED_OPCODE;
        } else {
            return V5_ERR_BANNED_OPCODE;
        }
        out->len = (uint8_t)(pos - start);
        out->op = vop;
        out->width = rex_w ? 8 : 4;
        out->dst = (vop == V5_OP_IDIV) ? 0 : m.base;
        out->src = m.base;
        out->imm = imm;
        *next_pos = pos;
        return V5_DEC_OK;
    }

    *err_byte = op1;
    snprintf(diag, diag_sz, "banned opcode 0x%02x at offset %zu", op1, start);
    return V5_ERR_BANNED_OPCODE;
}

/* ---- Abstract Capability Lattice (Strictly Stack/Heap Local per Call) ---- */
typedef enum {
    TAG_UNKNOWN      = 0,
    TAG_SCALAR       = 1,
    TAG_STACK        = 2,
    TAG_ENV          = 3,
    TAG_SLICE        = 4,
    TAG_DICT_ENTRIES = 5,
    TAG_DICT_SLOTS   = 6
} CapTagKind;

typedef enum {
    ENV_VAL_NONE           = 0,
    ENV_VAL_SLICE_LEN      = 1, /* 64-bit load from env.slices[id].len (+8) */
    ENV_VAL_DICT_ENTRY_CAP = 2, /* 64-bit load from env.dicts[id].entry_cap (+32) */
    ENV_VAL_DICT_SLOT_MASK = 3  /* 64-bit load from env.dicts[id].slot_mask (+40) */
} EnvValKind;

typedef enum {
    BOUND_NONE          = 0,
    BOUND_SLICE_LEN     = 1, /* unsigned idx < env.slices[bound_id].len */
    BOUND_IMM_MASK      = 2, /* unsigned idx <= bound_max_idx (ANDI / CMPI) */
    BOUND_DICT_SLOT     = 3, /* masked by env.dicts[bound_id].slot_mask */
    BOUND_DICT_ENTRY    = 4, /* unsigned idx < env.dicts[bound_id].entry_cap */
    BOUND_DICT_ENTRY_X3 = 5  /* idx = 3 * e where e has BOUND_DICT_ENTRY(bound_id) */
} BoundKind;

typedef enum {
    CMP_NONE           = 0,
    CMP_SLICE_LEN      = 1,
    CMP_DICT_ENTRY_CAP = 2,
    CMP_IMM            = 3
} CmpProvKind;

typedef struct {
    uint8_t  kind;          /* CapTagKind */
    uint8_t  cap_id;        /* slice_id or dict_id */
    uint8_t  is_ro;         /* 1 if read-only slice */
    uint8_t  env_val_kind;  /* EnvValKind */
    uint8_t  env_val_id;    /* slice_id or dict_id for env_val_kind */
    uint8_t  bound_kind;    /* BoundKind */
    uint8_t  bound_id;      /* slice_id or dict_id for bound_kind */
    uint8_t  _pad;
    uint64_t bound_max_idx; /* valid when bound_kind == BOUND_IMM_MASK */
} RegCap;

static RegCap make_scalar_cap(void) {
    RegCap r;
    memset(&r, 0, sizeof(r));
    r.kind = TAG_SCALAR;
    return r;
}

static bool regcap_eq(const RegCap *a, const RegCap *b) {
    return a->kind == b->kind &&
           a->cap_id == b->cap_id &&
           a->is_ro == b->is_ro &&
           a->env_val_kind == b->env_val_kind &&
           a->env_val_id == b->env_val_id &&
           a->bound_kind == b->bound_kind &&
           a->bound_id == b->bound_id &&
           a->bound_max_idx == b->bound_max_idx;
}

/* Monotone CFG lattice join: preserves identical (kind, cap_id, is_ro); mismatched tags
 * join to TAG_UNKNOWN. Clears env_val and bound provenance unless identical across predecessors. */
static bool regcap_join(RegCap *dst, const RegCap *src) {
    if (regcap_eq(dst, src)) return false;
    RegCap out;
    memset(&out, 0, sizeof(out));
    if (dst->kind == src->kind && dst->cap_id == src->cap_id && dst->is_ro == src->is_ro) {
        out.kind = dst->kind;
        out.cap_id = dst->cap_id;
        out.is_ro = dst->is_ro;
        if (out.kind == TAG_SCALAR) {
            if (dst->env_val_kind == src->env_val_kind && dst->env_val_id == src->env_val_id) {
                out.env_val_kind = dst->env_val_kind;
                out.env_val_id = dst->env_val_id;
            }
            if (dst->bound_kind == src->bound_kind &&
                dst->bound_id == src->bound_id &&
                dst->bound_max_idx == src->bound_max_idx) {
                out.bound_kind = dst->bound_kind;
                out.bound_id = dst->bound_id;
                out.bound_max_idx = dst->bound_max_idx;
            }
        }
    } else {
        out.kind = TAG_UNKNOWN;
    }
    if (regcap_eq(dst, &out)) return false;
    *dst = out;
    return true;
}

static bool insn_writes_gpr_dst(const StellaV5Insn *in) {
    return (in->dst >= 0 && in->dst < 16 &&
            in->op != V5_OP_STORE && in->op != V5_OP_CMP &&
            in->op != V5_OP_CMPI && in->op != V5_OP_TEST &&
            in->op != V5_OP_TESTI &&
            in->op != V5_OP_JMP && in->op != V5_OP_JCC &&
            in->op != V5_OP_RET && in->op != V5_OP_NOP &&
            (in->op < V5_OP_MOVSD_LOAD || in->op == V5_OP_CVTTSD2SI ||
             in->op == V5_OP_MOVQ_GPR_XMM));
}

/* On x86-64, conditional writes (CMOV) and 8-bit/16-bit partial writes (except full-width
 * zero/sign-extending MOVZX/MOVSX) preserve upper pointer bits; join with TAG_SCALAR so a
 * pointer register degrades to TAG_UNKNOWN rather than masquerading as a scalar index. */
static void assign_scalar_reg(RegCap *dst, const StellaV5Insn *in) {
    RegCap sc = make_scalar_cap();
    if (in->op == V5_OP_CMOV || (in->width < 4 && in->op != V5_OP_MOVZX && in->op != V5_OP_MOVSX)) {
        regcap_join(dst, &sc);
    } else {
        *dst = sc;
    }
}

/* Verify that a JAE/JA bounds-check target leads straight to a trap/RET exit without
 * conditional branches, loops, epilogue-interior jumps, or non-header memory accesses
 * (matches emitter trap blocks as well as direct epilogue-entry exits). */
static bool is_verified_trap_exit_block(
    const StellaV5Insn *insns,
    int32_t             n_insns,
    const int32_t      *off_to_idx,
    const uint8_t      *in_epilogue,
    const uint8_t      *epilogue_interior,
    uint16_t            env_reg_mask,
    int32_t             start_idx
) {
    int32_t seen[32];
    int32_t cur = start_idx;
    if (cur < 0 || cur >= n_insns || epilogue_interior[cur]) return false;
    for (int step = 0; step < 32; step++) {
        if (cur < 0 || cur >= n_insns) return false;
        for (int s = 0; s < step; s++) {
            if (seen[s] == cur) return false; /* reject any cycle */
        }
        seen[step] = cur;
        const StellaV5Insn *t = &insns[cur];
        if (t->op == V5_OP_RET) return true;
        if (in_epilogue[cur]) {
            cur++;
            continue;
        }
        if (t->op == V5_OP_JMP) {
            if (t->target_off < 0) return false;
            int32_t nxt = off_to_idx[t->target_off];
            if (nxt < 0 || nxt >= n_insns || epilogue_interior[nxt]) return false;
            cur = nxt;
            continue;
        }
        if (t->op == V5_OP_NOP) {
            cur++;
            continue;
        }
        if (t->op == V5_OP_MOVI && !t->has_mem) {
            if (t->dst >= 0 && t->dst < 16) env_reg_mask &= (uint16_t)~(1u << t->dst);
            cur++;
            continue;
        }
        if ((t->op == V5_OP_MOV || t->op == V5_OP_XOR) && !t->has_mem) {
            if (t->dst >= 0 && t->dst < 16) {
                if (t->op == V5_OP_MOV && t->width == 8 && t->src >= 0 &&
                    (env_reg_mask & (1u << t->src))) {
                    env_reg_mask |= (uint16_t)(1u << t->dst);
                } else {
                    env_reg_mask &= (uint16_t)~(1u << t->dst);
                }
            }
            cur++;
            continue;
        }
        if (t->op == V5_OP_STORE && t->has_mem && t->is_store) {
            /* Permit ONLY SolV5CapEnv mutable header writes (+0..31: status/ret/effects/fuel) */
            if (t->mem_base_reg >= 0 && t->mem_base_reg < 16 &&
                (env_reg_mask & (1u << t->mem_base_reg)) &&
                t->idx < 0 && t->disp >= 0 &&
                (int64_t)t->disp + (int64_t)t->width <= 32LL) {
                cur++;
                continue;
            }
            return false;
        }
        return false;
    }
    return false;
}

/* U1-P3-3: Verify that a fuel-exhaustion Jcc targets a straight-line acyclic trap-exit
 * block that writes non-zero SOL_V5_TRAP_FUEL_EXHAUSTED (9) to env->status (+0) and
 * exits cleanly through a verified epilogue entry to RET without looping back. */
static bool is_verified_fuel_trap_exit_block(
    const StellaV5Insn *insns,
    int32_t             n_insns,
    const int32_t      *off_to_idx,
    const uint8_t      *in_epilogue,
    const uint8_t      *epilogue_interior,
    uint16_t            env_reg_mask,
    int32_t             start_idx
) {
    int32_t seen[32];
    int64_t const_val[16];
    uint16_t const_mask = 0;
    bool wrote_fuel_status = false;
    int32_t cur = start_idx;
    if (cur < 0 || cur >= n_insns || epilogue_interior[cur]) return false;
    for (int step = 0; step < 32; step++) {
        if (cur < 0 || cur >= n_insns) return false;
        for (int s = 0; s < step; s++) {
            if (seen[s] == cur) return false; /* strictly acyclic */
        }
        seen[step] = cur;
        const StellaV5Insn *t = &insns[cur];
        if (t->op == V5_OP_RET) return wrote_fuel_status;
        if (in_epilogue[cur]) {
            cur++;
            continue;
        }
        if (t->op == V5_OP_JMP) {
            if (t->target_off < 0) return false;
            int32_t nxt = off_to_idx[t->target_off];
            if (nxt < 0 || nxt >= n_insns || epilogue_interior[nxt]) return false;
            cur = nxt;
            continue;
        }
        if (t->op == V5_OP_NOP) {
            cur++;
            continue;
        }
        if (t->op == V5_OP_MOVI && !t->has_mem) {
            if (t->dst >= 0 && t->dst < 16) {
                env_reg_mask &= (uint16_t)~(1u << t->dst);
                const_val[t->dst] = t->imm;
                const_mask |= (uint16_t)(1u << t->dst);
            }
            cur++;
            continue;
        }
        if ((t->op == V5_OP_MOV || t->op == V5_OP_XOR) && !t->has_mem) {
            if (t->dst >= 0 && t->dst < 16) {
                if (t->op == V5_OP_MOV && t->width == 8 && t->src >= 0 &&
                    (env_reg_mask & (1u << t->src))) {
                    env_reg_mask |= (uint16_t)(1u << t->dst);
                    const_mask &= (uint16_t)~(1u << t->dst);
                } else if (t->op == V5_OP_MOV && t->width == 8 && t->src >= 0 &&
                           (const_mask & (1u << t->src))) {
                    env_reg_mask &= (uint16_t)~(1u << t->dst);
                    const_val[t->dst] = const_val[t->src];
                    const_mask |= (uint16_t)(1u << t->dst);
                } else if (t->op == V5_OP_XOR && t->dst == t->src) {
                    env_reg_mask &= (uint16_t)~(1u << t->dst);
                    const_val[t->dst] = 0;
                    const_mask |= (uint16_t)(1u << t->dst);
                } else {
                    env_reg_mask &= (uint16_t)~(1u << t->dst);
                    const_mask &= (uint16_t)~(1u << t->dst);
                }
            }
            cur++;
            continue;
        }
        if (t->op == V5_OP_STORE && t->has_mem && t->is_store) {
            if (t->mem_base_reg >= 0 && t->mem_base_reg < 16 &&
                (env_reg_mask & (1u << t->mem_base_reg)) &&
                t->idx < 0 && t->disp >= 0 &&
                (int64_t)t->disp + (int64_t)t->width <= 32LL) {
                if (t->disp < 8) {
                    bool is_fuel_code = false;
                    if (t->disp == 0 && t->width == 8) {
                        if (t->src < 0 && t->imm == (int64_t)SOL_V5_TRAP_FUEL_EXHAUSTED) {
                            is_fuel_code = true;
                        } else if (t->src >= 0 && t->src < 16 &&
                                   (const_mask & (1u << t->src)) &&
                                   const_val[t->src] == (int64_t)SOL_V5_TRAP_FUEL_EXHAUSTED) {
                            is_fuel_code = true;
                        }
                    }
                    wrote_fuel_status = is_fuel_code;
                }
                cur++;
                continue;
            }
            return false;
        }
        return false;
    }
    return false;
}

static bool is_env_store_allowed(int32_t disp, uint8_t width) {
    if (disp < 0 || width == 0) return false;
    int64_t end = (int64_t)disp + (int64_t)width;
    /* Mutable header fields: status(+0), ret_bits(+8), committed_effects(+16), fuel_remaining(+24) */
    if (disp >= 0 && end <= 32LL) return true;
    /* Mutable dict cursors: entry_len(+16) and live_count(+24) inside dicts[0..7] at +672 */
    if (disp >= 672 && end <= (int64_t)sizeof(SolV5CapEnv)) {
        int64_t rel = (int64_t)(disp - 672) % 48LL;
        int64_t rel_end = rel + (int64_t)width;
        if (rel >= 16LL && rel_end <= 32LL) return true;
    }
    return false;
}

int32_t stella_v5_verify_reentrant(
    const uint8_t          *code,
    size_t                  code_len,
    const StellaV5Contract *contract,
    StellaV5VerifyResult   *out_res,
    StellaV5Insn           *out_insns,
    int32_t                 max_out_insns
) {
    if (!out_res) return 0;
    memset(out_res, 0, sizeof(*out_res));
    double t0 = v5_now_us();

    StellaV5Contract def_ct;
    if (!contract) {
        stella_v5_default_contract(&def_ct);
        contract = &def_ct;
    }

    if (!code || code_len == 0u) {
        fail_res(out_res, V5_ERR_EMPTY, 0, 0, "empty code buffer");
        out_res->verify_us = v5_now_us() - t0;
        return 0;
    }
    if (code_len > V5_MAX_CODE_BYTES) {
        fail_res(out_res, V5_ERR_TOO_LARGE, 0, 0, "code buffer exceeds V5_MAX_CODE_BYTES");
        out_res->verify_us = v5_now_us() - t0;
        return 0;
    }

    /* Strictly per-call heap buffers (ZERO static mutable storage) */
    StellaV5Insn *insns = (StellaV5Insn *)calloc(V5_MAX_INSNS, sizeof(StellaV5Insn));
    uint8_t *is_start = (uint8_t *)calloc(code_len, 1u);
    uint8_t *is_tgt   = (uint8_t *)calloc(code_len, 1u);
    int32_t *off_to_idx = (int32_t *)malloc(code_len * sizeof(int32_t));
    if (!insns || !is_start || !is_tgt || !off_to_idx) {
        free(insns); free(is_start); free(is_tgt); free(off_to_idx);
        fail_res(out_res, V5_ERR_OOM, 0, 0, "per-call verifier allocation failed");
        out_res->verify_us = v5_now_us() - t0;
        return 0;
    }
    for (size_t i = 0; i < code_len; i++) off_to_idx[i] = -1;

    /* ---- PASS 1: Linear Decode + Canonical REX Gate ---- */
    size_t pos = 0;
    int32_t n_insns = 0;
    uint64_t topo_hash = 14695981039346656037ULL;

    while (pos < code_len) {
        if ((uint32_t)n_insns >= V5_MAX_INSNS) {
            fail_res(out_res, V5_ERR_TOO_MANY_INSNS, (uint32_t)pos, code[pos], "exceeded V5_MAX_INSNS");
            goto cleanup_fail;
        }
        size_t next_pos = pos;
        uint8_t eb = code[pos];
        char diag[192];
        diag[0] = '\0';
        StellaV5Error derr = decode_one_insn(code, code_len, pos, &insns[n_insns], &next_pos,
                                             &eb, diag, sizeof(diag));
        if (derr != V5_DEC_OK) {
            if (!diag[0]) snprintf(diag, sizeof(diag), "%s at offset %zu", stella_v5_error_name(derr), pos);
            fail_res(out_res, derr, (uint32_t)pos, eb, diag);
            goto cleanup_fail;
        }
        is_start[pos] = 1u;
        off_to_idx[pos] = n_insns;
        const StellaV5Insn *in = &insns[n_insns];
        if (in->has_mem) {
            if (in->mem_base_reg < 0 || in->mem_base_reg >= 16) {
                fail_res(out_res, V5_ERR_UNVERIFIED_BASE, in->offset, 0,
                         "decoded memory instruction missing valid mem_base_reg");
                goto cleanup_fail;
            }
            out_res->n_mem_ops++;
        }
        if (in->op >= V5_OP_MOVSD_LOAD) out_res->n_sse2_ops++;

        /* Full CFG topology FNV-1a hash (closing PR #13 scalar count weakness) */
        uint64_t mix = ((uint64_t)in->offset << 32) ^ ((uint64_t)in->op << 24) ^
                       ((uint64_t)in->len << 16) ^ ((uint64_t)(uint8_t)in->dst << 8) ^
                       ((uint64_t)(uint8_t)in->src) ^ ((uint64_t)(uint32_t)in->target_off << 1);
        topo_hash ^= mix;
        topo_hash *= 1099511628211ULL;

        n_insns++;
        pos = next_pos;
    }

    out_res->n_insns = n_insns;
    out_res->cfg_topology_hash = topo_hash;

    /* Copy decoded instructions if requested (for ISA oracle & SMT lifter) */
    if (out_insns && max_out_insns > 0) {
        int32_t cp = (n_insns < max_out_insns) ? n_insns : max_out_insns;
        memcpy(out_insns, insns, (size_t)cp * sizeof(StellaV5Insn));
    }

    /* ---- PASS 2: CFI + Fallthrough Check ---- */
    if (n_insns == 0) {
        fail_res(out_res, V5_ERR_EMPTY, 0, 0, "no instructions decoded");
        goto cleanup_fail;
    }
    if (!contract->decode_only_mode) {
        uint8_t last_op = insns[n_insns - 1].op;
        if (last_op != V5_OP_RET && last_op != V5_OP_JMP) {
            fail_res(out_res, V5_ERR_FALLTHROUGH_EOF, insns[n_insns - 1].offset, 0,
                     "program falls through EOF without RET/JMP");
            goto cleanup_fail;
        }
    }

    for (int32_t i = 0; i < n_insns; i++) {
        const StellaV5Insn *in = &insns[i];
        if (in->op == V5_OP_JMP || in->op == V5_OP_JCC) {
            if (in->target_off < 0 || (size_t)in->target_off >= code_len) {
                fail_res(out_res, V5_ERR_CFI_OOB_TARGET, in->offset, 0,
                         "branch target out of code bounds");
                goto cleanup_fail;
            }
            if (!is_start[in->target_off]) {
                fail_res(out_res, V5_ERR_CFI_MID_INSN, in->offset, 0,
                         "branch targets interior of instruction");
                goto cleanup_fail;
            }
            is_tgt[in->target_off] = 1u;
        }
    }

    if (contract->decode_only_mode) {
        out_res->accepted = 1;
        out_res->err = V5_DEC_OK;
        snprintf(out_res->err_name, sizeof(out_res->err_name), "V5_DEC_OK");
        snprintf(out_res->diag, sizeof(out_res->diag), "DECODE_ONLY_OK(%d insns)", n_insns);
        out_res->verify_us = v5_now_us() - t0;
        free(insns); free(is_start); free(is_tgt); free(off_to_idx);
        return 1;
    }

    /* ---- PASS 3: Prologue/Epilogue Stack Balance & Callee-Saved Audit ---- */
    int32_t pro_idx = 0;
    uint16_t pushed_mask = 0;
    int8_t push_order[8];
    int n_pushed = 0;
    int32_t frame_size = 0;

    if (contract->allow_callee_saved_prologue) {
        while (pro_idx < n_insns && insns[pro_idx].op == V5_OP_PUSH) {
            int8_t r = insns[pro_idx].dst;
            if (!is_callee_saved_gpr(r) || (pushed_mask & (1u << r)) || n_pushed >= 6) {
                fail_res(out_res, V5_ERR_STACK_IMBALANCE, insns[pro_idx].offset, 0,
                         "invalid or duplicate prologue PUSH");
                goto cleanup_fail;
            }
            pushed_mask |= (uint16_t)(1u << r);
            push_order[n_pushed++] = r;
            pro_idx++;
        }
        if (pro_idx < n_insns && insns[pro_idx].op == V5_OP_SUBI &&
            insns[pro_idx].dst == 4 && insns[pro_idx].width == 8 && insns[pro_idx].imm > 0) {
            if (insns[pro_idx].imm > V5_MAX_STACK_FRAME || (insns[pro_idx].imm % 8) != 0) {
                fail_res(out_res, V5_ERR_STACK_OOB, insns[pro_idx].offset, 0,
                         "stack frame exceeds V5_MAX_STACK_FRAME or unaligned");
                goto cleanup_fail;
            }
            frame_size = (int32_t)insns[pro_idx].imm;
            pro_idx++;
        }
    }
    /* Optional initial fuel load: 64-bit mov r15, rsi right after prologue.
     * U1-P6-1: r15 is callee-saved under System V AMD64, so prologue fuel-init is
     * ONLY valid when callee-saved prologues are permitted AND r15 was pushed.
     * Otherwise leave pro_idx unadvanced so Pass 3 rejects it as V5_ERR_CALLEE_SAVED_CLOBBER. */
    int32_t fuel_init_idx = -1;
    if (contract->allow_callee_saved_prologue &&
        (pushed_mask & (1u << V5_FUEL_REG)) &&
        pro_idx < n_insns && insns[pro_idx].op == V5_OP_MOV && !insns[pro_idx].has_mem &&
        insns[pro_idx].width == 8 &&
        insns[pro_idx].dst == V5_FUEL_REG && insns[pro_idx].src == 6) {
        fuel_init_idx = pro_idx;
        pro_idx++;
    }

    /* No branch may jump into the prologue or fuel init (including offset 0 when prologue exists) */
    for (int32_t i = 0; i < pro_idx; i++) {
        if (is_tgt[insns[i].offset]) {
            fail_res(out_res, V5_ERR_STACK_IMBALANCE, insns[i].offset, 0,
                     "branch targets prologue or fuel initialization");
            goto cleanup_fail;
        }
    }

    out_res->pushed_callee_mask = pushed_mask;
    out_res->stack_frame_bytes = frame_size;

    /* Identify epilogue sequences immediately preceding each RET and mark epilogue interiors */
    uint8_t *in_epilogue       = (uint8_t *)calloc((size_t)n_insns, 1u);
    uint8_t *epilogue_interior = (uint8_t *)calloc((size_t)n_insns, 1u);
    uint8_t *fuel_trap_jcc     = (uint8_t *)calloc((size_t)n_insns, 1u);
    uint8_t *fuel_guarded_dec  = (uint8_t *)calloc((size_t)n_insns, 1u);
    if (!in_epilogue || !epilogue_interior || !fuel_trap_jcc || !fuel_guarded_dec) {
        free(fuel_guarded_dec); free(fuel_trap_jcc); free(epilogue_interior); free(in_epilogue);
        fail_res(out_res, V5_ERR_OOM, 0, 0, "epilogue/fuel table alloc failed");
        goto cleanup_fail;
    }

    for (int32_t i = 0; i < n_insns; i++) {
        if (insns[i].op == V5_OP_RET) {
            int32_t cur = i - 1;
            /* Must pop pushed callee-saved regs in exact LIFO reverse order:
             * walking backwards from RET, insns[i-1] pops push_order[0] (first pushed). */
            for (int k = 0; k < n_pushed; k++) {
                if (cur < pro_idx || in_epilogue[cur] ||
                    insns[cur].op != V5_OP_POP || insns[cur].dst != push_order[k]) {
                    fail_res(out_res, V5_ERR_STACK_IMBALANCE, insns[i].offset, 0,
                             "RET missing matching callee-saved POP sequence");
                    goto cleanup_pass3_fail;
                }
                in_epilogue[cur] = 1u;
                cur--;
            }
            if (frame_size > 0) {
                if (cur < pro_idx || in_epilogue[cur] || insns[cur].op != V5_OP_ADDI ||
                    insns[cur].dst != 4 || insns[cur].width != 8 || insns[cur].imm != frame_size) {
                    fail_res(out_res, V5_ERR_STACK_IMBALANCE, insns[i].offset, 0,
                             "RET missing matching ADD rsp, frame_size");
                    goto cleanup_pass3_fail;
                }
                in_epilogue[cur] = 1u;
            }
            /* U1-P3-1: Whenever a non-empty stack teardown exists, mark every instruction
             * strictly after epi_entry — including RET itself — as epilogue_interior. */
            if (n_pushed > 0 || frame_size > 0) {
                int32_t epi_entry = (frame_size > 0) ? cur : (cur + 1);
                for (int32_t j = epi_entry + 1; j <= i; j++) {
                    epilogue_interior[j] = 1u;
                }
            }
        }
    }

    /* U1-P3-1: Forbid ANY JMP/Jcc targeting an interior epilogue instruction or RET
     * bypassing stack teardown; branches may ONLY target exact epilogue entry. */
    for (int32_t t = 0; t < n_insns; t++) {
        if (epilogue_interior[t] && is_tgt[insns[t].offset]) {
            fail_res(out_res, V5_ERR_STACK_IMBALANCE, insns[t].offset, 0,
                     "branch targets interior of epilogue or RET bypassing stack teardown (U1-P3-1)");
            goto cleanup_pass3_fail;
        }
    }

    /* Check body instructions for forbidden PUSH/POP, RSP mutation, callee-saved clobber, fuel clobber */
    uint16_t clobbered = (fuel_init_idx >= 0) ? (uint16_t)(1u << V5_FUEL_REG) : 0u;
    for (int32_t i = pro_idx; i < n_insns; i++) {
        const StellaV5Insn *in = &insns[i];
        if (in_epilogue[i]) continue;
        if (in->op == V5_OP_PUSH || in->op == V5_OP_POP) {
            fail_res(out_res, V5_ERR_STACK_IMBALANCE, in->offset, 0,
                     "unbalanced PUSH/POP inside function body");
            goto cleanup_pass3_fail;
        }
        bool writes_gpr = insn_writes_gpr_dst(in);
        if (writes_gpr) {
            if (in->dst == 4) {
                fail_res(out_res, V5_ERR_STACK_IMBALANCE, in->offset, 0,
                         "RSP modified outside prologue/epilogue");
                goto cleanup_pass3_fail;
            }
            clobbered |= (uint16_t)(1u << in->dst);
            if (is_callee_saved_gpr(in->dst) && !(pushed_mask & (1u << in->dst))) {
                fail_res(out_res, V5_ERR_CALLEE_SAVED_CLOBBER, in->offset, 0,
                         "clobbered unsaved callee-saved GPR");
                goto cleanup_pass3_fail;
            }
            if (contract->require_fuel_on_backedges && in->dst == V5_FUEL_REG) {
                bool valid_dec = (in->op == V5_OP_SUBI && in->imm == 1 && in->width == 8) ||
                                 (in->op == V5_OP_DEC && in->width == 8);
                if (!valid_dec) {
                    fail_res(out_res, V5_ERR_FUEL_CLOBBER, in->offset, 0,
                             "illegal write/reload to fuel register r15");
                    goto cleanup_pass3_fail;
                }
            }
        }
        /* IDIV writes rax (0) and rdx (2); both caller-saved, fine */
    }
    out_res->clobbered_gpr_mask = clobbered;

    /* ---- PASS 4: Counted-Loop Fuel-Decrement Backedge Verification ---- */
    if (contract->require_fuel_on_backedges) {
        for (int32_t i = pro_idx; i < n_insns; i++) {
            const StellaV5Insn *in = &insns[i];
            if ((in->op == V5_OP_JMP || in->op == V5_OP_JCC) &&
                in->target_off >= 0 && (uint32_t)in->target_off <= in->offset) {
                out_res->n_backedges++;
                if (fuel_init_idx < 0) {
                    fail_res(out_res, V5_ERR_FUEL_MISSING, in->offset, 0,
                             "backedge present without prologue mov r15, rsi fuel init");
                    goto cleanup_pass3_fail;
                }
                /* Search backwards within same straight-line block for atomic fuel guard:
                 *  (a) post-dec: `sub r15, 1 ; jle/jl exit` or `dec r15 ; jle/jl exit`
                 *      (U1-P5-2: strictly signed JLE=0xE / JL=0xC only; forbids JE, JB, JBE, JS!)
                 *  (b) pre-dec:  `test r15, r15 (0x85 V5_OP_TEST only, NOT 0xF7 V5_OP_TESTI) ; jle exit ; sub r15, 1`
                 *  U1-P3-3: fuel-exit Jcc target MUST lie strictly past back-edge `in->offset`
                 *  AND target a verified SOL_V5_TRAP_FUEL_EXHAUSTED trap-exit block (Pass 5). */
                /* U1-P4-1: A back-edge instruction MUST NOT itself be a branch target;
                 * otherwise a forward branch can jump directly onto the back-edge,
                 * skipping the straight-line dominating fuel guard for an unbounded loop. */
                if (is_tgt[in->offset]) {
                    fail_res(out_res, V5_ERR_FUEL_IDIOM_SPLIT, in->offset, 0,
                             "branch targets backedge instruction directly, bypassing fuel guard (U1-P4-1)");
                    goto cleanup_pass3_fail;
                }
                bool found_guard = false;
                for (int32_t k = i - 1; k >= pro_idx + 1; k--) {
                    /* Stop backward scan across unconditional control-flow terminators */
                    if (insns[k].op == V5_OP_JMP || insns[k].op == V5_OP_RET) {
                        break;
                    }
                    /* Check if a branch jumps strictly between guard and backedge */
                    if (is_tgt[insns[k].offset]) {
                        /* If target is the Jcc itself, that's an interior split attack! */
                        if (insns[k].op == V5_OP_JCC && k - 1 >= pro_idx &&
                            ((insns[k - 1].op == V5_OP_SUBI && insns[k - 1].dst == V5_FUEL_REG &&
                              insns[k - 1].imm == 1 && insns[k - 1].width == 8) ||
                             (insns[k - 1].op == V5_OP_DEC && insns[k - 1].dst == V5_FUEL_REG &&
                              insns[k - 1].width == 8) ||
                             (insns[k - 1].op == V5_OP_TEST && !insns[k - 1].has_mem &&
                              insns[k - 1].dst == V5_FUEL_REG && insns[k - 1].src == V5_FUEL_REG &&
                              insns[k - 1].width == 8))) {
                            fail_res(out_res, V5_ERR_FUEL_IDIOM_SPLIT, insns[k].offset, 0,
                                     "branch targets interior of fuel-decrement idiom");
                            goto cleanup_pass3_fail;
                        }
                        break;
                    }
                    if (insns[k].op == V5_OP_JCC &&
                        insns[k].target_off > (int32_t)in->offset) {
                        const StellaV5Insn *prev = &insns[k - 1];
                        bool is_sub1 = (prev->op == V5_OP_SUBI && prev->dst == V5_FUEL_REG &&
                                        prev->imm == 1 && prev->width == 8);
                        bool is_dec1 = (prev->op == V5_OP_DEC && prev->dst == V5_FUEL_REG &&
                                        prev->width == 8);
                        /* U1-P5-2: Strictly signed underflow exits JLE (0xE) or JL (0xC) only;
                         * excludes unsigned borrow JB (0x2)/JBE (0x6) and INT64_MIN-unsafe JS (0x8). */
                        bool valid_cc = (is_sub1 || is_dec1) &&
                                        (insns[k].cc == 0x0Eu || insns[k].cc == 0x0Cu);
                        if (valid_cc) {
                            int32_t trap_idx = off_to_idx[insns[k].target_off];
                            if (trap_idx >= pro_idx && !epilogue_interior[trap_idx]) {
                                fuel_trap_jcc[k] = 1u;
                                fuel_guarded_dec[k - 1] = 1u;
                                found_guard = true;
                                out_res->n_fuel_checks++;
                                break;
                            }
                        }
                    }
                    /* Pre-decrement idiom: 0x85 test r15, r15 (V5_OP_TEST only) ; jle exit ; sub r15, 1 */
                    if (k >= pro_idx + 2 &&
                        !is_tgt[insns[k].offset] && !is_tgt[insns[k - 1].offset] &&
                        ((insns[k].op == V5_OP_SUBI && insns[k].dst == V5_FUEL_REG &&
                          insns[k].imm == 1 && insns[k].width == 8) ||
                         (insns[k].op == V5_OP_DEC && insns[k].dst == V5_FUEL_REG &&
                          insns[k].width == 8)) &&
                        insns[k - 1].op == V5_OP_JCC && insns[k - 1].cc == 0x0Eu &&
                        insns[k - 1].target_off > (int32_t)in->offset &&
                        insns[k - 2].op == V5_OP_TEST && !insns[k - 2].has_mem &&
                        insns[k - 2].dst == V5_FUEL_REG && insns[k - 2].src == V5_FUEL_REG &&
                        insns[k - 2].width == 8) {
                        int32_t trap_idx = off_to_idx[insns[k - 1].target_off];
                        if (trap_idx >= pro_idx && !epilogue_interior[trap_idx]) {
                            fuel_trap_jcc[k - 1] = 1u;
                            fuel_guarded_dec[k] = 1u;
                            found_guard = true;
                            out_res->n_fuel_checks++;
                            break;
                        }
                    }
                    if (insns[k].op == V5_OP_JMP || insns[k].op == V5_OP_RET) break;
                }
                if (!found_guard) {
                    fail_res(out_res, V5_ERR_FUEL_MISSING, in->offset, 0,
                             "loop backedge lacks atomic non-wraparound fuel-decrement guard past backedge (U1-P3-3)");
                    goto cleanup_pass3_fail;
                }
            }
        }
        /* U1-P5-2: Forbid any unguarded write/decrement to V5_FUEL_REG outside verified fuel idioms */
        for (int32_t i = pro_idx; i < n_insns; i++) {
            const StellaV5Insn *in = &insns[i];
            if (in_epilogue[i]) continue;
            if (insn_writes_gpr_dst(in) && in->dst == V5_FUEL_REG && !fuel_guarded_dec[i]) {
                fail_res(out_res, V5_ERR_FUEL_CLOBBER, in->offset, 0,
                         "unguarded decrement/write to fuel register r15 outside verified fuel idiom (U1-P5-2)");
                goto cleanup_pass3_fail;
            }
        }
    }

    /* ---- PASS 5: Iterative CFG Fixpoint Capability-Arena SFI & Stack Bounds Verification ---- */
    int32_t n_slots = frame_size / 8;
    if (n_slots < 1) n_slots = 1;
    size_t state_stride = 16u + (size_t)n_slots;

    int32_t *insn_to_bb = (int32_t *)malloc((size_t)n_insns * sizeof(int32_t));
    int32_t *bb_start   = (int32_t *)malloc((size_t)n_insns * sizeof(int32_t));
    int32_t *bb_end     = (int32_t *)malloc((size_t)n_insns * sizeof(int32_t));
    RegCap  *bb_in      = NULL;
    RegCap  *cur_state  = NULL;
    uint8_t *bb_visited = NULL;
    uint8_t *bb_in_wl   = NULL;
    int32_t *worklist   = NULL;

    if (!insn_to_bb || !bb_start || !bb_end) {
        fail_res(out_res, V5_ERR_OOM, 0, 0, "CFG basic-block table alloc failed");
        goto cleanup_pass5_fail;
    }
    for (int32_t i = 0; i < n_insns; i++) insn_to_bb[i] = -1;

    int32_t n_bb = 0;
    if (pro_idx < n_insns) {
        for (int32_t i = pro_idx; i < n_insns; i++) {
            bool is_leader = (i == pro_idx) ||
                             (is_tgt[insns[i].offset] != 0u) ||
                             (i > pro_idx && (insns[i - 1].op == V5_OP_JMP ||
                                              insns[i - 1].op == V5_OP_JCC ||
                                              insns[i - 1].op == V5_OP_RET));
            if (is_leader) {
                if (n_bb > 0) bb_end[n_bb - 1] = i;
                bb_start[n_bb] = i;
                n_bb++;
            }
            insn_to_bb[i] = n_bb - 1;
        }
        if (n_bb > 0) bb_end[n_bb - 1] = n_insns;
    }

    if (n_bb > 0) {
        size_t total_cells = (size_t)n_bb * state_stride;
        if (total_cells / state_stride != (size_t)n_bb || total_cells > (32u * 1024u * 1024u)) {
            fail_res(out_res, V5_ERR_OOM, 0, 0, "CFG abstract state exceeds memory limit");
            goto cleanup_pass5_fail;
        }
        bb_in      = (RegCap *)calloc(total_cells, sizeof(RegCap));
        cur_state  = (RegCap *)calloc(state_stride, sizeof(RegCap));
        bb_visited = (uint8_t *)calloc((size_t)n_bb, 1u);
        bb_in_wl   = (uint8_t *)calloc((size_t)n_bb, 1u);
        worklist   = (int32_t *)malloc((size_t)n_bb * sizeof(int32_t));
        if (!bb_in || !cur_state || !bb_visited || !bb_in_wl || !worklist) {
            fail_res(out_res, V5_ERR_OOM, 0, 0, "CFG worklist abstract state alloc failed");
            goto cleanup_pass5_fail;
        }

        /* Seed entry basic block (bb 0 at pro_idx): all regs/slots = TAG_SCALAR, rsp = TAG_STACK, rdi = TAG_ENV */
        RegCap *entry_st = &bb_in[0];
        for (size_t s = 0; s < state_stride; s++) entry_st[s] = make_scalar_cap();
        entry_st[4].kind = TAG_STACK; /* rsp */
        entry_st[7].kind = TAG_ENV;   /* rdi = SolV5CapEnv* */
        bb_visited[0] = 1u;

        int32_t wl_head = 0, wl_tail = 0, wl_count = 0;
        worklist[wl_tail] = 0;
        wl_tail = (wl_tail + 1) % n_bb;
        wl_count = 1;
        bb_in_wl[0] = 1u;

        size_t max_wl_iters = (size_t)n_bb * 128u + 4096u;
        size_t wl_iters = 0;

        while (wl_count > 0) {
            if (++wl_iters > max_wl_iters) {
                fail_res(out_res, V5_ERR_UNVERIFIED_BASE, 0, 0,
                         "CFG abstract interpretation did not converge within fixpoint bound");
                goto cleanup_pass5_fail;
            }
            int32_t b = worklist[wl_head];
            wl_head = (wl_head + 1) % n_bb;
            wl_count--;
            bb_in_wl[b] = 0u;

            memcpy(cur_state, &bb_in[(size_t)b * state_stride], state_stride * sizeof(RegCap));
            RegCap *regs = cur_state;
            RegCap *slots = &cur_state[16];

            CmpProvKind cmp_kind = CMP_NONE;
            int8_t      cmp_reg  = -1;
            uint8_t     cmp_id   = 0;
            uint64_t    cmp_imm  = 0;
            bool        block_terminated = false;

            for (int32_t i = bb_start[b]; i < bb_end[b]; i++) {
                const StellaV5Insn *in = &insns[i];
                if (in_epilogue[i]) {
                    /* SEC-42: Host ASLR non-disclosure — return register rax must be TAG_SCALAR */
                    if (regs[0].kind != TAG_SCALAR) {
                        fail_res(out_res, V5_ERR_PTR_LEAK, in->offset, 0,
                                 "non-scalar host pointer returned in rax at epilogue (SEC-42)");
                        goto cleanup_pass5_fail;
                    }
                    cmp_kind = CMP_NONE;
                    continue;
                }

                if (in->has_mem) {
                    cmp_kind = CMP_NONE;
                    /* U1-P3-2: ALWAYS validate explicit memory-operand base register (never infer from is_store/dst/src) */
                    int8_t base = in->mem_base_reg;
                    if (base < 0 || base >= 16) {
                        fail_res(out_res, V5_ERR_UNVERIFIED_BASE, in->offset, 0,
                                 "invalid memory base reg");
                        goto cleanup_pass5_fail;
                    }
                    /* Seam 5: SIB index register must strictly be TAG_SCALAR (never pointer/UNKNOWN) */
                    if (in->idx >= 0) {
                        if (regs[in->idx].kind != TAG_SCALAR) {
                            fail_res(out_res, V5_ERR_UNVERIFIED_BASE, in->offset, 0,
                                     "non-scalar SIB index register (Seam 5)");
                            goto cleanup_pass5_fail;
                        }
                    }
                    /* SEC-42: Memory-operand read-modify-write ALU/CMP ops cannot read pointer dst */
                    if (!in->is_store && in->op != V5_OP_LOAD &&
                        in->op != V5_OP_MOVZX && in->op != V5_OP_MOVSX &&
                        in->op != V5_OP_MOVSD_LOAD && in->dst >= 0 && in->dst < 16 &&
                        regs[in->dst].kind != TAG_SCALAR) {
                        fail_res(out_res, V5_ERR_PTR_LEAK, in->offset, 0,
                                 "pointer register consumed by memory ALU/compare op (SEC-42)");
                        goto cleanup_pass5_fail;
                    }

                    RegCap bcap = regs[base];
                    if (bcap.kind == TAG_STACK) {
                        if (in->idx >= 0 || in->disp < 0 ||
                            (int64_t)in->disp + (int64_t)in->width > (int64_t)frame_size) {
                            fail_res(out_res, V5_ERR_STACK_OOB, in->offset, 0,
                                     "stack access out of local frame bounds");
                            goto cleanup_pass5_fail;
                        }
                        int32_t slot_i = in->disp / 8;
                        if (in->is_store) {
                            if (in->op == V5_OP_STORE && in->width == 8 && (in->disp % 8) == 0 &&
                                slot_i < n_slots && in->src >= 0 && in->src < 16) {
                                slots[slot_i] = regs[in->src];
                            } else {
                                /* SEC-42: Sub-8B or misaligned stack store cannot launder pointer regs */
                                if (in->op == V5_OP_STORE && in->src >= 0 && in->src < 16 &&
                                    regs[in->src].kind != TAG_SCALAR) {
                                    fail_res(out_res, V5_ERR_PTR_LEAK, in->offset, 0,
                                             "unaligned/partial stack store of pointer register (SEC-42)");
                                    goto cleanup_pass5_fail;
                                }
                                int32_t s_lo = in->disp / 8;
                                int32_t s_hi = (int32_t)(((int64_t)in->disp + (int64_t)in->width - 1) / 8);
                                if (s_hi >= n_slots) s_hi = n_slots - 1;
                                for (int32_t s = s_lo; s <= s_hi; s++) {
                                    slots[s] = make_scalar_cap();
                                }
                            }
                        } else if (in->op == V5_OP_LOAD && in->dst >= 0 && in->dst < 16) {
                            if (in->width == 8 && (in->disp % 8) == 0 && slot_i < n_slots &&
                                slots[slot_i].kind != TAG_UNKNOWN) {
                                regs[in->dst] = slots[slot_i];
                            } else {
                                /* SEC-42: Sub-8B or misaligned load from a pointer-holding stack slot */
                                int32_t s_lo = in->disp / 8;
                                int32_t s_hi = (int32_t)(((int64_t)in->disp + (int64_t)in->width - 1) / 8);
                                if (s_hi >= n_slots) s_hi = n_slots - 1;
                                for (int32_t s = s_lo; s <= s_hi; s++) {
                                    if (slots[s].kind != TAG_SCALAR) {
                                        fail_res(out_res, V5_ERR_PTR_LEAK, in->offset, 0,
                                                 "partial/misaligned load from pointer stack slot (SEC-42)");
                                        goto cleanup_pass5_fail;
                                    }
                                }
                                assign_scalar_reg(&regs[in->dst], in);
                            }
                        } else {
                            /* SEC-42: Non-LOAD memory read from stack slot must read scalar-only slots */
                            int32_t s_lo = in->disp / 8;
                            int32_t s_hi = (int32_t)(((int64_t)in->disp + (int64_t)in->width - 1) / 8);
                            if (s_hi >= n_slots) s_hi = n_slots - 1;
                            for (int32_t s = s_lo; s <= s_hi; s++) {
                                if (slots[s].kind != TAG_SCALAR) {
                                    fail_res(out_res, V5_ERR_PTR_LEAK, in->offset, 0,
                                             "ALU/SSE read from pointer-holding stack slot (SEC-42)");
                                    goto cleanup_pass5_fail;
                                }
                            }
                            if (insn_writes_gpr_dst(in)) {
                                assign_scalar_reg(&regs[in->dst], in);
                            }
                        }
                        continue;
                    } else if (bcap.kind == TAG_ENV) {
                        if (in->idx >= 0 || in->disp < 0 ||
                            (int64_t)in->disp + (int64_t)in->width > (int64_t)sizeof(SolV5CapEnv)) {
                            fail_res(out_res, V5_ERR_CAP_OOB, in->offset, 0,
                                     "SolV5CapEnv access out of bounds");
                            goto cleanup_pass5_fail;
                        }
                        if (in->is_store) {
                            if (!is_env_store_allowed(in->disp, in->width)) {
                                fail_res(out_res, V5_ERR_RO_VIOLATION, in->offset, 0,
                                         "write to immutable SolV5CapEnv capability descriptor");
                                goto cleanup_pass5_fail;
                            }
                            if (in->op == V5_OP_STORE && in->src >= 0 && in->src < 16 &&
                                regs[in->src].kind != TAG_SCALAR) {
                                fail_res(out_res, V5_ERR_PTR_LEAK, in->offset, 0,
                                         "store of host pointer register into SolV5CapEnv (SEC-42)");
                                goto cleanup_pass5_fail;
                            }
                        } else {
                            /* SEC-42: Detect any read overlapping host pointer fields in slices[] or dicts[] */
                            int64_t r_lo = (int64_t)in->disp;
                            int64_t r_hi = r_lo + (int64_t)in->width;
                            bool overlaps_ptr = false;
                            if (r_hi > 160 && r_lo < 672) {
                                int64_t s_start = (r_lo > 160 ? r_lo - 160 : 0) / 32;
                                int64_t s_end   = ((r_hi - 1) - 160) / 32;
                                for (int64_t s = s_start; s <= s_end; s++) {
                                    int64_t p_lo = 160 + s * 32;
                                    int64_t p_hi = p_lo + 8;
                                    if (r_lo < p_hi && r_hi > p_lo) overlaps_ptr = true;
                                }
                            }
                            if (r_hi > 672 && r_lo < (int64_t)sizeof(SolV5CapEnv)) {
                                int64_t dsz = (int64_t)sizeof(SolV5Dict);
                                int64_t d_start = (r_lo > 672 ? r_lo - 672 : 0) / dsz;
                                int64_t d_end   = ((r_hi - 1) - 672) / dsz;
                                for (int64_t d = d_start; d <= d_end; d++) {
                                    int64_t p_lo = 672 + d * dsz;
                                    int64_t p_hi = p_lo + 16; /* entries (+0..7) and slots (+8..15) */
                                    if (r_lo < p_hi && r_hi > p_lo) overlaps_ptr = true;
                                }
                            }
                            bool valid_ptr_load = false;
                            if (in->op == V5_OP_LOAD && in->dst >= 0 && in->dst < 16) {
                                assign_scalar_reg(&regs[in->dst], in);
                                /* Capability pointers & length/cap/mask provenance require strictly 64-bit loads */
                                if (in->width == 8) {
                                    if (in->disp >= 160 && in->disp < 672) {
                                        int32_t srel = in->disp - 160;
                                        uint8_t sid  = (uint8_t)(srel / 32);
                                        int32_t foff = srel % 32;
                                        if (sid < contract->n_slices && sid < V5_MAX_SLICES) {
                                            if (foff == 0) {
                                                regs[in->dst].kind = TAG_SLICE;
                                                regs[in->dst].cap_id = sid;
                                                regs[in->dst].is_ro = contract->slice_is_ro[sid];
                                                valid_ptr_load = true;
                                            } else if (foff == 8) {
                                                regs[in->dst].env_val_kind = ENV_VAL_SLICE_LEN;
                                                regs[in->dst].env_val_id = sid;
                                            }
                                        }
                                    } else if (in->disp >= 672 &&
                                               in->disp < (int32_t)sizeof(SolV5CapEnv)) {
                                        int32_t dsz  = (int32_t)sizeof(SolV5Dict);
                                        int32_t drel = in->disp - 672;
                                        uint8_t did  = (uint8_t)(drel / dsz);
                                        int32_t foff = drel % dsz;
                                        if (did < contract->n_dicts && did < V5_MAX_DICTS) {
                                            if (foff == 0) {
                                                regs[in->dst].kind = TAG_DICT_ENTRIES;
                                                regs[in->dst].cap_id = did;
                                                valid_ptr_load = true;
                                            } else if (foff == 8) {
                                                regs[in->dst].kind = TAG_DICT_SLOTS;
                                                regs[in->dst].cap_id = did;
                                                valid_ptr_load = true;
                                            } else if (foff == 32) {
                                                regs[in->dst].env_val_kind = ENV_VAL_DICT_ENTRY_CAP;
                                                regs[in->dst].env_val_id = did;
                                            } else if (foff == 40) {
                                                regs[in->dst].env_val_kind = ENV_VAL_DICT_SLOT_MASK;
                                                regs[in->dst].env_val_id = did;
                                            }
                                        }
                                    }
                                }
                            } else if (insn_writes_gpr_dst(in)) {
                                assign_scalar_reg(&regs[in->dst], in);
                            }
                            if (overlaps_ptr && !valid_ptr_load) {
                                fail_res(out_res, V5_ERR_PTR_LEAK, in->offset, 0,
                                         "sub-64b or non-contract read of host pointer field in SolV5CapEnv (SEC-42)");
                                goto cleanup_pass5_fail;
                            }
                        }
                        continue;
                    } else if (bcap.kind == TAG_SLICE) {
                        uint8_t sid = bcap.cap_id;
                        if (sid >= contract->n_slices || sid >= V5_MAX_SLICES) {
                            fail_res(out_res, V5_ERR_CAP_OOB, in->offset, 0,
                                     "slice capability ID out of contract range");
                            goto cleanup_pass5_fail;
                        }
                        if (in->is_store && bcap.is_ro) {
                            fail_res(out_res, V5_ERR_RO_VIOLATION, in->offset, 0,
                                     "store to read-only capability slice");
                            goto cleanup_pass5_fail;
                        }
                        if (in->is_store && in->op == V5_OP_STORE &&
                            in->src >= 0 && in->src < 16 && regs[in->src].kind != TAG_SCALAR) {
                            fail_res(out_res, V5_ERR_PTR_LEAK, in->offset, 0,
                                     "store of host pointer register into capability slice (SEC-42)");
                            goto cleanup_pass5_fail;
                        }
                        uint8_t elem_sz = contract->slice_elem_size[sid];
                        int64_t cap_bytes = contract->slice_cap_bytes[sid];
                        bool geom_ok = (elem_sz > 0 && cap_bytes > 0 &&
                                        in->idx >= 0 && in->disp == 0 &&
                                        in->scale == elem_sz && in->width == elem_sz);
                        bool bound_ok = false;
                        if (geom_ok) {
                            const RegCap *icap = &regs[in->idx];
                            if (icap->bound_kind == BOUND_SLICE_LEN && icap->bound_id == sid) {
                                bound_ok = true;
                            } else if (icap->bound_kind == BOUND_IMM_MASK) {
                                uint64_t cap_elems = (uint64_t)cap_bytes / (uint64_t)elem_sz;
                                if (icap->bound_max_idx < cap_elems) {
                                    bound_ok = true;
                                }
                            }
                        }
                        if (!geom_ok || !bound_ok) {
                            fail_res(out_res, V5_ERR_CAP_OOB, in->offset, 0,
                                     "slice access lacks matching slice-provenance bounds check");
                            goto cleanup_pass5_fail;
                        }
                        if (!in->is_store && insn_writes_gpr_dst(in)) {
                            assign_scalar_reg(&regs[in->dst], in);
                        }
                        continue;
                    } else if (bcap.kind == TAG_DICT_SLOTS) {
                        uint8_t did = bcap.cap_id;
                        if (in->is_store && in->op == V5_OP_STORE &&
                            in->src >= 0 && in->src < 16 && regs[in->src].kind != TAG_SCALAR) {
                            fail_res(out_res, V5_ERR_PTR_LEAK, in->offset, 0,
                                     "store of host pointer register into dict slots (SEC-42)");
                            goto cleanup_pass5_fail;
                        }
                        bool idx_ok = (did < contract->n_dicts && did < V5_MAX_DICTS &&
                                       in->idx >= 0 &&
                                       regs[in->idx].bound_kind == BOUND_DICT_SLOT &&
                                       regs[in->idx].bound_id == did &&
                                       in->scale == 4 && in->disp == 0 && in->width == 4);
                        if (!idx_ok) {
                            fail_res(out_res, V5_ERR_CAP_OOB, in->offset, 0,
                                     "dict slots access requires matching slot_mask bound * 4");
                            goto cleanup_pass5_fail;
                        }
                        if (!in->is_store && insn_writes_gpr_dst(in)) {
                            assign_scalar_reg(&regs[in->dst], in);
                        }
                        continue;
                    } else if (bcap.kind == TAG_DICT_ENTRIES) {
                        uint8_t did = bcap.cap_id;
                        if (in->is_store && in->op == V5_OP_STORE &&
                            in->src >= 0 && in->src < 16 && regs[in->src].kind != TAG_SCALAR) {
                            fail_res(out_res, V5_ERR_PTR_LEAK, in->offset, 0,
                                     "store of host pointer register into dict entries (SEC-42)");
                            goto cleanup_pass5_fail;
                        }
                        bool field_ok = ((in->disp == 0 && in->width == 8) ||
                                         (in->disp == 8 && in->width == 8) ||
                                         (in->disp == 16 && in->width == 1));
                        bool idx_ok = (did < contract->n_dicts && did < V5_MAX_DICTS &&
                                       in->idx >= 0 &&
                                       regs[in->idx].bound_kind == BOUND_DICT_ENTRY_X3 &&
                                       regs[in->idx].bound_id == did &&
                                       in->scale == 8 && field_ok);
                        if (!idx_ok) {
                            fail_res(out_res, V5_ERR_CAP_OOB, in->offset, 0,
                                     "dict entries access requires matching entry_cap*3 bound");
                            goto cleanup_pass5_fail;
                        }
                        if (!in->is_store && insn_writes_gpr_dst(in)) {
                            assign_scalar_reg(&regs[in->dst], in);
                        }
                        continue;
                    } else {
                        fail_res(out_res, V5_ERR_UNVERIFIED_BASE, in->offset, 0,
                                 "memory dereference of non-capability scalar/unknown base");
                        goto cleanup_pass5_fail;
                    }
                }

                /* ---- Non-memory transfer functions & CFG edge propagation ---- */
                if (in->op == V5_OP_JMP) {
                    int32_t tgt_i = off_to_idx[in->target_off];
                    int32_t tgt_b = insn_to_bb[tgt_i];
                    if (tgt_b >= 0) {
                        RegCap *dst_st = &bb_in[(size_t)tgt_b * state_stride];
                        bool changed = false;
                        if (!bb_visited[tgt_b]) {
                            memcpy(dst_st, cur_state, state_stride * sizeof(RegCap));
                            bb_visited[tgt_b] = 1u;
                            changed = true;
                        } else {
                            for (size_t s = 0; s < state_stride; s++) {
                                if (regcap_join(&dst_st[s], &cur_state[s])) changed = true;
                            }
                        }
                        if (changed && !bb_in_wl[tgt_b]) {
                            worklist[wl_tail] = tgt_b;
                            wl_tail = (wl_tail + 1) % n_bb;
                            wl_count++;
                            bb_in_wl[tgt_b] = 1u;
                        }
                    }
                    block_terminated = true;
                    break;
                } else if (in->op == V5_OP_RET) {
                    /* SEC-42: Host ASLR non-disclosure — return register rax must be TAG_SCALAR */
                    if (regs[0].kind != TAG_SCALAR) {
                        fail_res(out_res, V5_ERR_PTR_LEAK, in->offset, 0,
                                 "non-scalar host pointer returned in rax at RET (SEC-42)");
                        goto cleanup_pass5_fail;
                    }
                    block_terminated = true;
                    break;
                } else if (in->op == V5_OP_JCC) {
                    /* 1. Propagate taken edge with current unrefined state */
                    int32_t tgt_i = off_to_idx[in->target_off];
                    /* U1-P3-3: Verify fuel-exhaustion Jcc target is a verified SOL_V5_TRAP_FUEL_EXHAUSTED
                     * trap-exit block that exits cleanly through epilogue entry without looping back. */
                    if (fuel_trap_jcc[i]) {
                        uint16_t f_env_mask = 0;
                        for (int r = 0; r < 16; r++) {
                            if (regs[r].kind == TAG_ENV) f_env_mask |= (uint16_t)(1u << r);
                        }
                        if (!is_verified_fuel_trap_exit_block(insns, n_insns, off_to_idx,
                                                              in_epilogue, epilogue_interior,
                                                              f_env_mask, tgt_i)) {
                            fail_res(out_res, V5_ERR_FUEL_MISSING, in->offset, 0,
                                     "fuel-exhaustion Jcc target is not a verified SOL_V5_TRAP_FUEL_EXHAUSTED trap-exit block (U1-P3-3)");
                            goto cleanup_pass5_fail;
                        }
                        fuel_trap_jcc[i] = 2u;
                    }
                    int32_t tgt_b = insn_to_bb[tgt_i];
                    if (tgt_b >= 0) {
                        RegCap *dst_st = &bb_in[(size_t)tgt_b * state_stride];
                        bool changed = false;
                        if (!bb_visited[tgt_b]) {
                            memcpy(dst_st, cur_state, state_stride * sizeof(RegCap));
                            bb_visited[tgt_b] = 1u;
                            changed = true;
                        } else {
                            for (size_t s = 0; s < state_stride; s++) {
                                if (regcap_join(&dst_st[s], &cur_state[s])) changed = true;
                            }
                        }
                        if (changed && !bb_in_wl[tgt_b]) {
                            worklist[wl_tail] = tgt_b;
                            wl_tail = (wl_tail + 1) % n_bb;
                            wl_count++;
                            bb_in_wl[tgt_b] = 1u;
                        }
                    }

                    /* 2. Refine fallthrough edge ONLY if CMP provenance is valid AND Jcc targets
                     *    a verified trap/exit block (fixes PoC 1D)! */
                    if (cmp_kind != CMP_NONE && cmp_reg >= 0 && cmp_reg < 16 &&
                        regs[cmp_reg].kind == TAG_SCALAR) {
                        uint16_t env_mask = 0;
                        for (int r = 0; r < 16; r++) {
                            if (regs[r].kind == TAG_ENV) env_mask |= (uint16_t)(1u << r);
                        }
                        if (is_verified_trap_exit_block(insns, n_insns, off_to_idx,
                                                        in_epilogue, epilogue_interior,
                                                        env_mask, tgt_i)) {
                            if (in->cc == 0x03u) { /* JAE/JNB: fallthrough has (uint64)reg < rhs */
                                if (cmp_kind == CMP_SLICE_LEN) {
                                    regs[cmp_reg].bound_kind = BOUND_SLICE_LEN;
                                    regs[cmp_reg].bound_id = cmp_id;
                                    regs[cmp_reg].bound_max_idx = 0;
                                } else if (cmp_kind == CMP_DICT_ENTRY_CAP) {
                                    regs[cmp_reg].bound_kind = BOUND_DICT_ENTRY;
                                    regs[cmp_reg].bound_id = cmp_id;
                                    regs[cmp_reg].bound_max_idx = 0;
                                } else if (cmp_kind == CMP_IMM && cmp_imm > 0ULL) {
                                    regs[cmp_reg].bound_kind = BOUND_IMM_MASK;
                                    regs[cmp_reg].bound_id = 0;
                                    regs[cmp_reg].bound_max_idx = cmp_imm - 1ULL;
                                }
                            } else if (in->cc == 0x07u) { /* JA: fallthrough has (uint64)reg <= imm */
                                if (cmp_kind == CMP_IMM) {
                                    regs[cmp_reg].bound_kind = BOUND_IMM_MASK;
                                    regs[cmp_reg].bound_id = 0;
                                    regs[cmp_reg].bound_max_idx = cmp_imm;
                                }
                            }
                        }
                    }
                    cmp_kind = CMP_NONE;

                    if (i + 1 < n_insns) {
                        int32_t fall_b = insn_to_bb[i + 1];
                        if (fall_b >= 0) {
                            RegCap *dst_st = &bb_in[(size_t)fall_b * state_stride];
                            bool changed = false;
                            if (!bb_visited[fall_b]) {
                                memcpy(dst_st, cur_state, state_stride * sizeof(RegCap));
                                bb_visited[fall_b] = 1u;
                                changed = true;
                            } else {
                                for (size_t s = 0; s < state_stride; s++) {
                                    if (regcap_join(&dst_st[s], &cur_state[s])) changed = true;
                                }
                            }
                            if (changed && !bb_in_wl[fall_b]) {
                                worklist[wl_tail] = fall_b;
                                wl_tail = (wl_tail + 1) % n_bb;
                                wl_count++;
                                bb_in_wl[fall_b] = 1u;
                            }
                        }
                    }
                    block_terminated = true;
                    break;
                } else if (in->op == V5_OP_CMP) {
                    cmp_kind = CMP_NONE;
                    if ((in->dst >= 0 && in->dst < 16 && regs[in->dst].kind != TAG_SCALAR) ||
                        (in->src >= 0 && in->src < 16 && regs[in->src].kind != TAG_SCALAR)) {
                        fail_res(out_res, V5_ERR_PTR_LEAK, in->offset, 0,
                                 "CMP on host pointer register leaks address bits (SEC-42)");
                        goto cleanup_pass5_fail;
                    }
                    if (in->width == 8 && in->dst >= 0 && in->dst < 16 &&
                        in->src >= 0 && in->src < 16 && in->dst != in->src &&
                        regs[in->dst].kind == TAG_SCALAR && regs[in->src].kind == TAG_SCALAR) {
                        if (regs[in->src].env_val_kind == ENV_VAL_SLICE_LEN) {
                            cmp_kind = CMP_SLICE_LEN;
                            cmp_reg  = in->dst;
                            cmp_id   = regs[in->src].env_val_id;
                        } else if (regs[in->src].env_val_kind == ENV_VAL_DICT_ENTRY_CAP) {
                            cmp_kind = CMP_DICT_ENTRY_CAP;
                            cmp_reg  = in->dst;
                            cmp_id   = regs[in->src].env_val_id;
                        }
                    }
                } else if (in->op == V5_OP_CMPI) {
                    cmp_kind = CMP_NONE;
                    if (in->dst >= 0 && in->dst < 16 && regs[in->dst].kind != TAG_SCALAR) {
                        fail_res(out_res, V5_ERR_PTR_LEAK, in->offset, 0,
                                 "CMPI on host pointer register leaks address bits (SEC-42)");
                        goto cleanup_pass5_fail;
                    }
                    if (in->width == 8 && in->dst >= 0 && in->dst < 16 &&
                        regs[in->dst].kind == TAG_SCALAR && in->imm >= 0) {
                        cmp_kind = CMP_IMM;
                        cmp_reg  = in->dst;
                        cmp_imm  = (uint64_t)in->imm;
                    }
                } else if (in->op == V5_OP_TEST || in->op == V5_OP_TESTI) {
                    cmp_kind = CMP_NONE;
                    if ((in->dst >= 0 && in->dst < 16 && regs[in->dst].kind != TAG_SCALAR) ||
                        (in->op == V5_OP_TEST && in->src >= 0 && in->src < 16 &&
                         regs[in->src].kind != TAG_SCALAR)) {
                        fail_res(out_res, V5_ERR_PTR_LEAK, in->offset, 0,
                                 "TEST on host pointer register leaks address bits (SEC-42)");
                        goto cleanup_pass5_fail;
                    }
                } else if (in->op == V5_OP_MOV && in->dst >= 0 && in->dst < 16 &&
                           in->src >= 0 && in->src < 16) {
                    cmp_kind = CMP_NONE;
                    if (in->width == 8) {
                        regs[in->dst] = regs[in->src];
                    } else {
                        if (regs[in->src].kind != TAG_SCALAR) {
                            fail_res(out_res, V5_ERR_PTR_LEAK, in->offset, 0,
                                     "partial-width MOV of host pointer register (SEC-42)");
                            goto cleanup_pass5_fail;
                        }
                        assign_scalar_reg(&regs[in->dst], in);
                    }
                } else if (in->op == V5_OP_CMOV && in->dst >= 0 && in->dst < 16) {
                    cmp_kind = CMP_NONE;
                    if (in->width == 8 && in->src >= 0 && in->src < 16) {
                        regcap_join(&regs[in->dst], &regs[in->src]);
                    } else {
                        if (in->src >= 0 && in->src < 16 && regs[in->src].kind != TAG_SCALAR) {
                            fail_res(out_res, V5_ERR_PTR_LEAK, in->offset, 0,
                                     "partial-width CMOV of host pointer register (SEC-42)");
                            goto cleanup_pass5_fail;
                        }
                        RegCap sc = make_scalar_cap();
                        regcap_join(&regs[in->dst], &sc);
                    }
                } else if (in->op == V5_OP_XOR && in->dst >= 0 && in->dst < 16 &&
                           in->src == in->dst) {
                    /* Standard zeroing idiom `xor r, r` produces constant 0 (zero bit leak) */
                    cmp_kind = CMP_NONE;
                    assign_scalar_reg(&regs[in->dst], in);
                } else if (in->op == V5_OP_AND && in->dst >= 0 && in->dst < 16) {
                    cmp_kind = CMP_NONE;
                    RegCap rdst = regs[in->dst];
                    RegCap rsrc = (in->src >= 0 && in->src < 16) ? regs[in->src] : make_scalar_cap();
                    if (rdst.kind != TAG_SCALAR || rsrc.kind != TAG_SCALAR) {
                        fail_res(out_res, V5_ERR_PTR_LEAK, in->offset, 0,
                                 "bitwise AND on host pointer register (SEC-42)");
                        goto cleanup_pass5_fail;
                    }
                    RegCap res = make_scalar_cap();
                    /* Grant dict-slot bound ONLY when ANDing 64-bit value with proven slot_mask */
                    if (in->width == 8) {
                        if (rsrc.kind == TAG_SCALAR &&
                            rsrc.env_val_kind == ENV_VAL_DICT_SLOT_MASK) {
                            res.bound_kind = BOUND_DICT_SLOT;
                            res.bound_id = rsrc.env_val_id;
                        } else if (rdst.kind == TAG_SCALAR &&
                                   rdst.env_val_kind == ENV_VAL_DICT_SLOT_MASK) {
                            res.bound_kind = BOUND_DICT_SLOT;
                            res.bound_id = rdst.env_val_id;
                        }
                    }
                    regs[in->dst] = res;
                } else if (in->op == V5_OP_ANDI && in->dst >= 0 && in->dst < 16) {
                    cmp_kind = CMP_NONE;
                    if (regs[in->dst].kind != TAG_SCALAR) {
                        fail_res(out_res, V5_ERR_PTR_LEAK, in->offset, 0,
                                 "ANDI on host pointer register (SEC-42)");
                        goto cleanup_pass5_fail;
                    }
                    RegCap res = make_scalar_cap();
                    if (in->imm >= 0) {
                        /* Record exact upper bound; validated against slice cap/elem_size at access */
                        res.bound_kind = BOUND_IMM_MASK;
                        res.bound_max_idx = (uint64_t)in->imm;
                    }
                    regs[in->dst] = res;
                } else if (in->op == V5_OP_LEA && in->dst >= 0 && in->dst < 16) {
                    cmp_kind = CMP_NONE;
                    if ((in->src >= 0 && in->src < 16 && regs[in->src].kind != TAG_SCALAR) ||
                        (in->idx >= 0 && in->idx < 16 && regs[in->idx].kind != TAG_SCALAR)) {
                        fail_res(out_res, V5_ERR_PTR_LEAK, in->offset, 0,
                                 "LEA over host pointer register coerces pointer to scalar (SEC-42)");
                        goto cleanup_pass5_fail;
                    }
                    RegCap res = make_scalar_cap();
                    /* Preserve dict-entry bound ONLY on exact 64-bit `lea r, [e + e*2]` */
                    if (in->width == 8 && in->src >= 0 && in->src < 16 &&
                        in->idx == in->src && in->scale == 2 && in->disp == 0 &&
                        regs[in->src].kind == TAG_SCALAR &&
                        regs[in->src].bound_kind == BOUND_DICT_ENTRY) {
                        res.bound_kind = BOUND_DICT_ENTRY_X3;
                        res.bound_id = regs[in->src].bound_id;
                    }
                    regs[in->dst] = res;
                } else if (in->op == V5_OP_CQO) {
                    cmp_kind = CMP_NONE;
                    if (regs[0].kind != TAG_SCALAR) {
                        fail_res(out_res, V5_ERR_PTR_LEAK, in->offset, 0,
                                 "CQO sign-extension of host pointer register (SEC-42)");
                        goto cleanup_pass5_fail;
                    }
                    regs[2] = make_scalar_cap();
                } else if (in->op == V5_OP_IDIV) {
                    cmp_kind = CMP_NONE;
                    regs[0] = make_scalar_cap();
                    regs[2] = make_scalar_cap();
                } else if (in->op == V5_OP_MOVQ_XMM_GPR || in->op == V5_OP_CVTSI2SD) {
                    cmp_kind = CMP_NONE;
                    if (in->src >= 0 && in->src < 16 && regs[in->src].kind != TAG_SCALAR) {
                        fail_res(out_res, V5_ERR_PTR_LEAK, in->offset, 0,
                                 "GPR-to-XMM transfer of host pointer register (SEC-42)");
                        goto cleanup_pass5_fail;
                    }
                } else if (insn_writes_gpr_dst(in)) {
                    cmp_kind = CMP_NONE;
                    /* SEC-42: Forbid ALU/shift/extend coercion of pointer registers into scalars */
                    bool reads_dst = (in->op != V5_OP_MOVI && in->op != V5_OP_SETCC &&
                                      in->op != V5_OP_MOVZX && in->op != V5_OP_MOVSX &&
                                      in->op != V5_OP_CVTTSD2SI && in->op != V5_OP_MOVQ_GPR_XMM);
                    bool reads_src = (in->op != V5_OP_MOVI && in->op != V5_OP_SETCC &&
                                      in->op != V5_OP_CVTTSD2SI && in->op != V5_OP_MOVQ_GPR_XMM &&
                                      in->src >= 0 && in->src < 16);
                    if ((reads_dst && regs[in->dst].kind != TAG_SCALAR) ||
                        (reads_src && regs[in->src].kind != TAG_SCALAR)) {
                        fail_res(out_res, V5_ERR_PTR_LEAK, in->offset, 0,
                                 "ALU/extend instruction coerces host pointer into scalar (SEC-42)");
                        goto cleanup_pass5_fail;
                    }
                    assign_scalar_reg(&regs[in->dst], in);
                } else {
                    cmp_kind = CMP_NONE;
                }
            }

            if (!block_terminated && bb_end[b] < n_insns) {
                int32_t fall_b = insn_to_bb[bb_end[b]];
                if (fall_b >= 0) {
                    RegCap *dst_st = &bb_in[(size_t)fall_b * state_stride];
                    bool changed = false;
                    if (!bb_visited[fall_b]) {
                        memcpy(dst_st, cur_state, state_stride * sizeof(RegCap));
                        bb_visited[fall_b] = 1u;
                        changed = true;
                    } else {
                        for (size_t s = 0; s < state_stride; s++) {
                            if (regcap_join(&dst_st[s], &cur_state[s])) changed = true;
                        }
                    }
                    if (changed && !bb_in_wl[fall_b]) {
                        worklist[wl_tail] = fall_b;
                        wl_tail = (wl_tail + 1) % n_bb;
                        wl_count++;
                        bb_in_wl[fall_b] = 1u;
                    }
                }
            }
        }
    }

    if (contract->require_fuel_on_backedges) {
        for (int32_t i = pro_idx; i < n_insns; i++) {
            if (fuel_trap_jcc[i] == 1u) {
                int32_t tgt_i = off_to_idx[insns[i].target_off];
                if (!is_verified_fuel_trap_exit_block(insns, n_insns, off_to_idx,
                                                      in_epilogue, epilogue_interior,
                                                      0xFFFFu, tgt_i)) {
                    fail_res(out_res, V5_ERR_FUEL_MISSING, insns[i].offset, 0,
                             "unreachable fuel-exhaustion Jcc target fails trap-exit verification (U1-P3-3)");
                    goto cleanup_pass5_fail;
                }
            }
        }
    }

    free(worklist); free(bb_in_wl); free(bb_visited); free(cur_state); free(bb_in);
    free(bb_end); free(bb_start); free(insn_to_bb);
    free(fuel_guarded_dec); free(fuel_trap_jcc); free(epilogue_interior); free(in_epilogue);

    out_res->accepted = 1;
    out_res->err = V5_DEC_OK;
    snprintf(out_res->err_name, sizeof(out_res->err_name), "V5_DEC_OK");
    snprintf(out_res->diag, sizeof(out_res->diag),
             "ADMITTED_V5(%d insns, %d backedges, %d fuel_guards, %d mem, %d sse2, frame=%dB)",
             out_res->n_insns, out_res->n_backedges, out_res->n_fuel_checks,
             out_res->n_mem_ops, out_res->n_sse2_ops, out_res->stack_frame_bytes);
    out_res->verify_us = v5_now_us() - t0;

    free(insns); free(is_start); free(is_tgt); free(off_to_idx);
    return 1;

cleanup_pass5_fail:
    free(worklist); free(bb_in_wl); free(bb_visited); free(cur_state); free(bb_in);
    free(bb_end); free(bb_start); free(insn_to_bb);
cleanup_pass3_fail:
    free(fuel_guarded_dec); free(fuel_trap_jcc); free(epilogue_interior); free(in_epilogue);
cleanup_fail:
    out_res->verify_us = v5_now_us() - t0;
    free(insns); free(is_start); free(is_tgt); free(off_to_idx);
    return 0;
}
