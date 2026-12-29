/* stella_v5_verifier.h — Reentrant Zero-Static-State Stella v5 x86-64 Verifier & ABI
 * Author: Marceline Henseler | Campaign: v-SOL-STELLA-V5-UNIFIED (Track U1 / Horizon H1)
 *
 * Strictly pure ISO C99, ZERO static mutable storage, thread-safe across arbitrary
 * concurrent pthreads workers. Enforces canonical-only REX prefixes, counted-loop
 * fuel-decrement backedges, flat capability-arena indexed loads/stores, and scalar
 * SSE2 f64 isolation.
 */
#ifndef STELLA_V5_VERIFIER_H
#define STELLA_V5_VERIFIER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define V5_MAX_CODE_BYTES   65536u
#define V5_MAX_INSNS        8192u
#define V5_MAX_BB           1024u
#define V5_MAX_INSN_LEN     15u
#define V5_MAX_STACK_FRAME  16384
#define V5_MAX_SLICES       16
#define V5_MAX_DICTS        8
#define V5_MAX_SCALARS      16
#define V5_FUEL_REG         15  /* r15 dedicated loop-fuel counter register */

/* ---- Unified Zero-GCC Capability-Arena Execution ABI ---- */
typedef enum {
    SOL_V5_OK                         = 0,
    SOL_V5_INT64_OVERFLOW             = 1,
    SOL_V5_TRAP_ZERO_DIVISION         = 2,
    SOL_V5_TRAP_INDEX_ERROR           = 3,
    SOL_V5_TRAP_KEY_ERROR             = 4,
    SOL_V5_TRAP_VALUE_ERROR           = 5,
    SOL_V5_RESOURCE_ARENA_FULL        = 6,
    SOL_V5_TRAP_ABORT_AFTER_EFFECT    = 7,
    SOL_V5_OVERFLOW_FLOAT_INT         = 8,
    SOL_V5_TRAP_FUEL_EXHAUSTED        = 9
} SolV5Status;

typedef struct {
    void    *data;      /* +0  */
    int64_t  len;       /* +8  */
    int64_t  cap;       /* +16 */
    uint64_t flags;     /* +24: bit0 = is_ro, bits 8..15 = elem_size (1 or 8) */
} SolV5Slice;           /* 32 bytes */

typedef struct {
    int64_t  key;       /* +0  */
    int64_t  val;       /* +8  */
    uint8_t  alive;     /* +16 */
    uint8_t  _pad[7];   /* +17..23 */
} SolV5DictEntry;       /* 24 bytes (matches SolPyDictEntryI64) */

typedef struct {
    SolV5DictEntry *entries;    /* +0  */
    int32_t        *slots;      /* +8  */
    int64_t         entry_len;  /* +16 */
    int64_t         live_count; /* +24 */
    int64_t         entry_cap;  /* +32 */
    uint64_t        slot_mask;  /* +40 */
    int64_t         slot_cap;   /* +48: allocated int32_t slot count (SEC-37) */
} SolV5Dict;                    /* 56 bytes */

typedef struct {
    int64_t    status;                     /* +0   */
    int64_t    ret_bits;                   /* +8   */
    uint64_t   committed_effects;          /* +16  */
    uint64_t   fuel_remaining;             /* +24  */
    int64_t    scalars[V5_MAX_SCALARS];    /* +32  (128 B) */
    SolV5Slice slices[V5_MAX_SLICES];      /* +160 (512 B) */
    SolV5Dict  dicts[V5_MAX_DICTS];        /* +672 (448 B) */
} SolV5CapEnv;                             /* 1120 bytes total */

/* ---- Decoder & Verifier Error Codes ---- */
typedef enum {
    V5_DEC_OK = 0,
    V5_ERR_EMPTY = 1,
    V5_ERR_TOO_LARGE = 2,
    V5_ERR_TRUNCATED = 3,
    V5_ERR_INSN_TOO_LONG = 4,
    V5_ERR_BANNED_PREFIX = 5,
    V5_ERR_NONCANONICAL_REX = 6,
    V5_ERR_BANNED_OPCODE = 7,
    V5_ERR_SYSCALL_OR_INT = 8,
    V5_ERR_INDIRECT_CF = 9,
    V5_ERR_RIP_RELATIVE = 10,
    V5_ERR_HIGH_BYTE_REG = 11,
    V5_ERR_CALLEE_SAVED_CLOBBER = 12,
    V5_ERR_CFI_OOB_TARGET = 13,
    V5_ERR_CFI_MID_INSN = 14,
    V5_ERR_FALLTHROUGH_EOF = 15,
    V5_ERR_TOO_MANY_INSNS = 16,
    V5_ERR_UNSUPPORTED_SIB = 17,
    V5_ERR_FUEL_MISSING = 18,
    V5_ERR_FUEL_IDIOM_SPLIT = 19,
    V5_ERR_FUEL_CLOBBER = 20,
    V5_ERR_STACK_IMBALANCE = 21,
    V5_ERR_STACK_OOB = 22,
    V5_ERR_CAP_OOB = 23,
    V5_ERR_RO_VIOLATION = 24,
    V5_ERR_UNVERIFIED_BASE = 25,
    V5_ERR_OOM = 26,
    V5_ERR_PTR_LEAK = 27
} StellaV5Error;

/* ---- Decoded Instruction Categories ---- */
typedef enum {
    V5_OP_NOP = 0,
    V5_OP_MOV,
    V5_OP_MOVI,
    V5_OP_MOVZX,
    V5_OP_MOVSX,
    V5_OP_ADD,
    V5_OP_ADDI,
    V5_OP_SUB,
    V5_OP_SUBI,
    V5_OP_INC,
    V5_OP_DEC,
    V5_OP_IMUL,
    V5_OP_IMULI,
    V5_OP_NEG,
    V5_OP_NOT,
    V5_OP_CQO,
    V5_OP_IDIV,
    V5_OP_SHL,
    V5_OP_SHR,
    V5_OP_SAR,
    V5_OP_AND,
    V5_OP_ANDI,
    V5_OP_OR,
    V5_OP_ORI,
    V5_OP_XOR,
    V5_OP_XORI,
    V5_OP_LEA,
    V5_OP_CMP,
    V5_OP_CMPI,
    V5_OP_TEST,
    V5_OP_TESTI,
    V5_OP_CMOV,
    V5_OP_SETCC,
    V5_OP_LOAD,
    V5_OP_STORE,
    V5_OP_PUSH,
    V5_OP_POP,
    V5_OP_JMP,
    V5_OP_JCC,
    V5_OP_RET,
    /* Scalar SSE2 f64 subset */
    V5_OP_MOVSD_LOAD,
    V5_OP_MOVSD_STORE,
    V5_OP_MOVSD_REG,
    V5_OP_ADDSD,
    V5_OP_SUBSD,
    V5_OP_MULSD,
    V5_OP_DIVSD,
    V5_OP_SQRTSD,
    V5_OP_UCOMISD,
    V5_OP_CVTSI2SD,
    V5_OP_CVTTSD2SI,
    V5_OP_XORPD,
    V5_OP_MOVQ_XMM_GPR,
    V5_OP_MOVQ_GPR_XMM
} StellaV5Op;

typedef struct {
    uint32_t offset;
    uint8_t  len;
    uint8_t  op;
    uint8_t  width;       /* operand byte width (1, 2, 4, 8) */
    uint8_t  has_mem;     /* 1 if memory operand */
    uint8_t  is_store;    /* 1 if memory write */
    uint8_t  has_sib;
    uint8_t  scale;       /* 1, 2, 4, 8 */
    uint8_t  cc;          /* condition code nibble 0..15 */
    int8_t   dst;         /* GPR 0..15 or XMM 0..15, -1 if none */
    int8_t   src;         /* GPR/XMM or mem base, -1 if none */
    int8_t   idx;         /* SIB index GPR, -1 if none */
    int8_t   mem_base_reg;/* Explicit memory-operand base GPR 0..15 when has_mem==1, else -1 */
    uint8_t  rex;         /* raw REX byte or 0 */
    uint8_t  _pad[3];     /* explicit alignment padding before int32_t disp */
    int32_t  disp;        /* memory displacement */
    int32_t  target_off;  /* branch target offset or -1 */
    int32_t  _pad2;       /* explicit alignment padding before int64_t imm */
    int64_t  imm;         /* immediate value */
} StellaV5Insn;

typedef struct {
    uint8_t  slice_is_ro[V5_MAX_SLICES];
    uint8_t  slice_elem_size[V5_MAX_SLICES];
    int64_t  slice_cap_bytes[V5_MAX_SLICES];
    uint64_t dict_slot_cap[V5_MAX_DICTS]; /* SEC-37: minimum int32_t slot capacity per dict */
    uint32_t n_slices;
    uint32_t n_dicts;
    uint8_t  require_fuel_on_backedges;
    uint8_t  allow_callee_saved_prologue;
    uint8_t  decode_only_mode;   /* 1 for ISA oracle unit testing (skips semantic SFI pass) */
} StellaV5Contract;

typedef struct {
    int32_t  accepted;
    int32_t  err;
    uint32_t err_offset;
    uint8_t  err_byte;
    uint8_t  _pad[3];
    int32_t  n_insns;
    int32_t  n_backedges;
    int32_t  n_fuel_checks;
    int32_t  n_mem_ops;
    int32_t  n_sse2_ops;
    int32_t  stack_frame_bytes;
    uint16_t pushed_callee_mask;
    uint16_t clobbered_gpr_mask;
    uint64_t cfg_topology_hash;
    double   verify_us;
    char     err_name[48];
    char     diag[192];
} StellaV5VerifyResult;

/* Reentrant API: zero static mutable state, safe across arbitrary concurrent threads. */
const char *stella_v5_error_name(int32_t err);
const char *stella_v5_op_name(uint8_t op);

/* Decode + verify full program. If out_insns != NULL, copies decoded instructions up to max_out. */
int32_t stella_v5_verify_reentrant(
    const uint8_t         *code,
    size_t                 code_len,
    const StellaV5Contract *contract,
    StellaV5VerifyResult  *out_res,
    StellaV5Insn          *out_insns,
    int32_t                max_out_insns
);

/* Convenience helper returning default strict Horizon-H1 contract */
void stella_v5_default_contract(StellaV5Contract *ct);

#ifdef __cplusplus
}
#endif

#endif /* STELLA_V5_VERIFIER_H */
