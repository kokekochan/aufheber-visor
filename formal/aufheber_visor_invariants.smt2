; AUFHEBER-VISOR v4.1.0 Formal Verification Certificate (QF_BV)
; Verify on bare-metal host with: z3 formal/aufheber_visor_invariants.smt2
; Expected output: thirteen consecutive 'unsat' verdicts (zero counterexamples across all bitvectors).
(set-logic QF_BV)

; --- Proof 1: Unimodular Bridge Bijectivity (tau_ba(tau_ab(c0, c1)) == (c0, c1) mod 2^64) ---
(push)
(declare-const c0 (_ BitVec 64))
(declare-const c1 (_ BitVec 64))
(define-fun u0 () (_ BitVec 64) (bvadd c0 c1))
(define-fun u1 () (_ BitVec 64) (bvadd c0 (bvshl c1 (_ bv1 64))))
(define-fun rc0 () (_ BitVec 64) (bvsub (bvshl u0 (_ bv1 64)) u1))
(define-fun rc1 () (_ BitVec 64) (bvsub u1 u0))
(assert (or (distinct rc0 c0) (distinct rc1 c1)))
(check-sat)
(pop)

; --- Proof 2: DAD State Commutation (Step_B(tau_ab(c0,c1), d) == tau_ab(Step_A(c0,c1,d))) ---
(push)
(declare-const c0 (_ BitVec 64))
(declare-const c1 (_ BitVec 64))
(declare-const d  (_ BitVec 64))
(define-fun nc0 () (_ BitVec 64) (bvadd (bvadd c0 c1) d))
(define-fun nc1 () (_ BitVec 64) (bvadd c1 d))
(define-fun rhs_u0 () (_ BitVec 64) (bvadd nc0 nc1))
(define-fun rhs_u1 () (_ BitVec 64) (bvadd nc0 (bvshl nc1 (_ bv1 64))))
(define-fun u0 () (_ BitVec 64) (bvadd c0 c1))
(define-fun u1 () (_ BitVec 64) (bvadd c0 (bvshl c1 (_ bv1 64))))
(define-fun d2 () (_ BitVec 64) (bvshl d (_ bv1 64)))
(define-fun lhs_u0 () (_ BitVec 64) (bvadd u1 d2))
(define-fun lhs_u1 () (_ BitVec 64) (bvadd (bvsub (bvadd lhs_u0 u1) u0) d))
(assert (or (distinct lhs_u0 rhs_u0) (distinct lhs_u1 rhs_u1)))
(check-sat)
(pop)

; --- Proof 3: DAD Output Invariance (y_A == y_B mod 2^64) ---
(push)
(declare-const c0 (_ BitVec 64))
(declare-const c1 (_ BitVec 64))
(declare-const d  (_ BitVec 64))
(define-fun nc0 () (_ BitVec 64) (bvadd (bvadd c0 c1) d))
(define-fun nc1 () (_ BitVec 64) (bvadd c1 d))
(define-fun y_a () (_ BitVec 64) (bvadd nc0 nc1))
(define-fun u1  () (_ BitVec 64) (bvadd c0 (bvshl c1 (_ bv1 64))))
(define-fun y_b () (_ BitVec 64) (bvadd u1 (bvshl d (_ bv1 64))))
(assert (distinct y_a y_b))
(check-sat)
(pop)

; --- Proof 4: Memory Voucher 64-bit Offset + Length Overflow Safety ---
(push)
(declare-const off (_ BitVec 32))
(declare-const nbytes (_ BitVec 32))
(declare-const payload_len (_ BitVec 32))
(define-fun off64 () (_ BitVec 64) ((_ zero_extend 32) off))
(define-fun nb64  () (_ BitVec 64) ((_ zero_extend 32) nbytes))
(define-fun len64 () (_ BitVec 64) ((_ zero_extend 32) payload_len))
(define-fun end64 () (_ BitVec 64) (bvadd off64 nb64))
(assert (bvule end64 len64))
(assert (or (bvult end64 off64) (bvugt end64 len64)))
(check-sat)
(pop)

; --- Proof 5 (v4.1, SEC-47): Tier-0 Saturating Fault Counter Transition & Trip Monotonicity ---
; Non-tautological transition proof for av_atomic_sat_inc_u32:
;   f_next = ite(f == 0xFFFFFFFF, 0xFFFFFFFF, f + 1).
; Prove: (1) f_next >= f across full BV32 (zero 2^32 wrap to 0), AND
;        (2) (f >= b_max) => (f_next >= b_max) (once tripped, fault increments can never untrip).
(push)
(declare-const faults (_ BitVec 32))
(declare-const b_max  (_ BitVec 32))
(assert (bvugt b_max (_ bv0 32)))
(define-fun faults_next () (_ BitVec 32)
  (ite (= faults #xffffffff) #xffffffff (bvadd faults (_ bv1 32))))
(define-fun tripped_prev () Bool (bvuge faults b_max))
(define-fun tripped_next () Bool (bvuge faults_next b_max))
(assert (or
  (bvult faults_next faults)
  (and tripped_prev (not tripped_next))))
(check-sat)
(pop)

; --- Proof 6: Spectre-v1 av_nospec_index Branchless Mask Soundness ---
(push)
(declare-const idx (_ BitVec 32))
(declare-const limit (_ BitVec 32))
(assert (bvugt limit (_ bv0 32)))
(define-fun mask () (_ BitVec 32) (ite (bvult idx limit) #xffffffff #x00000000))
(define-fun clamped () (_ BitVec 32) (bvand idx mask))
(assert (or
  (bvuge clamped limit)
  (and (bvult idx limit) (distinct clamped idx))
  (and (bvuge idx limit) (distinct clamped #x00000000))))
(check-sat)
(pop)

; --- Proof 7: AvVoucherHandle Offset Addition Zero Carry into Generation/Tenant Bits ---
(push)
(declare-const h (_ BitVec 64))
(declare-const delta (_ BitVec 32))
(define-fun cur_off () (_ BitVec 32) ((_ extract 31 0) h))
(define-fun max32 () (_ BitVec 32) #xffffffff)
(assert (bvule delta (bvsub max32 cur_off)))
(define-fun new_off () (_ BitVec 32) (bvadd cur_off delta))
(define-fun new_h () (_ BitVec 64) (bvor (bvand h #xffffffff00000000) ((_ zero_extend 32) new_off)))
(assert (or
  (distinct ((_ extract 63 32) new_h) ((_ extract 63 32) h))
  (bvult new_off cur_off)))
(check-sat)
(pop)

; --- Proof 8: AvCapSlot 64-bit rw_state Bitfield Non-Interference & Reader Overflow Safety ---
(push)
(declare-const s (_ BitVec 64))
(define-fun writer_bit () (_ BitVec 64) #x8000000000000000)
(define-fun epoch_mask () (_ BitVec 64) #x7fffffff00000000)
(define-fun rdr_mask   () (_ BitVec 64) #x00000000ffffffff)
(assert (= (bvand s writer_bit) #x0000000000000000))
(assert (bvult (bvand s rdr_mask) #x00000000fffffffe))
(define-fun s_next () (_ BitVec 64) (bvadd s (_ bv1 64)))
(assert (or
  (distinct (bvand s_next writer_bit) #x0000000000000000)
  (distinct (bvand s_next epoch_mask) (bvand s epoch_mask))
  (distinct (bvand s_next rdr_mask) (bvadd (bvand s rdr_mask) (_ bv1 64)))))
(check-sat)
(pop)

; --- Proof 9: Ring Pipe 64-bit Modular Wrap-Around Capacity Safety ---
(push)
(declare-const head (_ BitVec 64))
(declare-const tail (_ BitVec 64))
(declare-const nbytes (_ BitVec 64))
(define-fun cap () (_ BitVec 64) (_ bv4096 64))
(define-fun used () (_ BitVec 64) (bvsub head tail))
(assert (bvule used cap))
(assert (bvule nbytes (bvsub cap used)))
(define-fun new_head () (_ BitVec 64) (bvadd head nbytes))
(define-fun new_used () (_ BitVec 64) (bvsub new_head tail))
(assert (or (bvugt new_used cap) (bvult new_used used)))
(check-sat)
(pop)

; --- Proof 10 (v4.1): Bounded Batch-Ring Loop State Machine Quarantine Monotonicity ---
; Non-tautological 4-step unrolled loop model of av_syscall_batch (SEC-35):
;   q0 = pre-entry quarantine state; ext_q_k = async cross-thread quarantine arriving before step k;
;   trip_k = step k trips fuse locally.
;   Entry to step k checks q_in_k = q_prev OR ext_q_k; executes iff NOT q_in_k;
;   after step k: q_after_k = q_in_k OR (exec_k AND trip_k);
;   unexecuted tail slots receive AV_ERR_QUARANTINED (cqe_q_k = q_in_k).
; Prove: (1) pre-entry trip (q0) prevents ALL 4 slots from executing and marks all 4 quarantined;
;        (2) any trip/quarantine at step i in {0,1,2,3} prevents ALL j > i from executing and marks them quarantined.
(push)
(declare-const q0 Bool)
(declare-const ext0 Bool) (declare-const ext1 Bool) (declare-const ext2 Bool) (declare-const ext3 Bool)
(declare-const trip0 Bool) (declare-const trip1 Bool) (declare-const trip2 Bool) (declare-const trip3 Bool)
(define-fun q_in0 () Bool (or q0 ext0))
(define-fun ex0   () Bool (not q_in0))
(define-fun q_out0 () Bool (or q_in0 (and ex0 trip0)))
(define-fun q_in1 () Bool (or q_out0 ext1))
(define-fun ex1   () Bool (not q_in1))
(define-fun q_out1 () Bool (or q_in1 (and ex1 trip1)))
(define-fun q_in2 () Bool (or q_out1 ext2))
(define-fun ex2   () Bool (not q_in2))
(define-fun q_out2 () Bool (or q_in2 (and ex2 trip2)))
(define-fun q_in3 () Bool (or q_out2 ext3))
(define-fun ex3   () Bool (not q_in3))
(define-fun q_out3 () Bool (or q_in3 (and ex3 trip3)))
(assert (or
  (and q0 (or ex0 ex1 ex2 ex3 (not q_in0) (not q_in1) (not q_in2) (not q_in3)))
  (and q_out0 (or ex1 ex2 ex3 (not q_in1) (not q_in2) (not q_in3)))
  (and q_out1 (or ex2 ex3 (not q_in2) (not q_in3)))
  (and q_out2 (or ex3 (not q_in3)))))
(check-sat)
(pop)

; --- Proof 11 (v4, SEC-28): Batched Capability Execution Cumulative Fuel Bound & Zero Overflow ---
; Guard: 1 <= fuel <= 10,000,000 AND 1 <= iters <= 4096 AND fuel <= floor(10,000,000 / iters).
; Prove: fuel * iters never overflows BV64 and strictly satisfies 1 <= fuel * iters <= 10,000,000.
(push)
(declare-const fuel (_ BitVec 64))
(declare-const iters (_ BitVec 64))
(define-fun max_fuel () (_ BitVec 64) (_ bv10000000 64))
(define-fun max_iters () (_ BitVec 64) (_ bv4096 64))
(assert (bvuge fuel (_ bv1 64)))
(assert (bvule fuel max_fuel))
(assert (bvuge iters (_ bv1 64)))
(assert (bvule iters max_iters))
(assert (bvule fuel (bvudiv max_fuel iters)))
(define-fun total_fuel () (_ BitVec 64) (bvmul fuel iters))
(assert (or (bvult total_fuel (_ bv1 64)) (bvugt total_fuel max_fuel)))
(check-sat)
(pop)

; --- Proof 12 (v4.1, SEC-24): Runtime SolV5CapEnv Quantified Slice Indexing & Capacity Safety ---
; Guard: elem_sz in {1,2,4,8}, cap <= floor(UINT64_MAX / elem_sz), len <= cap, cap*elem_sz >= req_bytes,
;        and arbitrary element index i < len.
; Prove: byte interval [i*elem_sz, (i+1)*elem_sz) never wraps BV64, fits strictly within
;        [0, len*elem_sz] <= [0, cap*elem_sz], and cap*elem_sz >= req_bytes.
(push)
(declare-const cap (_ BitVec 64))
(declare-const len (_ BitVec 64))
(declare-const elem_sz (_ BitVec 64))
(declare-const req_bytes (_ BitVec 64))
(declare-const idx (_ BitVec 64))
(assert (or (= elem_sz (_ bv1 64)) (= elem_sz (_ bv2 64)) (= elem_sz (_ bv4 64)) (= elem_sz (_ bv8 64))))
(assert (bvule cap (bvudiv #xffffffffffffffff elem_sz)))
(assert (bvule len cap))
(assert (bvult idx len))
(define-fun cap_bytes () (_ BitVec 64) (bvmul cap elem_sz))
(define-fun len_bytes () (_ BitVec 64) (bvmul len elem_sz))
(define-fun byte_lo   () (_ BitVec 64) (bvmul idx elem_sz))
(define-fun byte_hi   () (_ BitVec 64) (bvmul (bvadd idx (_ bv1 64)) elem_sz))
(assert (bvuge cap_bytes req_bytes))
(assert (or
  (bvugt len_bytes cap_bytes)
  (bvult cap_bytes req_bytes)
  (bvuge byte_lo byte_hi)
  (bvugt byte_hi len_bytes)
  (bvugt byte_hi cap_bytes)))
(check-sat)
(pop)

; --- Proof 13 (v4.1, SEC-37): Dictionary slot_mask / slot_cap Non-Overflow & Bounded Probe Safety ---
; Guard from av_validate_contract_and_env:
;   slot_mask != UINT64_MAX, slot_cap >= 1, slot_cap <= floor(UINT64_MAX / 4),
;   (slot_mask + 1) <= slot_cap, slot_cap >= req_slot_cap.
; Prove for ANY 64-bit hash h:
;   (1) slot_mask + 1 never wraps to 0;
;   (2) masked_idx = (h & slot_mask) < slot_cap;
;   (3) byte offset [(masked_idx * 4), ((masked_idx + 1) * 4)) never wraps BV64 and stays <= slot_cap * 4.
(push)
(declare-const slot_mask (_ BitVec 64))
(declare-const slot_cap  (_ BitVec 64))
(declare-const req_cap   (_ BitVec 64))
(declare-const hash_val  (_ BitVec 64))
(define-fun max64 () (_ BitVec 64) #xffffffffffffffff)
(define-fun i32_sz () (_ BitVec 64) (_ bv4 64))
(assert (distinct slot_mask max64))
(assert (bvuge slot_cap (_ bv1 64)))
(assert (bvule slot_cap (bvudiv max64 i32_sz)))
(define-fun mask_span () (_ BitVec 64) (bvadd slot_mask (_ bv1 64)))
(assert (bvule mask_span slot_cap))
(assert (bvuge slot_cap req_cap))
(define-fun masked_idx () (_ BitVec 64) (bvand hash_val slot_mask))
(define-fun cap_bytes  () (_ BitVec 64) (bvmul slot_cap i32_sz))
(define-fun off_lo     () (_ BitVec 64) (bvmul masked_idx i32_sz))
(define-fun off_hi     () (_ BitVec 64) (bvmul (bvadd masked_idx (_ bv1 64)) i32_sz))
(assert (or
  (= mask_span (_ bv0 64))
  (bvuge masked_idx slot_cap)
  (bvuge off_lo off_hi)
  (bvugt off_hi cap_bytes)))
(check-sat)
(pop)
