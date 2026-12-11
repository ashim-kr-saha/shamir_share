module
public import Aeneas
public import ShamirProofs.Generated.Types
public import ShamirProofs.Generated.Funs
public import ShamirProofs.Spec.GF256

@[expose] public section

namespace ShamirProofs.Proofs

open Aeneas Aeneas.Std Result ControlFlow Error
open shamir_share
open ShamirProofs.Spec

/-!
# Milestone 1: GF(2⁸) Constant-Time Arithmetic Proofs

This module proves that the extracted Rust implementations in
`shamir_share::finite_field` (`gf256_multiply_const_time`, `FiniteField::multiply`,
`Add`, `Sub`, `Mul`, `gf256_inverse_const_time`, `FiniteField::ct_inverse`,
`FiniteField::inverse`, and `FiniteField::exp`) terminate without panics for
all inputs, agree exactly with `ShamirProofs.Spec.GF256`, and satisfy the GF(2⁸)
field axioms with zero custom axioms beyond `[propext, Classical.choice, Quot.sound]`.
-/

-- ============================================================================
-- Helper lemmas for Result / WP equality extraction and StepI32 ranges
-- ============================================================================

private theorem u8_eq_of_bv {x y : U8} (h : x.bv = y.bv) : x = y := by
  cases x; cases y; simp_all

private theorem u32_eq_of_bv {x y : U32} (h : x.bv = y.bv) : x = y := by
  cases x; cases y; simp_all

private theorem ok_inj {α : Type _} {x y : α} (h : (ok x : Result α) = ok y) : x = y := by
  have hx : (ok x : Result α) ⦃ z => z = x ⦄ := (WP.spec_ok x).mpr rfl
  rw [h] at hx
  exact ((WP.spec_ok y).mp hx).symm

private theorem result_spec_eq {α : Type _} {m : Result α} {v : α}
    (h : m ⦃ r => r = v ⦄) : m = ok v := by
  cases m with
  | ret r =>
    rw [WP.spec_ok] at h
    subst h
    rfl
  | vis eff k => exact False.elim ((WP.spec_vis eff k).mp h)
  | div => exact False.elim (WP.spec_div.mp h)

private theorem u8_shr_eq (a : U8) (k : I32) (hk0 : 0 ≤ k.val) (hk8 : k.val < 8) :
    a >>> k = ok ⟨a.bv >>> k.toNat⟩ := by
  apply result_spec_eq
  refine WP.spec_mono (U8.ShiftRight_IScalar_spec a k hk0 hk8) ?_
  rintro z ⟨_, hbv⟩
  exact u8_eq_of_bv hbv

private theorem u8_shl_eq (a : U8) (k : I32) (hk0 : 0 ≤ k.val) (hk8 : k.val < 8) :
    a <<< k = ok ⟨a.bv <<< k.toNat⟩ := by
  apply result_spec_eq
  refine WP.spec_mono (U8.ShiftLeft_IScalar_spec a k hk0 hk8) ?_
  rintro z ⟨_, hbv⟩
  exact u8_eq_of_bv hbv

private theorem u32_shr_eq (e : U32) (k : I32) (hk0 : 0 ≤ k.val) (hk32 : k.val < 32) :
    e >>> k = ok ⟨e.bv >>> k.toNat⟩ := by
  apply result_spec_eq
  refine WP.spec_mono (U32.ShiftRight_IScalar_spec e k hk0 hk32) ?_
  rintro z ⟨_, hbv⟩
  exact u32_eq_of_bv hbv

private theorem iteratorRange_next_I32_eq
    (r : core.ops.range.Range I32)
    (hbound : r.start.val < r.end.val → r.start.val + 1 ≤ IScalar.max .I32) :
    core.iter.range.IteratorRange.next core.iter.range.StepI32 r =
      if h : r.start.val < r.end.val then
        ok (some r.start,
            { start := IScalar.ofIntCore (r.start.val + 1) (by
                have hb := r.start.hBounds
                have hm := hbound h
                scalar_tac),
              «end» := r.end })
      else
        ok (none, r) := by
  unfold core.iter.range.IteratorRange.next core.iter.range.StepI32
  unfold core.iter.range.IScalarStep core.iter.range.IScalarStep.forward_checked
  have hlt : core.cmp.PartialOrdI32.lt r.start r.end = ok (decide (r.start.val < r.end.val)) :=
    rfl
  have hcl : core.clone.impls.CloneI32.clone r.start = r.start := rfl
  rw [hlt, bind_ok]
  by_cases h : r.start.val < r.end.val
  · simp only [h, decide_true, ↓reduceIte, hcl, bind_ok]
    have hm : r.start.val + (1#usize).val ≤ IScalar.max .I32 := by
      simpa using hbound h
    simp only [hm, ↓reduceDIte, bind_ok]
    rfl
  · simp [h]

private theorem iteratorRange_next_I32_some_spec
    (r : core.ops.range.Range I32)
    (hlt : r.start.val < r.end.val)
    (hmax : r.start.val + 1 ≤ IScalar.max .I32) :
    core.iter.range.IteratorRange.next core.iter.range.StepI32 r ⦃ opt r' =>
      opt = some r.start ∧
      r'.start.val = r.start.val + 1 ∧
      r'.end = r.end ⦄ := by
  rw [iteratorRange_next_I32_eq r (fun _ => hmax)]
  simp only [hlt, ↓reduceDIte, WP.spec_ok, WP.uncurry'_pair, true_and, and_true]
  have := r.start.hBounds
  scalar_tac

private theorem iteratorRange_next_I32_none_spec
    (r : core.ops.range.Range I32)
    (hge : ¬ (r.start.val < r.end.val)) :
    core.iter.range.IteratorRange.next core.iter.range.StepI32 r ⦃ opt r' =>
      opt = none ∧ r' = r ⦄ := by
  rw [iteratorRange_next_I32_eq r (fun h => absurd h hge)]
  simp [hge]

-- ============================================================================
-- Exhaustive 256-byte checker helper (kernel-decidable, chunked by 32)
-- ============================================================================

private def checkU8Range (P : BitVec 8 → Bool) (lo len : Nat) : Bool :=
  match len with
  | 0 => true
  | len + 1 => P (BitVec.ofNat 8 lo) && checkU8Range P (lo + 1) len

private theorem checkU8Range_sound (P : BitVec 8 → Bool) (lo len m : Nat)
    (h : checkU8Range P lo len = true) (hlo : lo ≤ m) (hhi : m < lo + len) :
    P (BitVec.ofNat 8 m) = true := by
  induction len generalizing lo with
  | zero => omega
  | succ len ih =>
    simp only [checkU8Range, Bool.and_eq_true] at h
    by_cases heq : m = lo
    · subst heq; exact h.1
    · exact ih (lo + 1) h.2 (by omega) (by omega)

private theorem forall_bitvec8_of_chunks (P : BitVec 8 → Bool)
    (h0 : checkU8Range P 0 32 = true)
    (h1 : checkU8Range P 32 32 = true)
    (h2 : checkU8Range P 64 32 = true)
    (h3 : checkU8Range P 96 32 = true)
    (h4 : checkU8Range P 128 32 = true)
    (h5 : checkU8Range P 160 32 = true)
    (h6 : checkU8Range P 192 32 = true)
    (h7 : checkU8Range P 224 32 = true) :
    ∀ x : BitVec 8, P x = true := by
  intro x
  have hlt : x.toNat < 256 := x.isLt
  have hof : BitVec.ofNat 8 x.toNat = x := by
    apply BitVec.eq_of_toNat_eq
    simp
  rw [← hof]
  by_cases c0 : x.toNat < 32
  · exact checkU8Range_sound P 0 32 x.toNat h0 (by omega) (by omega)
  · by_cases c1 : x.toNat < 64
    · exact checkU8Range_sound P 32 32 x.toNat h1 (by omega) (by omega)
    · by_cases c2 : x.toNat < 96
      · exact checkU8Range_sound P 64 32 x.toNat h2 (by omega) (by omega)
      · by_cases c3 : x.toNat < 128
        · exact checkU8Range_sound P 96 32 x.toNat h3 (by omega) (by omega)
        · by_cases c4 : x.toNat < 160
          · exact checkU8Range_sound P 128 32 x.toNat h4 (by omega) (by omega)
          · by_cases c5 : x.toNat < 192
            · exact checkU8Range_sound P 160 32 x.toNat h5 (by omega) (by omega)
            · by_cases c6 : x.toNat < 224
              · exact checkU8Range_sound P 192 32 x.toNat h6 (by omega) (by omega)
              · exact checkU8Range_sound P 224 32 x.toNat h7 (by omega) (by omega)

-- ============================================================================
-- Algebraic single-step identities for RPM multiplication and square-multiply
-- ============================================================================

private def rpmXtimePred (a : BitVec 8) : Bool :=
  ((a <<< 1) ^^^ (if ((a >>> 7) &&& 1#8) == 1#8 then 27#8 else 0#8)) ==
    gf256MulSpec a 2#8

private theorem rpmXtime_eq (a : BitVec 8) :
    GF256.mk ((a <<< 1) ^^^ (if ((a >>> 7) &&& 1#8) == 1#8 then 27#8 else 0#8)) =
      GF256.mk a * GF256.mk 2#8 := by
  have hall : ∀ x : BitVec 8, rpmXtimePred x = true :=
    forall_bitvec8_of_chunks rpmXtimePred
      (by decide) (by decide) (by decide) (by decide)
      (by decide) (by decide) (by decide) (by decide)
  have h := hall a
  dsimp only [rpmXtimePred] at h
  rw [beq_iff_eq] at h
  apply GF256.ext
  exact h

private def rpmBitDecompPred (b : BitVec 8) : Bool :=
  b == ((if (b &&& 1#8) == 1#8 then 1#8 else 0#8) ^^^ gf256MulSpec 2#8 (b >>> 1))

private theorem rpmBitDecomp_eq (b : BitVec 8) :
    GF256.mk b =
      (if (b &&& 1#8) == 1#8 then (1 : GF256) else 0) +
        GF256.mk 2#8 * GF256.mk (b >>> 1) := by
  have hall : ∀ x : BitVec 8, rpmBitDecompPred x = true :=
    forall_bitvec8_of_chunks rpmBitDecompPred
      (by decide) (by decide) (by decide) (by decide)
      (by decide) (by decide) (by decide) (by decide)
  have h := hall b
  dsimp only [rpmBitDecompPred] at h
  rw [beq_iff_eq] at h
  apply GF256.ext
  rw [GF256.add_bv, GF256.mul_bv]
  have h1bv : (1 : GF256).bv = 1#8 := rfl
  have h0bv : (0 : GF256).bv = 0#8 := rfl
  by_cases hbit : (b &&& 1#8) == 1#8
  · simp only [hbit, ↓reduceIte, h1bv] at h ⊢
    exact h
  · simp only [hbit, Bool.false_eq_true, ↓reduceIte, h0bv] at h ⊢
    exact h

private theorem bv8_and_one_eq_zero_or_one (x : BitVec 8) :
    x &&& 1#8 = 0#8 ∨ x &&& 1#8 = 1#8 := by
  have hall : ∀ v : BitVec 8, ((v &&& 1#8 == 0#8) || (v &&& 1#8 == 1#8)) = true :=
    forall_bitvec8_of_chunks _
      (by decide) (by decide) (by decide) (by decide)
      (by decide) (by decide) (by decide) (by decide)
  have h := hall x
  simpa using h

private theorem u8_and_one_from_choice (x : U8) :
    subtle.Choice.Insts.CoreConvertFromU8.from (x &&& 1#u8) =
      ok ((x.bv &&& 1#8) == 1#8) := by
  unfold subtle.Choice.Insts.CoreConvertFromU8.from
  have hx : x.bv &&& 1#8 = 0#8 ∨ x.bv &&& 1#8 = 1#8 :=
    bv8_and_one_eq_zero_or_one x.bv
  have hval : x &&& 1#u8 = ⟨x.bv &&& 1#8⟩ := rfl
  rw [hval]
  rcases hx with h0 | h1
  · have hb : (⟨x.bv &&& 1#8⟩ : U8) = 0#u8 := u8_eq_of_bv h0
    have h0bv : ((0#8 : BitVec 8) == 1#8) = false := by decide
    rw [hb, h0, h0bv]
    simp
  · have hb : (⟨x.bv &&& 1#8⟩ : U8) = 1#u8 := u8_eq_of_bv h1
    have h1bv : ((1#8 : BitVec 8) == 1#8) = true := by decide
    rw [hb, h1, h1bv]
    simp

private theorem u8_ushiftRight_shift1_eq (b : BitVec 8) (n : Nat) :
    (b >>> 1) >>> n = b >>> (n + 1) := by
  ext i hi
  simp only [BitVec.getElem_ushiftRight, BitVec.getLsbD_ushiftRight]
  congr 1
  omega

private theorem u8_ushiftRight_8 (b : BitVec 8) :
    b >>> 8 = 0#8 := by
  apply BitVec.eq_of_toNat_eq
  rw [BitVec.toNat_ushiftRight, Nat.shiftRight_eq_div_pow]
  simp [Nat.div_eq_of_lt b.isLt]

private theorem u32_ushiftRight_shift1_eq (e : BitVec 32) (n : Nat) :
    (e >>> 1) >>> n = e >>> (n + 1) := by
  ext i hi
  simp only [BitVec.getElem_ushiftRight, BitVec.getLsbD_ushiftRight]
  congr 1
  omega

private theorem u32_ushiftRight_32 (e : BitVec 32) :
    e >>> 32 = 0#32 := by
  apply BitVec.eq_of_toNat_eq
  rw [BitVec.toNat_ushiftRight, Nat.shiftRight_eq_div_pow]
  simp [Nat.div_eq_of_lt e.isLt]

-- ============================================================================
-- Milestone 1A: gf256_multiply_const_time, FiniteField::{multiply,Mul,Add,Sub}
-- ============================================================================

private theorem gf256_multiply_const_time_loop_spec (a0 b0 : U8) :
    finite_field.gf256_multiply_const_time_loop
      { start := 0#i32, «end» := 8#i32 } a0 b0 0#u8 ⦃ r =>
        r = GF256.toU8 (GF256.ofU8 a0 * GF256.ofU8 b0) ⦄ := by
  let measure :
      (core.ops.range.Range I32 × U8 × U8 × U8) → Nat :=
    fun s => (8 - s.1.start.val).toNat
  let inv :
      (core.ops.range.Range I32 × U8 × U8 × U8) → Prop :=
    fun (iter, a, b, p) =>
      0 ≤ iter.start.val ∧ iter.start.val ≤ 8 ∧ iter.end = 8#i32 ∧
      b.bv >>> (8 - iter.start.val).toNat = 0#8 ∧
      GF256.ofU8 p + GF256.ofU8 a * GF256.ofU8 b =
        GF256.ofU8 a0 * GF256.ofU8 b0
  refine loop.spec_decr_nat measure inv
    (fun r => r = GF256.toU8 (GF256.ofU8 a0 * GF256.ofU8 b0))
    _ ({ start := 0#i32, «end» := 8#i32 }, a0, b0, 0#u8) ?_ ?_
  · rintro ⟨iter, a, b, p⟩ ⟨h0, h8, hend, hb, hlin⟩
    dsimp only
    unfold finite_field.gf256_multiply_const_time_loop.body
    by_cases hlt : iter.start.val < iter.end.val
    · have hendv : iter.end.val = 8 := by rw [hend]; decide
      have hmax : iter.start.val + 1 ≤ IScalar.max .I32 := by scalar_tac
      have ha7 : (a >>> 7#i32) = ok ⟨a.bv >>> 7⟩ :=
        u8_shr_eq a 7#i32 (by decide) (by decide)
      have ha1 : (a <<< 1#i32) = ok ⟨a.bv <<< 1⟩ :=
        u8_shl_eq a 1#i32 (by decide) (by decide)
      have hb1 : (b >>> 1#i32) = ok ⟨b.bv >>> 1⟩ :=
        u8_shr_eq b 1#i32 (by decide) (by decide)
      apply WP.spec_bind (iteratorRange_next_I32_some_spec iter hlt hmax)
      rintro ⟨o, iter1⟩ ⟨ho, hstart1, hend1⟩
      rw [ho]
      simp [-beq_iff_eq, lift, ha7, ha1, hb1, u8_and_one_from_choice,
        U8.Insts.SubtleConditionallySelectable.conditional_select, WP.spec_ok]
      refine ⟨?_, ?_⟩
      · refine ⟨by omega, by omega, by rw [hend1, hend], ?_, ?_⟩
        · have hsub : (8 - iter.start.val).toNat = (8 - (iter.start.val + 1)).toNat + 1 := by
            omega
          rw [hstart1]
          change (b.bv >>> 1) >>> (8 - (iter.start.val + 1)).toNat = 0#8
          rw [u8_ushiftRight_shift1_eq, ← hsub]
          exact hb
        · set bitB := ((b.bv &&& 1#8) == 1#8)
          set selA : U8 := if bitB then a else 0#u8
          set p1 : U8 := p ^^^ selA
          set carry := (((a.bv >>> 7 : BitVec 8) &&& 1#8) == 1#8)
          set sel27 : U8 := if carry then 27#u8 else 0#u8
          set a1 : U8 := (⟨a.bv <<< 1⟩ : U8) ^^^ sel27
          set b1 : U8 := ⟨b.bv >>> 1⟩
          have hp1 : GF256.ofU8 p1 =
              GF256.ofU8 p + (if bitB then GF256.ofU8 a else 0) := by
            apply GF256.ext
            cases hbit : bitB <;> simp [p1, selA, hbit, GF256.ofU8]
          have ha1eq : GF256.ofU8 a1 = GF256.ofU8 a * GF256.mk 2#8 := by
            have hrx := rpmXtime_eq a.bv
            dsimp only [a1, sel27, carry]
            by_cases hcar : (((a.bv >>> 7 : BitVec 8) &&& 1#8) == 1#8) = true
            · simp only [hcar] at hrx ⊢
              simpa [GF256.ofU8] using hrx
            · simp only [hcar] at hrx ⊢
              simpa [GF256.ofU8] using hrx
          have hbdecomp : GF256.ofU8 b =
              (if bitB then 1 else 0) + GF256.mk 2#8 * GF256.ofU8 b1 := by
            simpa [bitB, b1, GF256.ofU8] using rpmBitDecomp_eq b.bv
          calc GF256.ofU8 p1 + GF256.ofU8 a1 * GF256.ofU8 b1
              = (GF256.ofU8 p + (if bitB then GF256.ofU8 a else 0)) +
                  (GF256.ofU8 a * GF256.mk 2#8) * GF256.ofU8 b1 := by rw [hp1, ha1eq]
            _ = GF256.ofU8 p + GF256.ofU8 a *
                  ((if bitB then (1 : GF256) else 0) + GF256.mk 2#8 * GF256.ofU8 b1) := by
                cases bitB <;> simp <;> ring
            _ = GF256.ofU8 p + GF256.ofU8 a * GF256.ofU8 b := by rw [← hbdecomp]
            _ = GF256.ofU8 a0 * GF256.ofU8 b0 := hlin
      · change (8 - iter1.start.val).toNat < (8 - iter.start.val).toNat
        rw [hstart1]
        omega
    · apply WP.spec_bind (iteratorRange_next_I32_none_spec iter hlt)
      rintro ⟨o, iter1⟩ ⟨ho, _⟩
      rw [ho]
      simp [WP.spec_ok]
      have hendv : iter.end.val = 8 := by rw [hend]; decide
      have hstart8 : iter.start.val = 8 := by omega
      have hzero : (8 - iter.start.val).toNat = 0 := by omega
      rw [hzero] at hb
      have hb0' : b.bv = 0#8 := by simpa [BitVec.ushiftRight_zero] using hb
      have hofb : GF256.ofU8 b = 0 := GF256.ext hb0'
      rw [hofb, mul_zero, add_zero] at hlin
      rw [← hlin, GF256.toU8_ofU8]
  · refine ⟨by decide, by decide, rfl, ?_, ?_⟩
    · change b0.bv >>> 8 = 0#8
      exact u8_ushiftRight_8 b0.bv
    · have h0 : GF256.ofU8 0#u8 = 0 := GF256.ext rfl
      rw [h0, zero_add]

theorem gf256_multiply_const_time_eq (a b : U8) :
    finite_field.gf256_multiply_const_time a b =
      ok (GF256.toU8 (GF256.ofU8 a * GF256.ofU8 b)) :=
  result_spec_eq (gf256_multiply_const_time_loop_spec a b)

theorem gf256_multiply_const_time_total (a b : U8) :
    ∃ r, finite_field.gf256_multiply_const_time a b = ok r :=
  ⟨_, gf256_multiply_const_time_eq a b⟩

theorem FiniteField_new_eq (v : U8) :
    finite_field.FiniteField.new v = ok v := rfl

theorem FiniteField_multiply_eq (a b : finite_field.FiniteField) :
    finite_field.FiniteField.multiply a b =
      ok (GF256.toU8 (GF256.ofU8 a * GF256.ofU8 b)) := by
  unfold finite_field.FiniteField.multiply
  rw [gf256_multiply_const_time_eq, bind_ok]

theorem FiniteField_mul_eq (a b : finite_field.FiniteField) :
    finite_field.FiniteField.Insts.CoreOpsArithMulFiniteFieldFiniteField.mul a b =
      ok (GF256.toU8 (GF256.ofU8 a * GF256.ofU8 b)) :=
  FiniteField_multiply_eq a b

theorem FiniteField_add_eq (a b : finite_field.FiniteField) :
    finite_field.FiniteField.Insts.CoreOpsArithAddFiniteFieldFiniteField.add a b =
      ok (GF256.toU8 (GF256.ofU8 a + GF256.ofU8 b)) := by
  unfold finite_field.FiniteField.Insts.CoreOpsArithAddFiniteFieldFiniteField.add
  simp only [lift, bind_ok]
  rfl

theorem FiniteField_sub_eq (a b : finite_field.FiniteField) :
    finite_field.FiniteField.Insts.CoreOpsArithSubFiniteFieldFiniteField.sub a b =
      ok (GF256.toU8 (GF256.ofU8 a - GF256.ofU8 b)) := by
  unfold finite_field.FiniteField.Insts.CoreOpsArithSubFiniteFieldFiniteField.sub
  rw [FiniteField_add_eq]
  rfl

-- ============================================================================
-- Milestone 1B: GF(2⁸) field axioms stated directly over FiniteField ops
-- ============================================================================

theorem FiniteField_add_comm (a b : finite_field.FiniteField) :
    finite_field.FiniteField.Insts.CoreOpsArithAddFiniteFieldFiniteField.add a b =
      finite_field.FiniteField.Insts.CoreOpsArithAddFiniteFieldFiniteField.add b a := by
  simp only [FiniteField_add_eq, add_comm]

theorem FiniteField_add_assoc (a b c : finite_field.FiniteField) :
    (do
      let ab ← finite_field.FiniteField.Insts.CoreOpsArithAddFiniteFieldFiniteField.add a b
      finite_field.FiniteField.Insts.CoreOpsArithAddFiniteFieldFiniteField.add ab c) =
    (do
      let bc ← finite_field.FiniteField.Insts.CoreOpsArithAddFiniteFieldFiniteField.add b c
      finite_field.FiniteField.Insts.CoreOpsArithAddFiniteFieldFiniteField.add a bc) := by
  simp only [FiniteField_add_eq, bind_tc_eq, bind_ok, GF256.ofU8_toU8, add_assoc]

theorem FiniteField_add_zero (a : finite_field.FiniteField) :
    finite_field.FiniteField.Insts.CoreOpsArithAddFiniteFieldFiniteField.add a 0#u8 = ok a := by
  have h0 : GF256.ofU8 0#u8 = 0 := GF256.ext rfl
  simp only [FiniteField_add_eq, h0, add_zero, GF256.toU8_ofU8]

theorem FiniteField_zero_add (a : finite_field.FiniteField) :
    finite_field.FiniteField.Insts.CoreOpsArithAddFiniteFieldFiniteField.add 0#u8 a = ok a := by
  have h0 : GF256.ofU8 0#u8 = 0 := GF256.ext rfl
  simp only [FiniteField_add_eq, h0, zero_add, GF256.toU8_ofU8]

theorem FiniteField_add_self (a : finite_field.FiniteField) :
    finite_field.FiniteField.Insts.CoreOpsArithAddFiniteFieldFiniteField.add a a = ok 0#u8 := by
  have hself : GF256.ofU8 a + GF256.ofU8 a = 0 := by
    apply GF256.ext
    rw [GF256.add_bv, GF256.zero_bv]
    exact BitVec.xor_self
  rw [FiniteField_add_eq, hself]
  rfl

theorem FiniteField_mul_comm (a b : finite_field.FiniteField) :
    finite_field.FiniteField.multiply a b = finite_field.FiniteField.multiply b a := by
  simp only [FiniteField_multiply_eq, mul_comm]

theorem FiniteField_mul_assoc (a b c : finite_field.FiniteField) :
    (do
      let ab ← finite_field.FiniteField.multiply a b
      finite_field.FiniteField.multiply ab c) =
    (do
      let bc ← finite_field.FiniteField.multiply b c
      finite_field.FiniteField.multiply a bc) := by
  simp only [FiniteField_multiply_eq, bind_tc_eq, bind_ok, GF256.ofU8_toU8, mul_assoc]

theorem FiniteField_mul_one (a : finite_field.FiniteField) :
    finite_field.FiniteField.multiply a 1#u8 = ok a := by
  have h1 : GF256.ofU8 1#u8 = 1 := GF256.ext rfl
  simp only [FiniteField_multiply_eq, h1, mul_one, GF256.toU8_ofU8]

theorem FiniteField_one_mul (a : finite_field.FiniteField) :
    finite_field.FiniteField.multiply 1#u8 a = ok a := by
  have h1 : GF256.ofU8 1#u8 = 1 := GF256.ext rfl
  simp only [FiniteField_multiply_eq, h1, one_mul, GF256.toU8_ofU8]

theorem FiniteField_mul_zero (a : finite_field.FiniteField) :
    finite_field.FiniteField.multiply a 0#u8 = ok 0#u8 := by
  have h0 : GF256.ofU8 0#u8 = 0 := GF256.ext rfl
  simp only [FiniteField_multiply_eq, h0, mul_zero]
  rfl

theorem FiniteField_zero_mul (a : finite_field.FiniteField) :
    finite_field.FiniteField.multiply 0#u8 a = ok 0#u8 := by
  have h0 : GF256.ofU8 0#u8 = 0 := GF256.ext rfl
  simp only [FiniteField_multiply_eq, h0, zero_mul]
  rfl

theorem FiniteField_left_distrib (a b c : finite_field.FiniteField) :
    (do
      let bc ← finite_field.FiniteField.Insts.CoreOpsArithAddFiniteFieldFiniteField.add b c
      finite_field.FiniteField.multiply a bc) =
    (do
      let ab ← finite_field.FiniteField.multiply a b
      let ac ← finite_field.FiniteField.multiply a c
      finite_field.FiniteField.Insts.CoreOpsArithAddFiniteFieldFiniteField.add ab ac) := by
  simp only [FiniteField_add_eq, FiniteField_multiply_eq, bind_tc_eq, bind_ok,
    GF256.ofU8_toU8, left_distrib]

theorem FiniteField_right_distrib (a b c : finite_field.FiniteField) :
    (do
      let ab ← finite_field.FiniteField.Insts.CoreOpsArithAddFiniteFieldFiniteField.add a b
      finite_field.FiniteField.multiply ab c) =
    (do
      let ac ← finite_field.FiniteField.multiply a c
      let bc ← finite_field.FiniteField.multiply b c
      finite_field.FiniteField.Insts.CoreOpsArithAddFiniteFieldFiniteField.add ac bc) := by
  simp only [FiniteField_add_eq, FiniteField_multiply_eq, bind_tc_eq, bind_ok,
    GF256.ofU8_toU8, right_distrib]

theorem FiniteField_no_zero_divisors (a b : finite_field.FiniteField)
    (ha : a ≠ 0#u8) (hb : b ≠ 0#u8) :
    ∀ r, finite_field.FiniteField.multiply a b = ok r → r ≠ 0#u8 := by
  intro r hr hzero
  rw [FiniteField_multiply_eq] at hr
  have hrv : GF256.toU8 (GF256.ofU8 a * GF256.ofU8 b) = r := ok_inj hr
  subst hzero
  have ha' : a.bv ≠ 0#8 := fun h => ha (u8_eq_of_bv h)
  have hb' : b.bv ≠ 0#8 := fun h => hb (u8_eq_of_bv h)
  have hmul : (GF256.ofU8 a * GF256.ofU8 b).bv = 0#8 := by
    have := congrArg UScalar.bv hrv
    simpa [GF256.toU8] using this
  exact gf256MulSpec_no_zero_divisors a.bv b.bv ha' hb' hmul

-- ============================================================================
-- Milestone 1C: gf256_inverse_const_time, ct_inverse, and inverse
-- ============================================================================

theorem gf256_inverse_const_time_eq (a : U8) :
    finite_field.gf256_inverse_const_time a =
      ok (GF256.toU8 (GF256.ofU8 a)⁻¹) := by
  unfold finite_field.gf256_inverse_const_time
  simp only [gf256_multiply_const_time_eq, bind_ok, GF256.ofU8_toU8]
  congr 1
  apply u8_eq_of_bv
  exact gf256InvChain_eq_invSpec a.bv

theorem FiniteField_ct_inverse_eq (a : finite_field.FiniteField) :
    finite_field.FiniteField.ct_inverse a =
      ok { value := GF256.toU8 (GF256.ofU8 a)⁻¹, is_some := !(a == 0#u8) } := by
  unfold finite_field.FiniteField.ct_inverse
  rw [gf256_inverse_const_time_eq, bind_ok]
  simp only [U8.Insts.SubtleConstantTimeEq.ct_eq, bind_ok,
    subtle.Choice.Insts.CoreOpsBitNotChoice.not, subtle.CtOption.new]

theorem FiniteField_inverse_eq (a : finite_field.FiniteField) :
    finite_field.FiniteField.inverse a =
      ok (if a = 0#u8 then none else some (GF256.toU8 (GF256.ofU8 a)⁻¹)) := by
  unfold finite_field.FiniteField.inverse
  rw [FiniteField_ct_inverse_eq, bind_ok]
  unfold core.option.Option.Insts.CoreConvertFromCtOption.from
  by_cases ha : a = 0#u8
  · simp [ha]
  · simp [ha]

theorem FiniteField_inverse_zero :
    finite_field.FiniteField.inverse 0#u8 = ok none := by
  simp [FiniteField_inverse_eq]

theorem FiniteField_inverse_nonzero (a : finite_field.FiniteField) (ha : a ≠ 0#u8) :
    ∃ inv, finite_field.FiniteField.inverse a = ok (some inv) ∧
      inv = GF256.toU8 (GF256.ofU8 a)⁻¹ ∧
      finite_field.FiniteField.multiply a inv = ok 1#u8 ∧
      finite_field.FiniteField.multiply inv a = ok 1#u8 := by
  refine ⟨GF256.toU8 (GF256.ofU8 a)⁻¹, ?_, rfl, ?_, ?_⟩
  · simp [FiniteField_inverse_eq, ha]
  · have hnz : GF256.ofU8 a ≠ 0 := fun h =>
      ha (u8_eq_of_bv (congrArg GF256.bv h))
    simp only [FiniteField_multiply_eq, GF256.ofU8_toU8, mul_inv_cancel₀ hnz]
    rfl
  · have hnz : GF256.ofU8 a ≠ 0 := fun h =>
      ha (u8_eq_of_bv (congrArg GF256.bv h))
    simp only [FiniteField_multiply_eq, GF256.ofU8_toU8, inv_mul_cancel₀ hnz]
    rfl

-- ============================================================================
-- Milestone 1D: FiniteField::exp
-- ============================================================================

private theorem bv32_and_one_eq_zero_or_one (x : BitVec 32) :
    x &&& 1#32 = 0#32 ∨ x &&& 1#32 = 1#32 := by
  have h1 : (1#32).toNat = 1 := by decide
  have hand : (x &&& 1#32).toNat = x.toNat % 2 := by
    rw [BitVec.toNat_and, h1, Nat.and_one_is_mod]
  have hmod : x.toNat % 2 = 0 ∨ x.toNat % 2 = 1 := Nat.mod_two_eq_zero_or_one _
  rcases hmod with h0 | h1m
  · left
    apply BitVec.eq_of_toNat_eq
    rw [hand, h0]
    decide
  · right
    apply BitVec.eq_of_toNat_eq
    rw [hand, h1m]
    decide

private theorem u32_and_one_cast_u8_from_choice (e : U32) :
    subtle.Choice.Insts.CoreConvertFromU8.from
      (UScalar.cast .U8 (e &&& 1#u32)) =
      ok ((e.bv &&& 1#32) == 1#32) := by
  unfold subtle.Choice.Insts.CoreConvertFromU8.from
  have hx : e.bv &&& 1#32 = 0#32 ∨ e.bv &&& 1#32 = 1#32 :=
    bv32_and_one_eq_zero_or_one e.bv
  have hy : (e &&& 1#u32) = 0#u32 ∨ (e &&& 1#u32) = 1#u32 := by
    rcases hx with h0 | h1
    · left; exact u32_eq_of_bv h0
    · right; exact u32_eq_of_bv h1
  rcases hy with h0 | h1
  · have hc0 : UScalar.cast .U8 (e &&& 1#u32) = 0#u8 := by
      rw [h0]; apply u8_eq_of_bv; decide
    have hb0 : e.bv &&& 1#32 = 0#32 := congrArg UScalar.bv h0
    have h0bv : ((0#32 : BitVec 32) == 1#32) = false := by decide
    rw [hc0, hb0, h0bv]
    simp
  · have hc1 : UScalar.cast .U8 (e &&& 1#u32) = 1#u8 := by
      rw [h1]; apply u8_eq_of_bv; decide
    have hb1 : e.bv &&& 1#32 = 1#32 := congrArg UScalar.bv h1
    have h1bv : ((1#32 : BitVec 32) == 1#32) = true := by decide
    rw [hc1, hb1, h1bv]
    simp

private theorem u32_val_decomp (e : U32) :
    e.val = 2 * (e.bv >>> 1).toNat + (if (e.bv &&& 1#32) == 1#32 then 1 else 0) := by
  have hbv : e.val = e.bv.toNat := rfl
  rw [hbv, BitVec.toNat_ushiftRight]
  have h1 : (1#32).toNat = 1 := by decide
  have hand : (e.bv &&& 1#32).toNat = e.bv.toNat % 2 := by
    rw [BitVec.toNat_and, h1, Nat.and_one_is_mod]
  have hiff : ((e.bv &&& 1#32) == 1#32) = true ↔ e.bv.toNat % 2 = 1 := by
    rw [beq_iff_eq]
    constructor
    · intro h
      have := congrArg BitVec.toNat h
      rw [hand, h1] at this
      exact this
    · intro h
      apply BitVec.eq_of_toNat_eq
      rw [hand, h1, h]
  have hmod : e.bv.toNat % 2 = 0 ∨ e.bv.toNat % 2 = 1 := Nat.mod_two_eq_zero_or_one _
  rcases hmod with hm0 | hm1
  · have hf : ((e.bv &&& 1#32) == 1#32) = false := by
      cases hc : ((e.bv &&& 1#32) == 1#32)
      · rfl
      · exfalso; have := hiff.mp hc; omega
    simp only [hf, Bool.false_eq_true, ↓reduceIte, Nat.add_zero]
    rw [Nat.shiftRight_eq_div_pow]
    omega
  · have ht : ((e.bv &&& 1#32) == 1#32) = true := hiff.mpr hm1
    simp only [ht, ↓reduceIte]
    rw [Nat.shiftRight_eq_div_pow]
    omega

private theorem finiteField_exp_loop_spec (a0 : finite_field.FiniteField) (e0 : U32) :
    finite_field.FiniteField.exp_loop
      { start := 0#i32, «end» := 32#i32 } e0 1#u8 a0 ⦃ r =>
        r = GF256.toU8 ((GF256.ofU8 a0) ^ e0.val) ⦄ := by
  let measure :
      (core.ops.range.Range I32 × U32 × finite_field.FiniteField ×
        finite_field.FiniteField) → Nat :=
    fun s => (32 - s.1.start.val).toNat
  let inv :
      (core.ops.range.Range I32 × U32 × finite_field.FiniteField ×
        finite_field.FiniteField) → Prop :=
    fun (iter, e, res, base) =>
      0 ≤ iter.start.val ∧ iter.start.val ≤ 32 ∧ iter.end = 32#i32 ∧
      e.bv >>> (32 - iter.start.val).toNat = 0#32 ∧
      GF256.ofU8 res * (GF256.ofU8 base) ^ e.val = (GF256.ofU8 a0) ^ e0.val
  refine loop.spec_decr_nat measure inv
    (fun r => r = GF256.toU8 ((GF256.ofU8 a0) ^ e0.val))
    _ ({ start := 0#i32, «end» := 32#i32 }, e0, 1#u8, a0) ?_ ?_
  · rintro ⟨iter, e, res, base⟩ ⟨h0, h32, hend, he, hpow⟩
    dsimp only
    unfold finite_field.FiniteField.exp_loop.body
    by_cases hlt : iter.start.val < iter.end.val
    · have hendv : iter.end.val = 32 := by rw [hend]; decide
      have hmax : iter.start.val + 1 ≤ IScalar.max .I32 := by scalar_tac
      have he1 : (e >>> 1#i32) = ok ⟨e.bv >>> 1⟩ :=
        u32_shr_eq e 1#i32 (by decide) (by decide)
      apply WP.spec_bind (iteratorRange_next_I32_some_spec iter hlt hmax)
      rintro ⟨o, iter1⟩ ⟨ho, hstart1, hend1⟩
      rw [ho]
      simp [-beq_iff_eq, lift, he1, u32_and_one_cast_u8_from_choice,
        FiniteField_multiply_eq,
        U8.Insts.SubtleConditionallySelectable.conditional_select, WP.spec_ok]
      refine ⟨?_, ?_⟩
      · refine ⟨by omega, by omega, by rw [hend1, hend], ?_, ?_⟩
        · have hsub : (32 - iter.start.val).toNat = (32 - (iter.start.val + 1)).toNat + 1 := by
            omega
          rw [hstart1]
          change (e.bv >>> 1) >>> (32 - (iter.start.val + 1)).toNat = 0#32
          rw [u32_ushiftRight_shift1_eq, ← hsub]
          exact he
        · set bit := ((e.bv &&& 1#32) == 1#32)
          set mult : U8 := GF256.toU8 (GF256.ofU8 res * GF256.ofU8 base)
          set res1 : U8 := if bit then mult else res
          set base1 : U8 := GF256.toU8 (GF256.ofU8 base * GF256.ofU8 base)
          set e1 : U32 := ⟨e.bv >>> 1⟩
          have hres1 : GF256.ofU8 res1 =
              GF256.ofU8 res * (if bit then GF256.ofU8 base else 1) := by
            cases hb : bit <;> simp [res1, mult, hb]
          have hbase1 : GF256.ofU8 base1 = GF256.ofU8 base * GF256.ofU8 base := by
            simp [base1]
          have heval : e.val = 2 * e1.val + (if bit then 1 else 0) :=
            u32_val_decomp e
          rw [hres1, hbase1]
          have hsq :
              (GF256.ofU8 base * GF256.ofU8 base) ^ e1.val =
                (GF256.ofU8 base) ^ (2 * e1.val) := by
            rw [← sq, ← pow_mul]
          rw [hsq]
          cases hb : bit
          · simp only [Bool.false_eq_true, ↓reduceIte, mul_one]
            rw [heval, hb] at hpow
            simpa using hpow
          · simp only [↓reduceIte]
            rw [mul_assoc, ← pow_succ']
            rw [heval, hb] at hpow
            simpa using hpow
      · change (32 - iter1.start.val).toNat < (32 - iter.start.val).toNat
        rw [hstart1]
        omega
    · apply WP.spec_bind (iteratorRange_next_I32_none_spec iter hlt)
      rintro ⟨o, iter1⟩ ⟨ho, _⟩
      rw [ho]
      simp [WP.spec_ok]
      have hendv : iter.end.val = 32 := by rw [hend]; decide
      have hstart32 : iter.start.val = 32 := by omega
      have hzero : (32 - iter.start.val).toNat = 0 := by omega
      rw [hzero] at he
      have he0' : e.bv = 0#32 := by simpa [BitVec.ushiftRight_zero] using he
      have heval0 : e.val = 0 := by
        change e.bv.toNat = 0
        rw [he0']
        rfl
      rw [heval0, pow_zero, mul_one] at hpow
      rw [← hpow, GF256.toU8_ofU8]
  · refine ⟨by decide, by decide, rfl, ?_, ?_⟩
    · change e0.bv >>> 32 = 0#32
      exact u32_ushiftRight_32 e0.bv
    · have h1 : GF256.ofU8 1#u8 = 1 := GF256.ext rfl
      rw [h1, one_mul]

theorem FiniteField_exp_eq (a : finite_field.FiniteField) (e : U32) :
    finite_field.FiniteField.exp a e =
      ok (GF256.toU8 ((GF256.ofU8 a) ^ e.val)) := by
  unfold finite_field.FiniteField.exp finite_field.FiniteField.new
  rw [bind_ok]
  exact result_spec_eq (finiteField_exp_loop_spec a e)

theorem FiniteField_exp_total (a : finite_field.FiniteField) (e : U32) :
    ∃ r, finite_field.FiniteField.exp a e = ok r :=
  ⟨_, FiniteField_exp_eq a e⟩

end ShamirProofs.Proofs
