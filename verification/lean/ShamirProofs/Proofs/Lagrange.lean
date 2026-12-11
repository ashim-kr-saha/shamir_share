module
public import Aeneas
public import ShamirProofs.Generated.Types
public import ShamirProofs.Generated.Funs
public import ShamirProofs.Spec.GF256
public import ShamirProofs.Spec.Polynomial
public import ShamirProofs.Spec.Lagrange
public import ShamirProofs.Proofs.Common
public import ShamirProofs.Proofs.FiniteField
public import ShamirProofs.Proofs.Polynomial

@[expose] public section

namespace ShamirProofs.Proofs

open Aeneas Aeneas.Std Result ControlFlow Error
open shamir_share
open ShamirProofs.Spec

/-!
# Milestone 3 Proofs: Index Validation, Lagrange Basis, Share Reconstruction & Refresh

Proves totality and exact functional specifications for:
- `core_math::{has_zero, has_duplicate_from, has_duplicate, validate_share_indices}`
- `core_math::compute_lagrange_coefficients_from_indices`
- `core_math::compute_lagrange_basis_at_target` (including equivalence at `target_x = 0`)
- `core_math::{xor_scaled_slice, validate_refresh_metadata, xor_slices_in_place}`
- End-to-end `shamir_reconstruction_correct` and `shamir_proactive_refresh_correct`.
-/

-- ============================================================================
-- Algebraic List / Nodup / Finset product helpers
-- ============================================================================

private theorem gf256_ofU8_inj : Function.Injective GF256.ofU8 := by
  intro a b hab
  exact u8_eq_of_bv (congrArg GF256.bv hab)

private theorem nodup_map_ofU8_iff (l : List U8) :
    (l.map GF256.ofU8).Nodup ↔ l.Nodup :=
  List.nodup_map_iff gf256_ofU8_inj

private theorem mem_map_zero_iff (l : List U8) :
    (0 : GF256) ∈ l.map GF256.ofU8 ↔ 0#u8 ∈ l := by
  simp only [List.mem_map]
  constructor
  · rintro ⟨u, hu, hu0⟩
    have : u = 0#u8 := gf256_ofU8_inj (by simpa [show GF256.ofU8 0#u8 = 0 from GF256.ext rfl] using hu0)
    subst this; exact hu
  · intro h
    exact ⟨0#u8, h, GF256.ext rfl⟩

private theorem list_nodup_iff_forall_lt {α : Type _} (l : List α) :
    l.Nodup ↔ ∀ i j (hi : i < l.length) (hj : j < l.length), i < j → l[i] ≠ l[j] := by
  rw [List.nodup_iff_pairwise_ne, List.pairwise_iff_getElem]

private theorem list_prod_eq_fin_prod (l : List GF256) :
    l.prod = ∏ j : Fin l.length, l[j] := by
  induction l with
  | nil => simp
  | cons a t ih =>
    simp only [List.prod_cons, List.length_cons, Fin.prod_univ_succ,
      Fin.getElem_fin, Fin.val_zero, List.getElem_cons_zero,
      Fin.val_succ, List.getElem_cons_succ, ih]

private theorem gf256_ofU8_eq_zero_iff (u : U8) :
    GF256.ofU8 u = 0 ↔ u = 0#u8 :=
  ⟨fun h => gf256_ofU8_inj (h.trans (GF256.ext rfl).symm),
   fun h => by subst h; exact GF256.ext rfl⟩

private theorem gf256_toU8_ne_zero {x : GF256} (hx : x ≠ 0) :
    GF256.toU8 x ≠ 0#u8 := by
  intro h
  apply hx
  rw [← GF256.ofU8_toU8 x, h]
  exact GF256.ext rfl

-- ============================================================================
-- Share index validation (`has_zero`, `has_duplicate`, `validate_share_indices`)
-- ============================================================================

private theorem has_zero_loop_spec (indices : Slice U8) (i0 : Usize)
    (hi0 : i0.val ≤ indices.length)
    (hprev : ∀ k, k < i0.val → ∀ hk : k < indices.length, indices.val[k] ≠ 0#u8) :
    core_math.has_zero_loop indices i0 ⦃ b => b = decide (0#u8 ∈ indices.val) ⦄ := by
  let measure : Usize → Nat := fun i => indices.length - i.val
  let inv : Usize → Prop :=
    fun i => i.val ≤ indices.length ∧
      ∀ k, k < i.val → ∀ hk : k < indices.length, indices.val[k] ≠ 0#u8
  refine loop.spec_decr_nat measure inv
    (fun b => b = decide (0#u8 ∈ indices.val))
    (fun i1 => core_math.has_zero_loop.body indices i1)
    i0 ?_ ⟨hi0, hprev⟩
  · rintro i ⟨hi, hp⟩
    unfold core_math.has_zero_loop.body
    by_cases hlt : i.val < indices.length
    · have hif : i < Slice.len indices := hlt
      simp only [hif, ↓reduceIte]
      rw [slice_index_eq indices i hlt, bind_ok]
      by_cases hz : (indices.val[i.val]'(by simpa using hlt)) = 0#u8
      · erw [ite_eq_left hz]
        simp only [WP.spec_ok]
        have hmem : 0#u8 ∈ indices.val := hz ▸ List.getElem_mem (by simpa using hlt)
        exact (decide_eq_true hmem).symm
      · erw [ite_eq_right hz]
        have hmax : i.val + 1 ≤ Usize.max := by scalar_tac
        rcases usize_add_eq i 1#usize hmax with ⟨i1, hadd, hi1⟩
        have hi1val : i1.val = i.val + 1 := by simpa using hi1
        rw [hadd, bind_ok]
        simp only [WP.spec_ok]
        refine ⟨⟨by omega, ?_⟩, by change indices.length - i1.val < indices.length - i.val; omega⟩
        intro k hk hkl
        by_cases hki : k < i.val
        · exact hp k hki hkl
        · have keq : k = i.val := by omega
          subst keq
          exact hz
    · have hif : ¬ (i < Slice.len indices) := by simpa using hlt
      simp only [hif, ↓reduceIte, WP.spec_ok]
      have hieq : i.val = indices.length := by omega
      have hnot : 0#u8 ∉ indices.val := by
        intro hmem
        rw [List.mem_iff_getElem] at hmem
        rcases hmem with ⟨k, hk, heq⟩
        have hk' : k < indices.length := hk
        exact hp k (by omega) hk' heq
      exact (decide_eq_false hnot).symm

theorem has_zero_eq (indices : Slice U8) :
    core_math.has_zero indices = ok (decide (0#u8 ∈ indices.val)) :=
  result_spec_eq (has_zero_loop_spec indices 0#usize (by simp) (by intro k hk; scalar_tac))

private theorem has_duplicate_from_loop_spec
    (indices : Slice U8) (start : Usize) (val : U8)
    (hst : start.val ≤ indices.length) :
    core_math.has_duplicate_from_loop indices val start ⦃ b =>
      b = decide (∃ k, ∃ _ : k < indices.length, start.val ≤ k ∧ indices.val[k] = val) ⦄ := by
  let measure : Usize → Nat := fun j => indices.length - j.val
  let inv : Usize → Prop :=
    fun j => start.val ≤ j.val ∧ j.val ≤ indices.length ∧
      ∀ k, start.val ≤ k → k < j.val → ∀ hk : k < indices.length, indices.val[k] ≠ val
  refine loop.spec_decr_nat measure inv _
    (fun j1 => core_math.has_duplicate_from_loop.body indices val j1)
    start ?_ ⟨le_refl _, hst, fun k hk1 hk2 => by omega⟩
  · rintro j ⟨hsj, hj, hp⟩
    unfold core_math.has_duplicate_from_loop.body
    by_cases hlt : j.val < indices.length
    · have hif : j < Slice.len indices := hlt
      simp only [hif, ↓reduceIte]
      rw [slice_index_eq indices j hlt, bind_ok]
      by_cases heq : (indices.val[j.val]'(by simpa using hlt)) = val
      · erw [ite_eq_left heq]
        simp only [WP.spec_ok]
        have hex : ∃ k, ∃ _ : k < indices.length, start.val ≤ k ∧ indices.val[k] = val :=
          ⟨j.val, hlt, hsj, heq⟩
        exact (decide_eq_true hex).symm
      · erw [ite_eq_right heq]
        have hmax : j.val + 1 ≤ Usize.max := by scalar_tac
        rcases usize_add_eq j 1#usize hmax with ⟨j1, hadd, hj1⟩
        have hj1val : j1.val = j.val + 1 := by simpa using hj1
        rw [hadd, bind_ok]
        simp only [WP.spec_ok]
        refine ⟨⟨by omega, by omega, ?_⟩, by change indices.length - j1.val < indices.length - j.val; omega⟩
        intro k hk1 hk2 hkl
        by_cases hkj : k < j.val
        · exact hp k hk1 hkj hkl
        · have keq : k = j.val := by omega
          subst keq
          exact heq
    · have hif : ¬ (j < Slice.len indices) := by simpa using hlt
      simp only [hif, ↓reduceIte, WP.spec_ok]
      have hjeq : j.val = indices.length := by omega
      have hnex : ¬ (∃ k, ∃ _ : k < indices.length, start.val ≤ k ∧ indices.val[k] = val) := by
        rintro ⟨k, hk, hsk, heq⟩
        exact hp k hsk (by omega) hk heq
      exact (decide_eq_false hnex).symm

theorem has_duplicate_from_eq (indices : Slice U8) (start : Usize) (val : U8)
    (hst : start.val ≤ indices.length) :
    core_math.has_duplicate_from indices start val =
      ok (decide (∃ k, ∃ _ : k < indices.length, start.val ≤ k ∧ indices.val[k] = val)) :=
  result_spec_eq (has_duplicate_from_loop_spec indices start val hst)

private theorem has_duplicate_loop_spec (indices : Slice U8) :
    core_math.has_duplicate_loop indices 0#usize ⦃ b =>
      b = !(decide indices.val.Nodup) ⦄ := by
  let measure : Usize → Nat := fun a => indices.length - a.val
  let inv : Usize → Prop :=
    fun a => a.val ≤ indices.length ∧
      ∀ i j (hi : i < indices.length) (hj : j < indices.length),
        i < j → i < a.val → indices.val[i] ≠ indices.val[j]
  refine loop.spec_decr_nat measure inv _
    (fun a1 => core_math.has_duplicate_loop.body indices a1)
    0#usize ?_ ⟨by simp, fun i _ _ _ _ hi0 => by scalar_tac⟩
  · rintro a ⟨ha, hp⟩
    unfold core_math.has_duplicate_loop.body
    by_cases hlt : a.val < indices.length
    · have hif : a < Slice.len indices := hlt
      simp only [hif, ↓reduceIte]
      have hmax : a.val + 1 ≤ Usize.max := by scalar_tac
      rcases usize_add_eq a 1#usize hmax with ⟨a1, hadd, ha1⟩
      have ha1val : a1.val = a.val + 1 := by simpa using ha1
      rw [hadd, bind_ok, slice_index_eq indices a hlt, bind_ok]
      rw [has_duplicate_from_eq indices a1 indices.val[a.val] (by omega), bind_ok]
      by_cases hex : ∃ k, ∃ _ : k < indices.length, a1.val ≤ k ∧ indices.val[k] = indices.val[a.val]
      · simp only [hex, decide_true, ↓reduceIte, WP.spec_ok]
        have hnotnodup : ¬ indices.val.Nodup := by
          intro hnd
          rcases hex with ⟨k, hk, hak, heqk⟩
          have hak' : a.val < k := by simp only [ha1val] at hak; omega
          have hka := (List.Nodup.getElem_inj_iff hnd).mp heqk.symm
          omega
        simp [hnotnodup]
      · simp only [hex, decide_false, Bool.false_eq_true, ↓reduceIte, WP.spec_ok]
        refine ⟨⟨by omega, ?_⟩, by change indices.length - a1.val < indices.length - a.val; omega⟩
        intro i j hi hj hij hia1
        by_cases hia : i < a.val
        · exact hp i j hi hj hij hia
        · have hieq : i = a.val := by omega
          subst hieq
          intro hsame
          apply hex
          exact ⟨j, hj, by omega, hsame.symm⟩
    · have hif : ¬ (a < Slice.len indices) := by simpa using hlt
      simp only [hif, ↓reduceIte, WP.spec_ok]
      have haeq : a.val = indices.length := by omega
      have hnodup : indices.val.Nodup := by
        rw [list_nodup_iff_forall_lt]
        intro i j hi hj hij
        have hi' : i < a.val := by simpa [haeq] using hi
        exact hp i j hi hj hij hi'
      simp [hnodup]

theorem has_duplicate_eq (indices : Slice U8) :
    core_math.has_duplicate indices = ok !(decide indices.val.Nodup) :=
  result_spec_eq (has_duplicate_loop_spec indices)

theorem validate_share_indices_eq (indices : Slice U8) :
    core_math.validate_share_indices indices =
      ok (if 0#u8 ∈ indices.val then
            core.result.Result.Err (core_math.CoreError.InvalidShareIndex 0#u8)
          else if !indices.val.Nodup then
            core.result.Result.Err core_math.CoreError.InvalidShareFormat
          else
            core.result.Result.Ok ()) := by
  unfold core_math.validate_share_indices
  rw [has_zero_eq, bind_ok]
  by_cases hz : 0#u8 ∈ indices.val
  · simp [hz]
  · simp only [hz, decide_false, Bool.false_eq_true, ↓reduceIte]
    rw [has_duplicate_eq, bind_ok]
    by_cases hnd : indices.val.Nodup <;> simp [hnd]

theorem validate_share_indices_ok_iff (indices : Slice U8) :
    core_math.validate_share_indices indices = ok (core.result.Result.Ok ()) ↔
      indicesValidSpec (indices.val.map GF256.ofU8) := by
  rw [validate_share_indices_eq, ok_inj_iff]
  · unfold indicesValidSpec
    rw [mem_map_zero_iff, nodup_map_ofU8_iff]
    by_cases hz : 0#u8 ∈ indices.val <;> by_cases hnd : indices.val.Nodup <;> simp [hz, hnd]
where
  ok_inj_iff {α : Type _} (x y : α) : (ok x : Result α) = ok y ↔ x = y :=
    ⟨ok_inj, fun h => by rw [h]⟩

-- ============================================================================
-- Lagrange product & denominator partial loop helpers
-- ============================================================================

private theorem compute_lagrange_loop0_spec (indices : Slice U8) :
    core_math.compute_lagrange_coefficients_from_indices_loop0 indices 1#u8 0#usize ⦃ p =>
      GF256.ofU8 p = (indices.val.map GF256.ofU8).prod ⦄ := by
  let xs : List GF256 := indices.val.map GF256.ofU8
  let measure : (finite_field.FiniteField × Usize) → Nat := fun s => indices.length - s.2.val
  let inv : (finite_field.FiniteField × Usize) → Prop :=
    fun (p, k) => k.val ≤ indices.length ∧ GF256.ofU8 p = (xs.take k.val).prod
  refine loop.spec_decr_nat measure inv _
    (fun (p1, k1) =>
      core_math.compute_lagrange_coefficients_from_indices_loop0.body indices p1 k1)
    (1#u8, 0#usize) ?_ ⟨by simp, by simp [xs, show GF256.ofU8 1#u8 = 1 from GF256.ext rfl]⟩
  · rintro ⟨p, k⟩ ⟨hk, hp⟩
    dsimp only
    unfold core_math.compute_lagrange_coefficients_from_indices_loop0.body
    by_cases hlt : k.val < indices.length
    · have hif : k < Slice.len indices := hlt
      simp only [hif, ↓reduceIte]
      rw [slice_index_eq indices k hlt, bind_ok, FiniteField_new_eq, bind_ok,
        FiniteField_mul_eq, bind_ok]
      have hmax : k.val + 1 ≤ Usize.max := by scalar_tac
      rcases usize_add_eq k 1#usize hmax with ⟨k1, hadd, hk1⟩
      have hk1val : k1.val = k.val + 1 := by simpa using hk1
      rw [hadd, bind_ok]
      simp only [WP.spec_ok]
      refine ⟨⟨by omega, ?_⟩, by change indices.length - k1.val < indices.length - k.val; omega⟩
      have htake :
          xs.take k1.val = xs.take k.val ++ [GF256.ofU8 indices.val[k.val]] := by
        have hkxs : k.val < xs.length := by simpa [xs] using hlt
        rw [hk1val, List.take_succ_eq_append_getElem hkxs]
        simp [xs, List.getElem_map]
        rfl
      rw [htake, List.prod_append, List.prod_singleton, ← hp]
      simp only [GF256.ofU8_toU8]
      rfl
    · have hif : ¬ (k < Slice.len indices) := by simpa using hlt
      simp only [hif, ↓reduceIte, WP.spec_ok]
      have hkeq : k.val = indices.length := by omega
      have htake : xs.take k.val = xs := by
        apply List.take_of_length_le
        simp [xs, hkeq]
      rwa [htake] at hp

private def lagrangeNumPartial (xs : List GF256) (t : GF256) (i : Fin xs.length) (bound : Nat) :
    GF256 :=
  ∏ m : Fin xs.length, if m.val < bound ∧ i ≠ m then t + xs[m] else 1

private def lagrangeDenPartial (xs : List GF256) (i : Fin xs.length) (bound : Nat) : GF256 :=
  ∏ m : Fin xs.length, if m.val < bound ∧ i ≠ m then xs[i] + xs[m] else 1

private theorem lagrangePartial_zero (f : Fin n → GF256) :
    (∏ m : Fin n, if m.val < 0 ∧ i ≠ m then f m else 1) = 1 := by
  simp

private theorem lagrangePartial_full {n : Nat} (i : Fin n) (f : Fin n → GF256) :
    (∏ m : Fin n, if m.val < n ∧ i ≠ m then f m else 1) =
      ∏ m : Fin n, if i ≠ m then f m else 1 := by
  refine Finset.prod_congr rfl fun m _ => ?_
  simp [m.isLt]

private theorem lagrangePartial_succ {n : Nat} (i : Fin n) (f : Fin n → GF256)
    (j : Nat) (hj : j < n) :
    (∏ m : Fin n, if m.val < j + 1 ∧ i ≠ m then f m else 1) =
      (∏ m : Fin n, if m.val < j ∧ i ≠ m then f m else 1) *
        (if i.val ≠ j then f ⟨j, hj⟩ else 1) := by
  let jf : Fin n := ⟨j, hj⟩
  rw [← Finset.mul_prod_erase Finset.univ
      (fun m : Fin n => if m.val < j + 1 ∧ i ≠ m then f m else 1) (Finset.mem_univ jf)]
  rw [← Finset.mul_prod_erase Finset.univ
      (fun m : Fin n => if m.val < j ∧ i ≠ m then f m else 1) (Finset.mem_univ jf)]
  have hj1 : (if jf.val < j + 1 ∧ i ≠ jf then f jf else 1) =
      if i.val ≠ j then f jf else 1 := by
    have : jf.val < j + 1 := by dsimp [jf]; omega
    have hne : i ≠ jf ↔ i.val ≠ j := by simp [jf, Fin.ext_iff]
    simp [this, hne]
  have hj0 : (if jf.val < j ∧ i ≠ jf then f jf else 1) = 1 := by
    have : ¬ (jf.val < j) := by dsimp [jf]; omega
    simp [this]
  have hrest :
      (∏ m ∈ Finset.univ.erase jf, if m.val < j + 1 ∧ i ≠ m then f m else 1) =
        ∏ m ∈ Finset.univ.erase jf, if m.val < j ∧ i ≠ m then f m else 1 := by
    refine Finset.prod_congr rfl fun m hm => ?_
    have hmj : m.val ≠ j := fun h => Finset.ne_of_mem_erase hm (Fin.ext h)
    have hlt : m.val < j + 1 ↔ m.val < j := by omega
    simp [hlt]
  rw [hj1, hj0, hrest, one_mul, mul_comm]

private theorem compute_lagrange_loop1_loop0_spec
    (indices : Slice U8) (i : Usize) (hi : i.val < indices.length) :
    core_math.compute_lagrange_coefficients_from_indices_loop1_loop0
      indices i indices.val[i.val] 1#u8 0#usize ⦃ den =>
        GF256.ofU8 den = lagrangeDen (indices.val.map GF256.ofU8) ⟨i.val, by simpa using hi⟩ ⦄ := by
  let xs : List GF256 := indices.val.map GF256.ofU8
  let ifin : Fin xs.length := ⟨i.val, by simpa [xs] using hi⟩
  let measure : (finite_field.FiniteField × Usize) → Nat := fun s => indices.length - s.2.val
  let inv : (finite_field.FiniteField × Usize) → Prop :=
    fun (den, j) => j.val ≤ indices.length ∧ GF256.ofU8 den = lagrangeDenPartial xs ifin j.val
  refine loop.spec_decr_nat measure inv _
    (fun (den1, j1) =>
      core_math.compute_lagrange_coefficients_from_indices_loop1_loop0.body
        indices i indices.val[i.val] den1 j1)
    (1#u8, 0#usize) ?_ ⟨by simp, by
      dsimp only [lagrangeDenPartial]
      simp only [show (0#usize).val = 0 from rfl, lagrangePartial_zero]
      exact GF256.ext rfl⟩
  · rintro ⟨den, j⟩ ⟨hj, hden⟩
    dsimp only
    unfold core_math.compute_lagrange_coefficients_from_indices_loop1_loop0.body
    by_cases hlt : j.val < indices.length
    · have hif : j < Slice.len indices := hlt
      simp only [hif, ↓reduceIte]
      have hmax : j.val + 1 ≤ Usize.max := by scalar_tac
      rcases usize_add_eq j 1#usize hmax with ⟨j1, hadd, hj1⟩
      have hj1val : j1.val = j.val + 1 := by simpa using hj1
      by_cases hij : i = j
      · have hne : (i != j) = false := by simp [hij]
        simp only [hne, Bool.false_eq_true, ↓reduceIte, bind_ok]
        rw [hadd, bind_ok]
        simp only [WP.spec_ok]
        refine ⟨⟨by omega, ?_⟩, by change indices.length - j1.val < indices.length - j.val; omega⟩
        rw [hj1val]
        have hjlen : j.val < xs.length := by simpa [xs] using hlt
        dsimp only [lagrangeDenPartial] at hden ⊢
        rw [lagrangePartial_succ ifin _ j.val hjlen]
        have hival : ifin.val = j.val := by dsimp [ifin]; rw [hij]
        simp [hden, hival]
      · have hne : (i != j) = true := by simp [hij]
        have hivalne : i.val ≠ j.val := fun h => hij (usize_eq_of_bv (BitVec.eq_of_toNat_eq h))
        simp only [hne, ↓reduceIte]
        rw [slice_index_eq indices j hlt, bind_ok, FiniteField_new_eq, bind_ok,
          FiniteField_add_eq, bind_ok, FiniteField_mul_eq, bind_ok, hadd, bind_ok]
        simp only [WP.spec_ok, GF256.ofU8_toU8]
        refine ⟨⟨by omega, ?_⟩, by change indices.length - j1.val < indices.length - j.val; omega⟩
        rw [hj1val]
        have hjlen : j.val < xs.length := by simpa [xs] using hlt
        dsimp only [lagrangeDenPartial] at hden ⊢
        rw [lagrangePartial_succ ifin _ j.val hjlen, ← hden]
        have hifinne : ifin.val ≠ j.val := hivalne
        simp [hifinne, xs, ifin, List.getElem_map]
    · have hif : ¬ (j < Slice.len indices) := by simpa using hlt
      simp only [hif, ↓reduceIte, WP.spec_ok]
      have hjeq : j.val = indices.length := by omega
      rw [hden, hjeq]
      dsimp only [lagrangeDenPartial, lagrangeDen]
      have hlen : xs.length = indices.length := by simp [xs]
      rw [← hlen]
      exact lagrangePartial_full ifin _

private theorem compute_lagrange_loop1_spec
    (indices : Slice U8)
    (hvalid : indicesValidSpec (indices.val.map GF256.ofU8))
    (p1 : U8) (hp1 : GF256.ofU8 p1 = (indices.val.map GF256.ofU8).prod) :
    core_math.compute_lagrange_coefficients_from_indices_loop1
      1#u8 indices p1 (alloc.vec.Vec.new finite_field.FiniteField) 0#usize ⦃ res =>
        ∃ coeffs : alloc.vec.Vec finite_field.FiniteField,
          res = core.result.Result.Ok coeffs ∧
          coeffs.val =
            (List.finRange indices.length).map (fun idx =>
              GF256.toU8 (lagrangeBasisAt (indices.val.map GF256.ofU8) 0
                ⟨idx.val, by simp⟩)) ⦄ := by
  let xs : List GF256 := indices.val.map GF256.ofU8
  let specAt : Fin indices.length → finite_field.FiniteField :=
    fun idx => GF256.toU8 (lagrangeBasisAt xs 0 ⟨idx.val, by simp [xs]⟩)
  let measure : (alloc.vec.Vec finite_field.FiniteField × Usize) → Nat :=
    fun s => indices.length - s.2.val
  let inv : (alloc.vec.Vec finite_field.FiniteField × Usize) → Prop :=
    fun (coeffs, i) => i.val ≤ indices.length ∧
      coeffs.val = ((List.finRange indices.length).take i.val).map specAt
  refine loop.spec_decr_nat measure inv _
    (fun (coeffs1, i1) =>
      core_math.compute_lagrange_coefficients_from_indices_loop1.body
        1#u8 indices p1 coeffs1 i1)
    (alloc.vec.Vec.new finite_field.FiniteField, 0#usize) ?_
    ⟨by simp, by simp [alloc.vec.Vec.new]⟩
  · rintro ⟨coeffs, i⟩ ⟨hi, hcoeffs⟩
    dsimp only
    unfold core_math.compute_lagrange_coefficients_from_indices_loop1.body
    by_cases hlt : i.val < indices.length
    · have hif : i < Slice.len indices := hlt
      simp only [hif, ↓reduceIte]
      rw [slice_index_eq indices i hlt, bind_ok, FiniteField_new_eq, bind_ok]
      have hxi_ne0 : (indices.val[i.val] : finite_field.FiniteField) ≠ 0#u8 := by
        intro hzero
        apply hvalid.1
        rw [mem_map_zero_iff]
        exact hzero ▸ List.getElem_mem hlt
      erw [FiniteField_inverse_eq, ite_eq_right hxi_ne0, bind_ok]
      simp only [FiniteField_mul_eq, bind_ok]
      have hden_spec := compute_lagrange_loop1_loop0_spec indices i hlt
      rcases result_spec_exists hden_spec with ⟨den, hden_eq, hden_val⟩
      rw [hden_eq, bind_ok]
      have hden_nz : (den : finite_field.FiniteField) ≠ 0#u8 := by
        intro hzero
        have : GF256.ofU8 den = 0 := (gf256_ofU8_eq_zero_iff den).mpr hzero
        rw [hden_val] at this
        exact lagrangeDen_ne_zero xs hvalid.2 ⟨i.val, by simpa [xs] using hlt⟩ this
      erw [FiniteField_inverse_eq, ite_eq_right hden_nz, bind_ok]
      spec_split as hsp
      · cases hsp
      · rcases Option.some.inj hsp with rfl
        have hlen_coeffs : coeffs.length < Usize.max := by
          have hlen_eq : coeffs.length = i.val := by
            rw [alloc.vec.Vec.length, hcoeffs, List.length_map, List.length_take,
              List.length_finRange, Nat.min_eq_left hi]
          scalar_tac
        rcases vec_push_eq coeffs _ hlen_coeffs with ⟨coeffs1, hpush, hcoeffs1⟩
        rw [hpush, bind_ok]
        have hmax : i.val + 1 ≤ Usize.max := by scalar_tac
        rcases usize_add_eq i 1#usize hmax with ⟨i1, hadd, hi1⟩
        have hi1val : i1.val = i.val + 1 := by simpa using hi1
        rw [hadd, bind_ok]
        simp only [WP.spec_ok]
        refine ⟨⟨by omega, ?_⟩, by change indices.length - i1.val < indices.length - i.val; omega⟩
        have htake :
            ((List.finRange indices.length).take i1.val).map specAt =
              ((List.finRange indices.length).take i.val).map specAt ++
                [specAt ⟨i.val, hlt⟩] := by
          rw [hi1val]
          have hlt_fr : i.val < (List.finRange indices.length).length := by simpa using hlt
          rw [List.take_succ_eq_append_getElem hlt_fr, List.map_append]
          simp
        rw [hcoeffs1, hcoeffs, htake]
        apply congrArg (List.append (((List.finRange indices.length).take i.val).map specAt))
        apply congrArg (fun x => [x])
        apply congrArg GF256.toU8
        simp only [GF256.ofU8_toU8, hp1, list_prod_eq_fin_prod]
        rw [hden_val]
        have hnz : ∀ x ∈ xs, x ≠ 0 := by
          intro x hx hzero
          exact hvalid.1 (hzero ▸ hx)
        have hnum0 := lagrangeNum_zero_eq_prod_mul_inv xs hnz ⟨i.val, by simpa [xs] using hlt⟩
        change ((∏ k : Fin xs.length, xs[k]) * (GF256.ofU8 indices.val[i.val])⁻¹) *
            (lagrangeDen xs ⟨i.val, _⟩)⁻¹ =
          lagrangeBasisAt xs 0 ⟨i.val, _⟩
        have hxi_map : GF256.ofU8 indices.val[i.val] = xs[(⟨i.val, by simpa [xs] using hlt⟩ : Fin xs.length)] := by
          simp [xs, List.getElem_map]; rfl
        rw [hxi_map, hnum0]
        rfl
    · have hif : ¬ (i < Slice.len indices) := by simpa using hlt
      simp only [hif, ↓reduceIte, WP.spec_ok]
      refine ⟨coeffs, rfl, ?_⟩
      have hieq : i.val = indices.length := by omega
      rw [hcoeffs, hieq, List.take_of_length_le (by simp)]

theorem compute_lagrange_coefficients_from_indices_spec (indices : Slice U8) :
    if 0#u8 ∈ indices.val then
      core_math.compute_lagrange_coefficients_from_indices indices =
        ok (core.result.Result.Err (core_math.CoreError.InvalidShareIndex 0#u8))
    else if !indices.val.Nodup then
      core_math.compute_lagrange_coefficients_from_indices indices =
        ok (core.result.Result.Err core_math.CoreError.InvalidShareFormat)
    else
      ∃ coeffs : alloc.vec.Vec finite_field.FiniteField,
        core_math.compute_lagrange_coefficients_from_indices indices =
          ok (core.result.Result.Ok coeffs) ∧
        coeffs.val =
          (List.finRange indices.length).map (fun idx =>
            GF256.toU8 (lagrangeBasisAt (indices.val.map GF256.ofU8) 0
              ⟨idx.val, by simp⟩)) := by
  unfold core_math.compute_lagrange_coefficients_from_indices
  rw [validate_share_indices_eq, bind_ok]
  by_cases hz : 0#u8 ∈ indices.val
  · simp [hz, core_result_try_branch_err, core_result_from_residual_err]
  · simp only [hz, ↓reduceIte]
    by_cases hnd : indices.val.Nodup
    · simp only [hnd, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte,
        core_result_try_branch_ok, bind_ok]
      rw [FiniteField_new_eq, bind_ok]
      rcases result_spec_exists (compute_lagrange_loop0_spec indices) with ⟨p1, hp1eq, hp1val⟩
      rw [hp1eq, bind_ok]
      have hvalid : indicesValidSpec (indices.val.map GF256.ofU8) := by
        unfold indicesValidSpec
        rw [mem_map_zero_iff, nodup_map_ofU8_iff]
        exact ⟨hz, hnd⟩
      dsimp only [alloc.vec.Vec.with_capacity] at *
      rcases result_spec_exists (compute_lagrange_loop1_spec indices hvalid p1 hp1val) with
        ⟨res, hreseq, coeffs, hok, hvals⟩
      rw [hreseq, hok]
      exact ⟨coeffs, rfl, hvals⟩
    · simp [hnd, core_result_try_branch_err, core_result_from_residual_err]

-- ============================================================================
-- `compute_lagrange_basis_at_target` & agreement with `target_x = 0`
-- ============================================================================

private theorem compute_lagrange_basis_loop0_loop0_spec
    (indices : Slice U8) (target_x : U8) (i : Usize) (hi : i.val < indices.length) :
    core_math.compute_lagrange_basis_at_target_loop0_loop0
      indices target_x i indices.val[i.val] 1#u8 1#u8 0#usize ⦃ pair =>
        GF256.ofU8 pair.1 =
          lagrangeNum (indices.val.map GF256.ofU8) (GF256.ofU8 target_x) ⟨i.val, by simpa using hi⟩ ∧
        GF256.ofU8 pair.2 =
          lagrangeDen (indices.val.map GF256.ofU8) ⟨i.val, by simpa using hi⟩ ⦄ := by
  let xs : List GF256 := indices.val.map GF256.ofU8
  let ifin : Fin xs.length := ⟨i.val, by simpa [xs] using hi⟩
  let t : GF256 := GF256.ofU8 target_x
  let measure : (finite_field.FiniteField × finite_field.FiniteField × Usize) → Nat :=
    fun s => indices.length - s.2.2.val
  let inv : (finite_field.FiniteField × finite_field.FiniteField × Usize) → Prop :=
    fun (num, den, j) =>
      j.val ≤ indices.length ∧
      GF256.ofU8 num = lagrangeNumPartial xs t ifin j.val ∧
      GF256.ofU8 den = lagrangeDenPartial xs ifin j.val
  refine loop.spec_decr_nat measure inv _
    (fun (num1, den1, j1) =>
      core_math.compute_lagrange_basis_at_target_loop0_loop0.body
        indices target_x i indices.val[i.val] num1 den1 j1)
    (1#u8, 1#u8, 0#usize) ?_
    ⟨by simp,
     by dsimp only [lagrangeNumPartial]
        simp only [show (0#usize).val = 0 from rfl, lagrangePartial_zero]
        exact GF256.ext rfl,
     by dsimp only [lagrangeDenPartial]
        simp only [show (0#usize).val = 0 from rfl, lagrangePartial_zero]
        exact GF256.ext rfl⟩
  · rintro ⟨num, den, j⟩ ⟨hj, hnum, hden⟩
    dsimp only
    by_cases hlt : j.val < indices.length
    · have hif : j < Slice.len indices := hlt
      have hmax : j.val + 1 ≤ Usize.max := by scalar_tac
      rcases usize_add_eq j 1#usize hmax with ⟨j1, hadd, hj1⟩
      have hj1val : j1.val = j.val + 1 := by simpa using hj1
      by_cases hij : i = j
      · have hne : (i != j) = false := by simp [hij]
        have hbody :
            core_math.compute_lagrange_basis_at_target_loop0_loop0.body
              indices target_x i indices.val[i.val] num den j =
            ok (cont (num, den, j1)) := by
          unfold core_math.compute_lagrange_basis_at_target_loop0_loop0.body
          simp only [hif, hne, ↓reduceIte, Bool.false_eq_true, bind_ok]
          trans (Std.bind (j + 1#usize) fun j1 => ok (cont (num, den, j1)))
          · rfl
          · rw [hadd, bind_ok]
        rw [hbody, WP.spec_ok]
        refine ⟨⟨by omega, ?_, ?_⟩, by change indices.length - j1.val < indices.length - j.val; omega⟩
        · rw [hj1val]
          have hjlen : j.val < xs.length := by simpa [xs] using hlt
          dsimp only [lagrangeNumPartial] at hnum ⊢
          rw [lagrangePartial_succ ifin _ j.val hjlen]
          have hival : ifin.val = j.val := by dsimp [ifin]; rw [hij]
          simp [hnum, hival]
        · rw [hj1val]
          have hjlen : j.val < xs.length := by simpa [xs] using hlt
          dsimp only [lagrangeDenPartial] at hden ⊢
          rw [lagrangePartial_succ ifin _ j.val hjlen]
          have hival : ifin.val = j.val := by dsimp [ifin]; rw [hij]
          simp [hden, hival]
      · have hne : (i != j) = true := by simp [hij]
        have hivalne : i.val ≠ j.val := fun h => hij (usize_eq_of_bv (BitVec.eq_of_toNat_eq h))
        let num2 : U8 := (GF256.ofU8 num * (GF256.ofU8 target_x + GF256.ofU8 indices.val[j.val])).toU8
        let den2 : U8 := (GF256.ofU8 den * (GF256.ofU8 indices.val[i.val] + GF256.ofU8 indices.val[j.val])).toU8
        have hbody :
            core_math.compute_lagrange_basis_at_target_loop0_loop0.body
              indices target_x i indices.val[i.val] num den j =
            ok (cont (num2, den2, j1)) := by
          unfold core_math.compute_lagrange_basis_at_target_loop0_loop0.body
          simp only [hif, hne, ↓reduceIte]
          rw [slice_index_eq indices j hlt, bind_ok, FiniteField_new_eq, bind_ok,
            FiniteField_add_eq, bind_ok, FiniteField_mul_eq, bind_ok,
            FiniteField_add_eq, bind_ok, FiniteField_mul_eq, bind_ok]
          simp only [GF256.ofU8_toU8, bind_ok]
          trans (Std.bind (j + 1#usize) fun j1 => ok (cont (num2, den2, j1)))
          · rfl
          · rw [hadd, bind_ok]
        rw [hbody, WP.spec_ok]
        refine ⟨⟨by omega, ?_, ?_⟩, by change indices.length - j1.val < indices.length - j.val; omega⟩
        · rw [hj1val]
          have hjlen : j.val < xs.length := by simpa [xs] using hlt
          dsimp only [lagrangeNumPartial] at hnum ⊢
          rw [lagrangePartial_succ ifin _ j.val hjlen, ← hnum]
          have hifinne : ifin.val ≠ j.val := hivalne
          simp [num2, GF256.ofU8_toU8, hifinne, xs, t, List.getElem_map]
          exact Or.inl rfl
        · rw [hj1val]
          have hjlen : j.val < xs.length := by simpa [xs] using hlt
          dsimp only [lagrangeDenPartial] at hden ⊢
          rw [lagrangePartial_succ ifin _ j.val hjlen, ← hden]
          have hifinne : ifin.val ≠ j.val := hivalne
          simp [den2, GF256.ofU8_toU8, hifinne, xs, ifin, List.getElem_map]
          exact Or.inl rfl
    · unfold core_math.compute_lagrange_basis_at_target_loop0_loop0.body
      have hif : ¬ (j < Slice.len indices) := by simpa using hlt
      simp only [hif, ↓reduceIte, WP.spec_ok]
      have hjeq : j.val = indices.length := by omega
      have hlen : xs.length = indices.length := by simp [xs]
      refine ⟨?_, ?_⟩
      · rw [hnum, hjeq]
        dsimp only [lagrangeNumPartial, lagrangeNum]
        rw [← hlen]
        exact lagrangePartial_full ifin _
      · rw [hden, hjeq]
        dsimp only [lagrangeDenPartial, lagrangeDen]
        rw [← hlen]
        exact lagrangePartial_full ifin _

private theorem compute_lagrange_basis_loop0_spec
    (indices : Slice U8) (target_x : U8)
    (hvalid : indicesValidSpec (indices.val.map GF256.ofU8)) :
    core_math.compute_lagrange_basis_at_target_loop0
      indices target_x (alloc.vec.Vec.new finite_field.FiniteField) 0#usize ⦃ res =>
        ∃ coeffs : alloc.vec.Vec finite_field.FiniteField,
          res = core.result.Result.Ok coeffs ∧
          coeffs.val =
            (List.finRange indices.length).map (fun idx =>
              GF256.toU8 (lagrangeBasisAt (indices.val.map GF256.ofU8) (GF256.ofU8 target_x)
                ⟨idx.val, by simp⟩)) ⦄ := by
  let xs : List GF256 := indices.val.map GF256.ofU8
  let specAt : Fin indices.length → finite_field.FiniteField :=
    fun idx => GF256.toU8 (lagrangeBasisAt xs (GF256.ofU8 target_x) ⟨idx.val, by simp [xs]⟩)
  let measure : (alloc.vec.Vec finite_field.FiniteField × Usize) → Nat :=
    fun s => indices.length - s.2.val
  let inv : (alloc.vec.Vec finite_field.FiniteField × Usize) → Prop :=
    fun (basis, i) => i.val ≤ indices.length ∧
      basis.val = ((List.finRange indices.length).take i.val).map specAt
  refine loop.spec_decr_nat measure inv _
    (fun (basis1, i1) =>
      core_math.compute_lagrange_basis_at_target_loop0.body indices target_x basis1 i1)
    (alloc.vec.Vec.new finite_field.FiniteField, 0#usize) ?_
    ⟨by simp, by simp [alloc.vec.Vec.new]⟩
  · rintro ⟨basis, i⟩ ⟨hi, hbasis⟩
    dsimp only
    by_cases hlt : i.val < indices.length
    · have hif : i < Slice.len indices := hlt
      rcases result_spec_exists (compute_lagrange_basis_loop0_loop0_spec indices target_x i hlt) with
        ⟨⟨num1, den⟩, hloop0eq, hnum1, hden⟩
      have hden_nz : (den : finite_field.FiniteField) ≠ 0#u8 := by
        intro hzero
        have : GF256.ofU8 den = 0 := (gf256_ofU8_eq_zero_iff den).mpr hzero
        rw [hden] at this
        exact lagrangeDen_ne_zero xs hvalid.2 ⟨i.val, by simpa [xs] using hlt⟩ this
      let ff : finite_field.FiniteField := (GF256.ofU8 num1 * (GF256.ofU8 den)⁻¹).toU8
      have hlen_basis : basis.length < Usize.max := by
        have hlen_eq : basis.length = i.val := by
          rw [alloc.vec.Vec.length, hbasis, List.length_map, List.length_take,
            List.length_finRange, Nat.min_eq_left hi]
        scalar_tac
      rcases vec_push_eq basis ff hlen_basis with ⟨basis1, hpush, hbasis1⟩
      have hmax : i.val + 1 ≤ Usize.max := by scalar_tac
      rcases usize_add_eq i 1#usize hmax with ⟨i1, hadd, hi1⟩
      have hi1val : i1.val = i.val + 1 := by simpa using hi1
      have hbody :
          core_math.compute_lagrange_basis_at_target_loop0.body indices target_x basis i =
          ok (cont (basis1, i1)) := by
        unfold core_math.compute_lagrange_basis_at_target_loop0.body
        simp only [hif, ↓reduceIte]
        rw [slice_index_eq indices i hlt, bind_ok, FiniteField_new_eq, bind_ok,
          FiniteField_new_eq, bind_ok, hloop0eq, bind_ok]
        trans (Std.bind (finite_field.FiniteField.inverse den) fun o =>
          match o with
          | none => ok (done (core.result.Result.Err core_math.CoreError.InvalidShareFormat))
          | some inv =>
            Std.bind (finite_field.FiniteField.Insts.CoreOpsArithMulFiniteFieldFiniteField.mul num1 inv) fun ff1 =>
            Std.bind (alloc.vec.Vec.push basis ff1) fun basis1 =>
            Std.bind (i + 1#usize) fun i3 =>
            ok (cont (basis1, i3)))
        · rfl
        · erw [FiniteField_inverse_eq, ite_eq_right hden_nz, bind_ok]
          trans (Std.bind (finite_field.FiniteField.Insts.CoreOpsArithMulFiniteFieldFiniteField.mul num1
              (GF256.toU8 (GF256.ofU8 den)⁻¹)) fun ff1 =>
            Std.bind (alloc.vec.Vec.push basis ff1) fun basis1 =>
            Std.bind (i + 1#usize) fun i3 =>
            ok (cont (basis1, i3)))
          · rfl
          · simp only [FiniteField_mul_eq, bind_ok, GF256.ofU8_toU8]
            change Std.bind (alloc.vec.Vec.push basis ff) _ = _
            rw [hpush, bind_ok, hadd, bind_ok]
      rw [hbody, WP.spec_ok]
      refine ⟨⟨by omega, ?_⟩, by change indices.length - i1.val < indices.length - i.val; omega⟩
      have htake :
          ((List.finRange indices.length).take i1.val).map specAt =
            ((List.finRange indices.length).take i.val).map specAt ++ [specAt ⟨i.val, hlt⟩] := by
        rw [hi1val]
        have hlt_fr : i.val < (List.finRange indices.length).length := by simpa using hlt
        rw [List.take_succ_eq_append_getElem hlt_fr, List.map_append]
        simp
      rw [hbasis1, hbasis, htake]
      apply congrArg (List.append (((List.finRange indices.length).take i.val).map specAt))
      apply congrArg (fun x => [x])
      dsimp only [ff, specAt]
      apply congrArg GF256.toU8
      rw [hnum1, hden]
      rfl
    · unfold core_math.compute_lagrange_basis_at_target_loop0.body
      have hif : ¬ (i < Slice.len indices) := by simpa using hlt
      simp only [hif, ↓reduceIte, WP.spec_ok]
      refine ⟨basis, rfl, ?_⟩
      have hieq : i.val = indices.length := by omega
      rw [hbasis, hieq, List.take_of_length_le (by simp)]

theorem compute_lagrange_basis_at_target_spec (indices : Slice U8) (target_x : U8) :
    if 0#u8 ∈ indices.val then
      core_math.compute_lagrange_basis_at_target indices target_x =
        ok (core.result.Result.Err (core_math.CoreError.InvalidShareIndex 0#u8))
    else if !indices.val.Nodup then
      core_math.compute_lagrange_basis_at_target indices target_x =
        ok (core.result.Result.Err core_math.CoreError.InvalidShareFormat)
    else
      ∃ coeffs : alloc.vec.Vec finite_field.FiniteField,
        core_math.compute_lagrange_basis_at_target indices target_x =
          ok (core.result.Result.Ok coeffs) ∧
        coeffs.val =
          (List.finRange indices.length).map (fun idx =>
            GF256.toU8 (lagrangeBasisAt (indices.val.map GF256.ofU8) (GF256.ofU8 target_x)
              ⟨idx.val, by simp⟩)) := by
  unfold core_math.compute_lagrange_basis_at_target
  rw [validate_share_indices_eq, bind_ok]
  by_cases hz : 0#u8 ∈ indices.val
  · simp [hz, core_result_try_branch_err, core_result_from_residual_err]
  · simp only [hz, ↓reduceIte]
    by_cases hnd : indices.val.Nodup
    · simp only [hnd, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte,
        core_result_try_branch_ok, bind_ok]
      rw [FiniteField_new_eq, bind_ok]
      have hvalid : indicesValidSpec (indices.val.map GF256.ofU8) := by
        unfold indicesValidSpec
        rw [mem_map_zero_iff, nodup_map_ofU8_iff]
        exact ⟨hz, hnd⟩
      dsimp only [alloc.vec.Vec.with_capacity] at *
      rcases result_spec_exists (compute_lagrange_basis_loop0_spec indices target_x hvalid) with
        ⟨res, hreseq, coeffs, hok, hvals⟩
      rw [hreseq, hok]
      exact ⟨coeffs, rfl, hvals⟩
    · simp [hnd, core_result_try_branch_err, core_result_from_residual_err]

theorem compute_lagrange_basis_at_target_zero_eq (indices : Slice U8) :
    core_math.compute_lagrange_basis_at_target indices 0#u8 =
      core_math.compute_lagrange_coefficients_from_indices indices := by
  have h1 := compute_lagrange_basis_at_target_spec indices 0#u8
  have h2 := compute_lagrange_coefficients_from_indices_spec indices
  by_cases hz : 0#u8 ∈ indices.val
  · simp only [hz, ↓reduceIte] at h1 h2
    rw [h1, h2]
  · simp only [hz, ↓reduceIte] at h1 h2
    by_cases hnd : indices.val.Nodup
    · simp only [hnd, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at h1 h2
      rcases h1 with ⟨c1, hc1, hv1⟩
      rcases h2 with ⟨c2, hc2, hv2⟩
      have h0 : GF256.ofU8 0#u8 = 0 := GF256.ext rfl
      rw [h0] at hv1
      have hceqv : c1 = c2 := alloc.vec.Vec.ext _ _ (hv1.trans hv2.symm)
      rw [hc1, hc2, hceqv]
    · simp only [hnd, decide_false, Bool.not_false, ↓reduceIte] at h1 h2
      rw [h1, h2]

-- ============================================================================
-- `xor_scaled_slice`, `validate_refresh_metadata`, and `xor_slices_in_place`
-- ============================================================================

private theorem slice_zero_len_eq {α : Type _} (s s1 : Slice α)
    (hval : s1.val = s.val.slice 0 s.length) : s1 = s := by
  apply Slice.ext
  rw [hval]
  apply List.ext_getElem (by simp_lists; simp)
  intro i hi1 hi2
  simp_lists

private theorem setSlice_zero_eq {α : Type _} (s s' : Slice α) (hlen : s'.length = s.length) :
    s.val.setSlice! 0 s'.val = s'.val := by
  have hlen_lhs : (s.setSlice! 0 s'.val).val.length = s'.val.length := by
    change (s.setSlice! 0 s'.val).length = s'.length
    rw [Slice.setSlice!_length, hlen]
  rw [← Slice.setSlice!_val]
  apply List.ext_getElem hlen_lhs
  intro k hk1 hk2
  have hk_s : k < s.length := by
    have : k < (s.setSlice! 0 s'.val).length := hk1
    rwa [Slice.setSlice!_length] at this
  have hk_lhs := Slice.setSlice!_getElem_middle s s'.val 0 k ⟨Nat.zero_le k, hk2, hk_s⟩
  change (s.setSlice! 0 s'.val)[k] = s'.val[k]
  rw [hk_lhs]
  simp

private theorem xor_scaled_slice_loop_spec
    (out0 : Slice U8) (coeff : finite_field.FiniteField) (share_data : Slice U8)
    (hlen : out0.length = share_data.length) :
    core_math.xor_scaled_slice_loop coeff (Slice.len out0) out0 share_data 0#usize ⦃ out1 =>
      out1.length = out0.length ∧
      ∀ k (hk : k < out0.length) (hk1 : k < out1.length) (hks : k < share_data.length),
        out1.val[k]'hk1 = out0.val[k] ^^^
          GF256.toU8 (GF256.ofU8 coeff * GF256.ofU8 (share_data.val[k]'hks)) ⦄ := by
  let measure : (Slice U8 × Usize) → Nat := fun s => out0.length - s.2.val
  let inv : (Slice U8 × Usize) → Prop :=
    fun (out, i) =>
      i.val ≤ out0.length ∧
      out.length = out0.length ∧
      (∀ k, k < i.val → ∀ hk : k < out0.length, ∀ hk' : k < out.length, ∀ hks : k < share_data.length,
        out.val[k]'hk' = out0.val[k] ^^^
          GF256.toU8 (GF256.ofU8 coeff * GF256.ofU8 (share_data.val[k]'hks))) ∧
      (∀ k, i.val ≤ k → ∀ hk : k < out0.length, ∀ hk' : k < out.length,
        out.val[k]'hk' = out0.val[k])
  refine loop.spec_decr_nat measure inv _
    (fun (out1, i1) => core_math.xor_scaled_slice_loop.body coeff (Slice.len out0) share_data out1 i1)
    (out0, 0#usize) ?_
    ⟨by simp, rfl, fun k hk => by scalar_tac, fun k _ _ _ => rfl⟩
  · rintro ⟨out, i⟩ ⟨hi, houtlen, hdone, hrest⟩
    dsimp only
    unfold core_math.xor_scaled_slice_loop.body
    by_cases hlt : i.val < out0.length
    · have hif : i < Slice.len out0 := hlt
      simp only [hif, ↓reduceIte]
      have hlt_share : i.val < share_data.length := by simpa [hlen] using hlt
      have hlt_out : i.val < out.length := by simpa [houtlen] using hlt
      rw [slice_index_eq share_data i hlt_share, bind_ok,
        FiniteField_new_eq, bind_ok, FiniteField_mul_eq, bind_ok,
        slice_index_eq out i hlt_out, bind_ok]
      simp only [lift, bind_ok]
      rw [slice_update_eq out i _ hlt_out, bind_ok]
      have hmax : i.val + 1 ≤ Usize.max := by scalar_tac
      rcases usize_add_eq i 1#usize hmax with ⟨i1, hadd, hi1⟩
      have hi1val : i1.val = i.val + 1 := by simpa using hi1
      rw [hadd, bind_ok]
      simp only [WP.spec_ok]
      refine ⟨⟨by omega, by simp [houtlen], ?_, ?_⟩,
        by change out0.length - i1.val < out0.length - i.val; omega⟩
      · intro k hk hkl hk' hks
        by_cases hki : k < i.val
        · have hk_old : k < out.length := by simpa [houtlen] using hkl
          simp only [Slice.set_val_eq, List.getElem_set_ne (show i.val ≠ k by omega)]
          exact hdone k hki hkl hk_old hks
        · have keq : k = i.val := by omega
          subst keq
          have hprev := hrest i.val (le_refl _) hkl hlt_out
          simp only [Slice.set_val_eq, List.getElem_set_self, hprev]
      · intro k hki hkl hk'
        have hk_old : k < out.length := by simpa [houtlen] using hkl
        simp only [Slice.set_val_eq, List.getElem_set_ne (show i.val ≠ k by omega)]
        exact hrest k (by omega) hkl hk_old
    · have hif : ¬ (i < Slice.len out0) := by simpa [Slice.len] using hlt
      simp only [hif, ↓reduceIte, WP.spec_ok]
      have hieq : i.val = out0.length := by omega
      refine ⟨houtlen, fun k hk hk1 hks => ?_⟩
      exact hdone k (by omega) hk hk1 hks

theorem xor_scaled_slice_eq
    (out : Slice U8) (coeff : finite_field.FiniteField) (share_data : Slice U8) :
    if out.length ≠ share_data.length then
      core_math.xor_scaled_slice out coeff share_data =
        ok (core.result.Result.Err core_math.CoreError.InconsistentShareLength, out)
    else
      ∃ out' : Slice U8,
        core_math.xor_scaled_slice out coeff share_data =
          ok (core.result.Result.Ok (), out') ∧
        out'.length = out.length ∧
        ∀ k (hk : k < out.length) (hk' : k < out'.length) (hks : k < share_data.length),
          out'.val[k]'hk' = out.val[k] ^^^
            GF256.toU8 (GF256.ofU8 coeff * GF256.ofU8 (share_data.val[k]'hks)) := by
  unfold core_math.xor_scaled_slice
  by_cases hne : out.length ≠ share_data.length
  · have hif : Slice.len out != Slice.len share_data := by
      simp [Slice.len, hne]
    simp [hne, hif]
  · simp only [hne, ↓reduceIte]
    have heq : out.length = share_data.length := by omega
    have hif : ¬ (Slice.len out != Slice.len share_data) := by
      simp [Slice.len, heq]
    simp only [hif]
    have hle_out : (Slice.len out).val ≤ out.length := by simp [Slice.len]
    have hle_share : (Slice.len out).val ≤ share_data.length := by simp [Slice.len, heq]
    rcases result_spec_exists
        (core.slice.index.SliceIndexRangeToUsizeSlice.index_mut.step_spec
          { «end» := Slice.len out } out hle_out) with
      ⟨⟨out1, index_mut_back⟩, hidx_mut_eq, hout1_val, _, hback⟩
    have hout1_eq : out1 = out := slice_zero_len_eq out out1 (by simpa [Slice.len] using hout1_val)
    rcases result_spec_exists
        (core.slice.index.SliceIndexRangeToUsizeSlice.index.step_spec
          { «end» := Slice.len out } share_data hle_share) with
      ⟨share_data1, hidx_eq, hsd1_val, _⟩
    have hsd1_eq : share_data1 = share_data :=
      slice_zero_len_eq share_data share_data1 (by simpa [Slice.len, heq] using hsd1_val)
    rcases result_spec_exists (xor_scaled_slice_loop_spec out coeff share_data heq) with
      ⟨out', hout'eq, hout'len, hout'get⟩
    have hout_back_eq : index_mut_back out' = out' := by
      apply Slice.ext
      rw [hback out', setSlice_zero_eq out out' hout'len]
    refine ⟨out', ?_, hout'len, fun k hk hk' hks => hout'get k hk hk' hks⟩
    change Std.bind
      (core.slice.index.SliceIndexRangeToUsizeSlice.index_mut { «end» := Slice.len out } out) _ = _
    rw [hidx_mut_eq, bind_ok]
    change Std.bind
      (core.slice.index.SliceIndexRangeToUsizeSlice.index { «end» := Slice.len out } share_data) _ = _
    rw [hidx_eq, bind_ok, hout1_eq, hsd1_eq, hout'eq, bind_ok, hout_back_eq]

theorem validate_refresh_metadata_eq
    (target delta : core_math.ShareMeta) (target_len delta_len : Usize) :
    core_math.validate_refresh_metadata target delta target_len delta_len =
      ok (if target.index ≠ delta.index then
            core.result.Result.Err (core_math.CoreError.InvalidShareIndex delta.index)
          else if target.threshold ≠ delta.threshold ∨
                  target.total_shares ≠ delta.total_shares ∨
                  target.integrity_check ≠ delta.integrity_check ∨
                  target.compression ≠ delta.compression then
            core.result.Result.Err core_math.CoreError.InvalidShareFormat
          else if delta_len ≠ target_len then
            core.result.Result.Err core_math.CoreError.InconsistentShareLength
          else
            core.result.Result.Ok ()) := by
  unfold core_math.validate_refresh_metadata
  by_cases hi : target.index = delta.index <;>
    by_cases ht : target.threshold = delta.threshold <;>
    by_cases hts : target.total_shares = delta.total_shares <;>
    by_cases hic : target.integrity_check = delta.integrity_check <;>
    by_cases hcp : target.compression = delta.compression <;>
    by_cases hlen : delta_len = target_len <;>
    simp [hi, ht, hts, hic, hcp, hlen]

private theorem xor_slices_in_place_loop_spec
    (dst0 delta : Slice U8) (hlen : dst0.length = delta.length) :
    core_math.xor_slices_in_place_loop (Slice.len dst0) dst0 delta 0#usize ⦃ dst1 =>
      dst1.length = dst0.length ∧
      ∀ k (hk : k < dst0.length) (hk1 : k < dst1.length) (hkd : k < delta.length),
        dst1.val[k]'hk1 = dst0.val[k] ^^^ (delta.val[k]'hkd) ⦄ := by
  let measure : (Slice U8 × Usize) → Nat := fun s => dst0.length - s.2.val
  let inv : (Slice U8 × Usize) → Prop :=
    fun (dst, i) =>
      i.val ≤ dst0.length ∧
      dst.length = dst0.length ∧
      (∀ k, k < i.val → ∀ hk : k < dst0.length, ∀ hk' : k < dst.length, ∀ hkd : k < delta.length,
        dst.val[k]'hk' = dst0.val[k] ^^^ (delta.val[k]'hkd)) ∧
      (∀ k, i.val ≤ k → ∀ hk : k < dst0.length, ∀ hk' : k < dst.length,
        dst.val[k]'hk' = dst0.val[k])
  refine loop.spec_decr_nat measure inv _
    (fun (dst1, i1) => core_math.xor_slices_in_place_loop.body (Slice.len dst0) delta dst1 i1)
    (dst0, 0#usize) ?_
    ⟨by simp, rfl, fun k hk => by scalar_tac, fun k _ _ _ => rfl⟩
  · rintro ⟨dst, i⟩ ⟨hi, hdstlen, hdone, hrest⟩
    dsimp only
    unfold core_math.xor_slices_in_place_loop.body
    by_cases hlt : i.val < dst0.length
    · have hif : i < Slice.len dst0 := hlt
      simp only [hif, ↓reduceIte]
      have hlt_delta : i.val < delta.length := by simpa [hlen] using hlt
      have hlt_dst : i.val < dst.length := by simpa [hdstlen] using hlt
      rw [slice_index_eq delta i hlt_delta, bind_ok,
        slice_index_eq dst i hlt_dst, bind_ok]
      simp only [lift, bind_ok]
      rw [slice_update_eq dst i _ hlt_dst, bind_ok]
      have hmax : i.val + 1 ≤ Usize.max := by scalar_tac
      rcases usize_add_eq i 1#usize hmax with ⟨i1, hadd, hi1⟩
      have hi1val : i1.val = i.val + 1 := by simpa using hi1
      rw [hadd, bind_ok]
      simp only [WP.spec_ok]
      refine ⟨⟨by omega, by simp [hdstlen], ?_, ?_⟩,
        by change dst0.length - i1.val < dst0.length - i.val; omega⟩
      · intro k hk hkl hk' hkd
        by_cases hki : k < i.val
        · have hk_old : k < dst.length := by simpa [hdstlen] using hkl
          simp only [Slice.set_val_eq, List.getElem_set_ne (show i.val ≠ k by omega)]
          exact hdone k hki hkl hk_old hkd
        · have keq : k = i.val := by omega
          subst keq
          have hprev := hrest i.val (le_refl _) hkl hlt_dst
          simp only [Slice.set_val_eq, List.getElem_set_self, hprev]
      · intro k hki hkl hk'
        have hk_old : k < dst.length := by simpa [hdstlen] using hkl
        simp only [Slice.set_val_eq, List.getElem_set_ne (show i.val ≠ k by omega)]
        exact hrest k (by omega) hkl hk_old
    · have hif : ¬ (i < Slice.len dst0) := by simpa [Slice.len] using hlt
      simp only [hif, ↓reduceIte, WP.spec_ok]
      have hieq : i.val = dst0.length := by omega
      refine ⟨hdstlen, fun k hk hk1 hkd => ?_⟩
      exact hdone k (by omega) hk hk1 hkd

theorem xor_slices_in_place_eq (dst delta : Slice U8) :
    if dst.length ≠ delta.length then
      core_math.xor_slices_in_place dst delta =
        ok (core.result.Result.Err core_math.CoreError.InconsistentShareLength, dst)
    else
      ∃ dst' : Slice U8,
        core_math.xor_slices_in_place dst delta =
          ok (core.result.Result.Ok (), dst') ∧
        dst'.length = dst.length ∧
        ∀ k (hk : k < dst.length) (hk' : k < dst'.length) (hkd : k < delta.length),
          dst'.val[k]'hk' = dst.val[k] ^^^ (delta.val[k]'hkd) := by
  unfold core_math.xor_slices_in_place
  by_cases hne : dst.length ≠ delta.length
  · have hif : Slice.len dst != Slice.len delta := by simp [Slice.len, hne]
    simp [hne, hif]
  · simp only [hne, ↓reduceIte]
    have heq : dst.length = delta.length := by omega
    have hif : ¬ (Slice.len dst != Slice.len delta) := by simp [Slice.len, heq]
    simp only [hif]
    have hle_dst : (Slice.len dst).val ≤ dst.length := by simp [Slice.len]
    have hle_delta : (Slice.len dst).val ≤ delta.length := by simp [Slice.len, heq]
    rcases result_spec_exists
        (core.slice.index.SliceIndexRangeToUsizeSlice.index_mut.step_spec
          { «end» := Slice.len dst } dst hle_dst) with
      ⟨⟨dst1, index_mut_back⟩, hidx_mut_eq, hdst1_val, _, hback⟩
    have hdst1_eq : dst1 = dst := slice_zero_len_eq dst dst1 (by simpa [Slice.len] using hdst1_val)
    rcases result_spec_exists
        (core.slice.index.SliceIndexRangeToUsizeSlice.index.step_spec
          { «end» := Slice.len dst } delta hle_delta) with
      ⟨delta1, hidx_eq, hdel1_val, _⟩
    have hdel1_eq : delta1 = delta :=
      slice_zero_len_eq delta delta1 (by simpa [Slice.len, heq] using hdel1_val)
    rcases result_spec_exists (xor_slices_in_place_loop_spec dst delta heq) with
      ⟨dst', hdst'eq, hdst'len, hdst'get⟩
    have hdst_back_eq : index_mut_back dst' = dst' := by
      apply Slice.ext
      rw [hback dst', setSlice_zero_eq dst dst' hdst'len]
    refine ⟨dst', ?_, hdst'len, fun k hk hk' hkd => hdst'get k hk hk' hkd⟩
    change Std.bind
      (core.slice.index.SliceIndexRangeToUsizeSlice.index_mut { «end» := Slice.len dst } dst) _ = _
    rw [hidx_mut_eq, bind_ok]
    change Std.bind
      (core.slice.index.SliceIndexRangeToUsizeSlice.index { «end» := Slice.len dst } delta) _ = _
    rw [hidx_eq, bind_ok, hdst1_eq, hdel1_eq, hdst'eq, bind_ok, hdst_back_eq]

-- ============================================================================
-- End-to-End Shamir Reconstruction & Proactive Refresh Theorems
-- ============================================================================

/-- Folds `core_math.xor_scaled_slice` over `(coeffs, shares)` starting from `out`,
    matching the sequential reconstruction accumulation loop in `src/shamir.rs`. -/
def foldXorScaled
    (coeffs : List finite_field.FiniteField)
    (shares : List (Slice U8))
    (out : Slice U8) :
    Result (core.result.Result Unit core_math.CoreError × Slice U8) :=
  match coeffs, shares with
  | [], [] => ok (core.result.Result.Ok (), out)
  | c :: cs, s :: ss => do
    let (res, out1) ← core_math.xor_scaled_slice out c s
    match res with
    | core.result.Result.Ok _ => foldXorScaled cs ss out1
    | core.result.Result.Err e => ok (core.result.Result.Err e, out1)
  | _, _ => ok (core.result.Result.Err core_math.CoreError.InvalidShareFormat, out)

private theorem foldXorScaled_eq_dot
    (coeffs : List finite_field.FiniteField)
    (shares : List (Slice U8))
    (out0 : Slice U8)
    (hlen_list : coeffs.length = shares.length)
    (hlen_shares : ∀ s ∈ shares, s.length = out0.length) :
    ∃ out' : Slice U8,
      foldXorScaled coeffs shares out0 = ok (core.result.Result.Ok (), out') ∧
      out'.length = out0.length ∧
      ∀ b (hb : b < out0.length) (hb' : b < out'.length),
        GF256.ofU8 (out'.val[b]'hb') =
          GF256.ofU8 out0.val[b] +
            ∑ i : Fin coeffs.length,
              GF256.ofU8 coeffs[i] *
                GF256.ofU8 ((shares[i.val]'(by omega)).val[b]'(by
                  have hi_sh : i.val < shares.length := by rw [← hlen_list]; exact i.isLt
                  have hs := hlen_shares _ (List.getElem_mem hi_sh)
                  simpa [hs] using hb)) := by
  induction coeffs generalizing shares out0 with
  | nil =>
    cases shares with
    | nil =>
      refine ⟨out0, rfl, rfl, fun b hb _ => by simp⟩
    | cons _ _ => simp at hlen_list
  | cons c cs ih =>
    cases shares with
    | nil => simp at hlen_list
    | cons s ss =>
      simp only [List.length_cons, Nat.succ.injEq] at hlen_list
      have hs_len : out0.length = s.length := (hlen_shares s List.mem_cons_self).symm
      have hxor := xor_scaled_slice_eq out0 c s
      have hnot : ¬ (out0.length ≠ s.length) := fun h => h hs_len
      simp only [hnot, ↓reduceIte] at hxor
      rcases hxor with ⟨out1, hout1eq, hout1len, hout1get⟩
      have hlen_ss : ∀ s' ∈ ss, s'.length = out1.length := fun s' hs' =>
        (hlen_shares s' (List.mem_cons_of_mem _ hs')).trans hout1len.symm
      rcases ih ss out1 hlen_list hlen_ss with ⟨out', hout'eq, hout'len, hout'get⟩
      refine ⟨out', ?_, hout'len.trans hout1len, fun b hb hb' => ?_⟩
      · unfold foldXorScaled
        rw [hout1eq, bind_ok]
        exact hout'eq
      · have hb1 : b < out1.length := by simpa [hout1len] using hb
        have hbs : b < s.length := by simpa [hs_len] using hb
        have hg := hout'get b hb1 hb'
        have hstep : GF256.ofU8 (out1.val[b]'hb1) =
            GF256.ofU8 out0.val[b] + GF256.ofU8 c * GF256.ofU8 (s.val[b]'hbs) := by
          have hxor_gf : ∀ x y : U8, GF256.ofU8 (x ^^^ y) = GF256.ofU8 x + GF256.ofU8 y :=
            fun _ _ => rfl
          rw [hout1get b hb hb1 hbs, hxor_gf, GF256.ofU8_toU8]
        rw [hg, hstep]
        simp only [List.length_cons, Fin.sum_univ_succ, Fin.getElem_fin, Fin.val_zero,
          List.getElem_cons_zero, Fin.val_succ, List.getElem_cons_succ]
        ring

/-- **Fundamental Theorem of Shamir Secret Sharing Reconstruction**:
Given any secret `secret : Slice U8` of length `L ≤ Usize.max`, any threshold
parameter encoded by per-byte polynomial coefficient slices `polyCoeffs : List (Slice U8)`
(`polyCoeffs.length = L`, each of degree `< k = indices.length`), and any share
indices `indices : Slice U8` that are all nonzero and distinct (`0#u8 ∉ indices.val ∧ indices.val.Nodup`):
evaluating each byte of each share via `core_math.eval_poly_horner`, computing the
Lagrange weights via `core_math.compute_lagrange_coefficients_from_indices indices`,
and accumulating `core_math.xor_scaled_slice` from an all-zero buffer reconstructs `secret`
exactly byte-for-byte with zero panics and zero errors. -/
theorem shamir_reconstruction_correct
    (secret : Slice U8)
    (indices : Slice U8)
    (hvalid : 0#u8 ∉ indices.val ∧ indices.val.Nodup)
    (polyCoeffs : List (Slice U8))
    (hpoly_len : polyCoeffs.length = secret.length)
    (hdeg : ∀ p ∈ polyCoeffs, p.length < indices.length)
    (shares : List (Slice U8))
    (hshares_len : shares.length = indices.length)
    (hshare_lens : ∀ i : Fin indices.length, (shares[i.val]'(by omega)).length = secret.length)
    (hshare_bytes : ∀ (i : Fin indices.length) (b : Fin secret.length),
      core_math.eval_poly_horner secret.val[b] (polyCoeffs[b.val]'(by omega)) indices.val[i] =
        ok ((shares[i.val]'(by omega)).val[b.val]'(by
          simp [hshare_lens i]))) :
    ∃ (lambdas : alloc.vec.Vec finite_field.FiniteField) (out' : Slice U8),
      core_math.compute_lagrange_coefficients_from_indices indices =
        ok (core.result.Result.Ok lambdas) ∧
      foldXorScaled lambdas.val shares
        (Slice.from (List.replicate secret.length 0#u8) (by simp [secret.property])) =
          ok (core.result.Result.Ok (), out') ∧
      out' = secret := by
  have hlag := compute_lagrange_coefficients_from_indices_spec indices
  simp only [hvalid.1, hvalid.2, ↓reduceIte] at hlag
  rcases hlag with ⟨lambdas, hlameq, hlamvals⟩
  let zeroOut : Slice U8 :=
    Slice.from (List.replicate secret.length 0#u8) (by simp [secret.property])
  have hzlen : zeroOut.length = secret.length := by simp [zeroOut]
  have hlam_len : lambdas.val.length = shares.length := by
    rw [hlamvals, List.length_map, List.length_finRange, hshares_len]
  have hlen_sh : ∀ s ∈ shares, s.length = zeroOut.length := by
    intro s hs
    rw [List.mem_iff_getElem] at hs
    rcases hs with ⟨i, hi, rfl⟩
    exact (hshare_lens ⟨i, by omega⟩).trans hzlen.symm
  rcases foldXorScaled_eq_dot lambdas.val shares zeroOut hlam_len hlen_sh with
    ⟨out', hfold, hout'len, hout'get⟩
  refine ⟨lambdas, out', hlameq, hfold, ?_⟩
  apply Slice.ext_getElem (hout'len.trans hzlen)
  intro b hb1 hb2
  apply gf256_ofU8_inj
  have hbz : b < zeroOut.length := by simpa [hzlen] using hb2
  have hdot := hout'get b hbz hb1
  have hz0 : GF256.ofU8 (zeroOut.val[b]'hbz) = 0 := by
    simp [zeroOut, List.getElem_replicate]
    exact GF256.ext rfl
  rw [hz0, zero_add] at hdot
  change GF256.ofU8 out'.val[b] = GF256.ofU8 secret.val[b]
  rw [hdot]
  let xs : List GF256 := indices.val.map GF256.ofU8
  let cs : List GF256 := (polyCoeffs[b]'(by omega)).val.map GF256.ofU8
  have hcs_deg : cs.length < xs.length := by
    simpa [cs, xs] using hdeg _ (List.getElem_mem (by omega))
  have hmath := shamir_reconstruct_math xs ((nodup_map_ofU8_iff _).mpr hvalid.2)
    (GF256.ofU8 secret.val[b]) cs hcs_deg
  have hlen_fin : lambdas.val.length = xs.length := by
    rw [hlamvals, List.length_map, List.length_finRange]
    simp [xs]
  rw [← hmath]
  refine Finset.sum_bij (fun i _ => ⟨i.val, by omega⟩)
    (fun _ _ => Finset.mem_univ _)
    (fun a₁ a₂ _ _ h => Fin.ext (by simpa using congrArg Fin.val h))
    (fun j _ => ⟨⟨j.val, by omega⟩, Finset.mem_univ _, Fin.ext rfl⟩)
    fun i _ => ?_
  have hlami : GF256.ofU8 lambdas.val[i] = lagrangeBasisAt xs 0 ⟨i.val, by omega⟩ := by
    simp [hlamvals, xs]
  have hev := hshare_bytes ⟨i.val, by omega⟩ ⟨b, hb2⟩
  rw [eval_poly_horner_eq] at hev
  have hsheq : GF256.ofU8 ((shares[i.val]'(by omega)).val[b]'(by
      simpa [hshare_lens ⟨i.val, by omega⟩] using hb2)) =
      evalPolySpec (GF256.ofU8 secret.val[b]) cs (xs[i.val]'(by rw [← hlen_fin]; exact i.isLt)) := by
    have hinv := congrArg GF256.ofU8 (ok_inj hev).symm
    simpa [cs, xs, List.getElem_map] using hinv
  rw [hlami, hsheq]
  rfl

/-- **Proactive Share Refresh Preservation Theorem**:
Adding zero-secret degree `< k` polynomial shares via `core_math.validate_refresh_metadata`
and `core_math.xor_slices_in_place` preserves share length and reconstructs the
exact same secret `secret` via `compute_lagrange_coefficients_from_indices` + `foldXorScaled`. -/
theorem shamir_proactive_refresh_correct
    (secret : Slice U8)
    (indices : Slice U8)
    (hvalid : 0#u8 ∉ indices.val ∧ indices.val.Nodup)
    (polyCoeffs deltaCoeffs : List (Slice U8))
    (hpoly_len : polyCoeffs.length = secret.length)
    (hdelta_len : deltaCoeffs.length = secret.length)
    (hdegP : ∀ p ∈ polyCoeffs, p.length < indices.length)
    (hdegQ : ∀ q ∈ deltaCoeffs, q.length < indices.length)
    (shares deltas : List (Slice U8))
    (hshares_len : shares.length = indices.length)
    (hdeltas_len : deltas.length = indices.length)
    (shareMetas deltaMetas : List core_math.ShareMeta)
    (hsm_len : shareMetas.length = indices.length)
    (hdm_len : deltaMetas.length = indices.length)
    (hmeta_match : ∀ (i : Fin indices.length),
      shareMetas[i.val]'(by omega) = deltaMetas[i.val]'(by omega))
    (hshare_lens : ∀ i : Fin indices.length, (shares[i.val]'(by omega)).length = secret.length)
    (hshare_bytes : ∀ (i : Fin indices.length) (b : Fin secret.length),
      core_math.eval_poly_horner secret.val[b] (polyCoeffs[b.val]'(by omega)) indices.val[i] =
        ok ((shares[i.val]'(by omega)).val[b.val]'(by
          simp [hshare_lens i])))
    (hdelta_lens : ∀ i : Fin indices.length, (deltas[i.val]'(by omega)).length = secret.length)
    (hdelta_bytes : ∀ (i : Fin indices.length) (b : Fin secret.length),
      core_math.eval_poly_horner 0#u8 (deltaCoeffs[b.val]'(by omega)) indices.val[i] =
        ok ((deltas[i.val]'(by omega)).val[b.val]'(by
          simp [hdelta_lens i]))) :
    (∀ (i : Fin indices.length),
      core_math.validate_refresh_metadata
        (shareMetas[i.val]'(by omega)) (deltaMetas[i.val]'(by omega))
        (Slice.len (shares[i.val]'(by omega))) (Slice.len (deltas[i.val]'(by omega))) =
          ok (core.result.Result.Ok ())) ∧
    ∃ (refreshed : List (Slice U8))
      (lambdas : alloc.vec.Vec finite_field.FiniteField) (out' : Slice U8),
      refreshed.length = indices.length ∧
      (∀ (i : Fin indices.length) (hri : i.val < refreshed.length),
        core_math.xor_slices_in_place
          (shares[i.val]'(by omega)) (deltas[i.val]'(by omega)) =
            ok (core.result.Result.Ok (), refreshed[i.val]'hri)) ∧
      core_math.compute_lagrange_coefficients_from_indices indices =
        ok (core.result.Result.Ok lambdas) ∧
      foldXorScaled lambdas.val refreshed
        (Slice.from (List.replicate secret.length 0#u8) (by simp [secret.property])) =
          ok (core.result.Result.Ok (), out') ∧
      out' = secret := by
  have hmeta_ok : ∀ (i : Fin indices.length),
      core_math.validate_refresh_metadata
        (shareMetas[i.val]'(by omega)) (deltaMetas[i.val]'(by omega))
        (Slice.len (shares[i.val]'(by omega))) (Slice.len (deltas[i.val]'(by omega))) =
          ok (core.result.Result.Ok ()) := by
    intro i
    rw [validate_refresh_metadata_eq, hmeta_match i]
    have hsl := hshare_lens i
    have hdl := hdelta_lens i
    have hlen_eq : Slice.len (deltas[i.val]'(by omega)) = Slice.len (shares[i.val]'(by omega)) := by
      apply usize_eq_of_bv
      apply BitVec.eq_of_toNat_eq
      change (deltas[i.val]'(by omega)).length = (shares[i.val]'(by omega)).length
      omega
    simp [hlen_eq]
  have hrefreshed_each : ∀ (i : Fin indices.length),
      ∃ r : Slice U8,
        core_math.xor_slices_in_place
          (shares[i.val]'(by omega)) (deltas[i.val]'(by omega)) =
            ok (core.result.Result.Ok (), r) ∧
        r.length = secret.length ∧
        ∀ b (hb : b < secret.length) (hbr : b < r.length)
          (hbs : b < (shares[i.val]'(by omega)).length)
          (hbd : b < (deltas[i.val]'(by omega)).length),
          r.val[b]'hbr =
            (shares[i.val]'(by omega)).val[b]'hbs ^^^
              (deltas[i.val]'(by omega)).val[b]'hbd := by
    intro i
    have hx := xor_slices_in_place_eq (shares[i.val]'(by omega)) (deltas[i.val]'(by omega))
    have hsl := hshare_lens i
    have hdl := hdelta_lens i
    have hne : ¬ ((shares[i.val]'(by omega)).length ≠ (deltas[i.val]'(by omega)).length) := by omega
    simp only [hne, ↓reduceIte] at hx
    rcases hx with ⟨r, hreq, hrlen, hrget⟩
    exact ⟨r, hreq, hrlen.trans hsl, fun b hb hbr hbs hbd => hrget b hbs hbr hbd⟩
  let refreshed : List (Slice U8) :=
    (List.finRange indices.length).map fun i => (hrefreshed_each i).choose
  have hlag := compute_lagrange_coefficients_from_indices_spec indices
  simp only [hvalid.1, hvalid.2, ↓reduceIte] at hlag
  rcases hlag with ⟨lambdas, hlameq, hlamvals⟩
  let zeroOut : Slice U8 :=
    Slice.from (List.replicate secret.length 0#u8) (by simp [secret.property])
  have hzlen : zeroOut.length = secret.length := by simp [zeroOut]
  have hlam_len : lambdas.val.length = refreshed.length := by
    simp [refreshed, hlamvals]
  have hlen_ref : ∀ s ∈ refreshed, s.length = zeroOut.length := by
    intro s hs
    simp only [refreshed, List.mem_map, List.mem_finRange] at hs
    rcases hs with ⟨i, _, rfl⟩
    exact (hrefreshed_each i).choose_spec.2.1.trans hzlen.symm
  rcases foldXorScaled_eq_dot lambdas.val refreshed zeroOut hlam_len hlen_ref with
    ⟨out', hfold, hout'len, hout'get⟩
  refine ⟨hmeta_ok, refreshed, lambdas, out', by simp [refreshed], ?_, hlameq, hfold, ?_⟩
  · intro i hri
    have := (hrefreshed_each i).choose_spec.1
    simpa [refreshed] using this
  · apply Slice.ext_getElem (hout'len.trans hzlen)
    intro b hb1 hb2
    apply gf256_ofU8_inj
    have hbz : b < zeroOut.length := by simpa [hzlen] using hb2
    have hdot := hout'get b hbz hb1
    have hz0 : GF256.ofU8 (zeroOut.val[b]'hbz) = 0 := by
      simp [zeroOut, List.getElem_replicate]
      exact GF256.ext rfl
    rw [hz0, zero_add] at hdot
    change GF256.ofU8 out'.val[b] = GF256.ofU8 secret.val[b]
    rw [hdot]
    let xs : List GF256 := indices.val.map GF256.ofU8
    let cs : List GF256 := (polyCoeffs[b]'(by omega)).val.map GF256.ofU8
    let ds : List GF256 := (deltaCoeffs[b]'(by omega)).val.map GF256.ofU8
    have hcs_deg : cs.length < xs.length := by
      simpa [cs, xs] using hdegP _ (List.getElem_mem (by omega))
    have hds_deg : ds.length < xs.length := by
      simpa [ds, xs] using hdegQ _ (List.getElem_mem (by omega))
    have hmath := shamir_refresh_math xs ((nodup_map_ofU8_iff _).mpr hvalid.2)
      (GF256.ofU8 secret.val[b]) cs ds hcs_deg hds_deg
    have hlen_fin : lambdas.val.length = xs.length := by
      rw [hlamvals, List.length_map, List.length_finRange]
      simp [xs]
    rw [← hmath]
    refine Finset.sum_bij (fun i _ => ⟨i.val, by omega⟩)
      (fun _ _ => Finset.mem_univ _)
      (fun a₁ a₂ _ _ h => Fin.ext (by simpa using congrArg Fin.val h))
      (fun j _ => ⟨⟨j.val, by omega⟩, Finset.mem_univ _, Fin.ext rfl⟩)
      fun i _ => ?_
    have hxs_len : xs.length = indices.length := by simp [xs]
    have hlami : GF256.ofU8 lambdas.val[i] = lagrangeBasisAt xs 0 ⟨i.val, by omega⟩ := by
      simp [hlamvals, xs]
    have hr_spec := (hrefreshed_each ⟨i.val, by omega⟩).choose_spec
    have hbr_choose : b < (hrefreshed_each ⟨i.val, by omega⟩).choose.length := by
      simpa [hr_spec.2.1] using hb2
    have hbs : b < (shares[i.val]'(by omega)).length := by
      simpa [hshare_lens ⟨i.val, by omega⟩] using hb2
    have hbd : b < (deltas[i.val]'(by omega)).length := by
      simpa [hdelta_lens ⟨i.val, by omega⟩] using hb2
    have hrget := hr_spec.2.2 b hb2 hbr_choose hbs hbd
    have hevP := hshare_bytes ⟨i.val, by omega⟩ ⟨b, hb2⟩
    have hevQ := hdelta_bytes ⟨i.val, by omega⟩ ⟨b, hb2⟩
    rw [eval_poly_horner_eq] at hevP hevQ
    have hs_eq : GF256.ofU8 ((shares[i.val]'(by omega)).val[b]'hbs) =
        evalPolySpec (GF256.ofU8 secret.val[b]) cs (xs[i.val]'(by rw [← hlen_fin]; exact i.isLt)) := by
      simpa [cs, xs, List.getElem_map] using congrArg GF256.ofU8 (ok_inj hevP).symm
    have hd_eq : GF256.ofU8 ((deltas[i.val]'(by omega)).val[b]'hbd) =
        evalPolySpec 0 ds (xs[i.val]'(by rw [← hlen_fin]; exact i.isLt)) := by
      have h0ff : GF256.ofU8 0#u8 = 0 := GF256.ext rfl
      simpa [ds, xs, List.getElem_map, h0ff] using congrArg GF256.ofU8 (ok_inj hevQ).symm
    have hri_len : i.val < refreshed.length := by
      have hi_idx : i.val < indices.length := by
        rw [← hxs_len, ← hlen_fin]
        exact i.isLt
      simpa [refreshed] using hi_idx
    have href_eq :
        GF256.ofU8 ((refreshed[i.val]'hri_len).val[b]'(by
          simpa [refreshed, hr_spec.2.1] using hb2)) =
          evalPolySpec (GF256.ofU8 secret.val[b]) cs (xs[i.val]'(by rw [← hlen_fin]; exact i.isLt)) +
            evalPolySpec 0 ds (xs[i.val]'(by rw [← hlen_fin]; exact i.isLt)) := by
      have hxor_u8 : GF256.ofU8 ((shares[i.val]'(by omega)).val[b]'hbs ^^^
          (deltas[i.val]'(by omega)).val[b]'hbd) =
          GF256.ofU8 ((shares[i.val]'(by omega)).val[b]'hbs) +
          GF256.ofU8 ((deltas[i.val]'(by omega)).val[b]'hbd) := rfl
      simpa [refreshed, hrget, hs_eq, hd_eq] using hxor_u8
    rw [hlami, href_eq]
    rfl

end ShamirProofs.Proofs
