module
public import Aeneas
public import ShamirProofs.Generated.Types
public import ShamirProofs.Generated.Funs
public import ShamirProofs.Spec.GF256
public import ShamirProofs.Spec.Polynomial
public import ShamirProofs.Proofs.Common
public import ShamirProofs.Proofs.FiniteField

@[expose] public section

namespace ShamirProofs.Proofs

open Aeneas Aeneas.Std Result ControlFlow Error
open shamir_share
open ShamirProofs.Spec

/-!
# Milestone 2: Horner Polynomial Evaluation Proofs

Proves totality (panic-freedom for all `coeffs : Slice U8`, including empty),
functional equivalence against `evalPolySpec` and Mathlib `Polynomial GF256`,
constant-term recovery at `x = 0`, and XOR-linearity over `core_math::eval_poly_horner`.
-/

private theorem eval_poly_horner_loop_spec
    (coeffs : Slice U8) (x : U8)
    (hne : 0 < coeffs.length) :
    ∀ (idx0 : Usize) (acc0 : U8),
      ∀ (hidx0 : idx0.val < coeffs.length),
      GF256.ofU8 acc0 =
        evalPolySpec
          (GF256.ofU8 coeffs.val[idx0.val])
          ((coeffs.val.map GF256.ofU8).drop (idx0.val + 1))
          (GF256.ofU8 x) →
      core_math.eval_poly_horner_loop coeffs x idx0 acc0 ⦃ res =>
        GF256.ofU8 res =
          evalPolySpec
            (GF256.ofU8 coeffs.val[0])
            ((coeffs.val.map GF256.ofU8).drop 1)
            (GF256.ofU8 x) ⦄ := by
  intro idx0 acc0 hidx0 hacc0
  let measure : (Usize × finite_field.FiniteField) → Nat := fun s => s.1.val
  let inv : (Usize × finite_field.FiniteField) → Prop :=
    fun (idx, acc) =>
      ∃ hidx : idx.val < coeffs.length,
        GF256.ofU8 acc =
          evalPolySpec
            (GF256.ofU8 coeffs.val[idx.val])
            ((coeffs.val.map GF256.ofU8).drop (idx.val + 1))
            (GF256.ofU8 x)
  refine loop.spec_decr_nat measure inv _
    (fun (idx1, acc1) =>
      core_math.eval_poly_horner_loop.body coeffs x idx1 acc1)
    (idx0, acc0) ?_ ⟨hidx0, hacc0⟩
  · rintro ⟨idx, acc⟩ ⟨hidx, hacc⟩
    dsimp only
    unfold core_math.eval_poly_horner_loop.body
    by_cases hgt : 0 < idx.val
    · have hif : idx > 0#usize := hgt
      simp only [hif, ↓reduceIte]
      rcases usize_sub_eq idx 1#usize (by scalar_tac) with ⟨idx1, hsub, hidx1⟩
      have h1lt : idx1.val < coeffs.length := by rw [hidx1]; scalar_tac
      rw [hsub, bind_ok]
      rw [slice_index_eq coeffs idx1 h1lt, bind_ok]
      rw [FiniteField_new_eq, bind_ok, FiniteField_mul_eq, bind_ok,
        FiniteField_add_eq, bind_ok]
      simp only [WP.spec_ok, GF256.ofU8_toU8]
      refine ⟨⟨h1lt, ?_⟩, ?_⟩
      · have hdrop :
            (coeffs.val.map GF256.ofU8).drop (idx1.val + 1) =
              GF256.ofU8 coeffs.val[idx.val] ::
                (coeffs.val.map GF256.ofU8).drop (idx.val + 1) := by
          have hidxeq : idx1.val + 1 = idx.val := by rw [hidx1]; scalar_tac
          rw [hidxeq]
          have hlenm : idx.val < (coeffs.val.map GF256.ofU8).length := by simpa using hidx
          rw [List.drop_eq_getElem_cons hlenm, List.getElem_map]
        rw [hdrop, evalPolySpec_cons, ← hacc]
        simp only [GF256.ofU8_toU8]
        ring
      · change idx1.val < idx.val
        rw [hidx1]
        scalar_tac
    · have hzero : idx.val = 0 := by omega
      have hif : ¬ (idx > 0#usize) := by simp [GT.gt, hzero]
      simp only [hif, ↓reduceIte, WP.spec_ok]
      simpa [hzero] using hacc

theorem eval_poly_horner_eq (secret_byte : U8) (coeffs : Slice U8) (x : U8) :
    core_math.eval_poly_horner secret_byte coeffs x =
      ok (GF256.toU8
        (evalPolySpec (GF256.ofU8 secret_byte)
          (coeffs.val.map GF256.ofU8) (GF256.ofU8 x))) := by
  unfold core_math.eval_poly_horner
  rw [core.slice.Slice.is_empty, bind_ok]
  by_cases hempty : coeffs.length = 0
  · simp only [hempty, decide_true, ↓reduceIte]
    have hnil : coeffs.val = [] := List.length_eq_zero_iff.mp hempty
    simp [hnil]
  · have hpos : 0 < coeffs.length := Nat.pos_of_ne_zero hempty
    simp [hempty, FiniteField_new_eq, bind_ok]
    rcases usize_sub_eq (Slice.len coeffs) 1#usize (by simp; exact hpos) with
      ⟨idx, hsub, hidxv⟩
    have hidxval : idx.val = coeffs.length - 1 := by simpa using hidxv
    have hidxlt : idx.val < coeffs.length := by omega
    rw [hsub, bind_ok, slice_index_eq coeffs idx hidxlt, bind_ok]
    have hdrop_empty : (coeffs.val.map GF256.ofU8).drop (idx.val + 1) = [] := by
      apply List.drop_eq_nil_of_le
      simp [hidxval]
      omega
    have hinit :
        GF256.ofU8 coeffs.val[idx.val] =
          evalPolySpec (GF256.ofU8 coeffs.val[idx.val])
            ((coeffs.val.map GF256.ofU8).drop (idx.val + 1)) (GF256.ofU8 x) := by
      rw [hdrop_empty, evalPolySpec_nil]
    have hloop :=
      eval_poly_horner_loop_spec coeffs x hpos idx coeffs.val[idx.val] hidxlt hinit
    rcases result_spec_exists hloop with ⟨acc1, hacc1eq, hacc1val⟩
    rw [hacc1eq, bind_ok, FiniteField_mul_eq, bind_ok, FiniteField_add_eq,
      GF256.ofU8_toU8]
    congr 1
    apply congrArg GF256.toU8
    have hcons :
        coeffs.val.map GF256.ofU8 =
          GF256.ofU8 coeffs.val[0] :: (coeffs.val.map GF256.ofU8).drop 1 := by
      have h0 : 0 < (coeffs.val.map GF256.ofU8).length := by simpa using hpos
      have hd := List.drop_eq_getElem_cons (l := coeffs.val.map GF256.ofU8) (i := 0) h0
      simpa using hd
    rw [hcons, evalPolySpec_cons, ← hacc1val]
    ring

theorem eval_poly_horner_total (secret_byte : U8) (coeffs : Slice U8) (x : U8) :
    ∃ r, core_math.eval_poly_horner secret_byte coeffs x = ok r :=
  ⟨_, eval_poly_horner_eq secret_byte coeffs x⟩

theorem eval_poly_horner_empty (secret_byte : U8) (coeffs : Slice U8)
    (hempty : coeffs.length = 0) (x : U8) :
    core_math.eval_poly_horner secret_byte coeffs x = ok secret_byte := by
  have hnil : coeffs.val = [] := List.length_eq_zero_iff.mp hempty
  simp [eval_poly_horner_eq, hnil]

theorem eval_poly_horner_at_zero (secret_byte : U8) (coeffs : Slice U8) :
    core_math.eval_poly_horner secret_byte coeffs 0#u8 = ok secret_byte := by
  have h0 : GF256.ofU8 0#u8 = 0 := GF256.ext rfl
  rw [eval_poly_horner_eq, h0, evalPolySpec_zero, GF256.toU8_ofU8]

theorem eval_poly_horner_eq_shamirPoly (secret_byte : U8) (coeffs : Slice U8) (x : U8) :
    core_math.eval_poly_horner secret_byte coeffs x =
      ok (GF256.toU8
        ((shamirPoly (GF256.ofU8 secret_byte)
          (coeffs.val.map GF256.ofU8)).eval (GF256.ofU8 x))) := by
  rw [eval_poly_horner_eq, shamirPoly_eval]

theorem eval_poly_horner_xor_linear
    (s1 s2 : U8) (c1 c2 cXor : Slice U8) (x : U8)
    (hlen : c1.length = c2.length)
    (hxor : cXor.val = List.zipWith (· ^^^ ·) c1.val c2.val) :
    (do
      let r1 ← core_math.eval_poly_horner s1 c1 x
      let r2 ← core_math.eval_poly_horner s2 c2 x
      ok (r1 ^^^ r2)) =
      core_math.eval_poly_horner (s1 ^^^ s2) cXor x := by
  rw [eval_poly_horner_eq, bind_ok, eval_poly_horner_eq, bind_ok, eval_poly_horner_eq]
  have hs : GF256.ofU8 (s1 ^^^ s2) = GF256.ofU8 s1 + GF256.ofU8 s2 := rfl
  have hc :
      cXor.val.map GF256.ofU8 =
        List.zipWith (· + ·) (c1.val.map GF256.ofU8) (c2.val.map GF256.ofU8) := by
    have hmapZip :
        ∀ l1 l2 : List U8,
          (List.zipWith (· ^^^ ·) l1 l2).map GF256.ofU8 =
            List.zipWith (· + ·) (l1.map GF256.ofU8) (l2.map GF256.ofU8) := by
      intro l1 l2
      induction l1 generalizing l2 with
      | nil => simp
      | cons a1 t1 ih =>
        cases l2 with
        | nil => simp
        | cons a2 t2 =>
          simp only [List.zipWith_cons_cons, List.map_cons, ih]
          rfl
    rw [hxor]
    exact hmapZip c1.val c2.val
  rw [hs, hc, evalPolySpec_add _ _ _ _ (by simp [hlen])]
  rfl

end ShamirProofs.Proofs
