module
public import ShamirProofs.Spec.GF256
public import ShamirProofs.Spec.Polynomial
public import Mathlib.Algebra.Polynomial.Roots
public import Mathlib.Algebra.Polynomial.BigOperators
public import Mathlib.Algebra.BigOperators.Fin

@[expose] public section

namespace ShamirProofs.Spec

open Polynomial

/-!
# Milestone 3 Specification: Lagrange Interpolation & Shamir Recovery over GF(2⁸)

Defines the Lagrange basis polynomials and evaluation weights over `GF256`,
proves Lagrange's interpolation theorem (`∑ l_i(t) * P(x_i) = P(t)` for
`deg(P) < xs.length` and `xs.Nodup`), partition of unity (`∑ l_i(t) = 1`),
equivalence between `∏_{k≠i} x_k` and `(∏_k x_k) * x_i⁻¹` (linking
`compute_lagrange_coefficients_from_indices` with `compute_lagrange_basis_at_target`
at `t = 0`), and the mathematical Shamir reconstruction and refresh theorems.
-/

def indicesValidSpec (xs : List GF256) : Prop :=
  (0 : GF256) ∉ xs ∧ xs.Nodup

def lagrangeNum (xs : List GF256) (t : GF256) (i : Fin xs.length) : GF256 :=
  ∏ j : Fin xs.length, if i ≠ j then t + xs[j] else 1

def lagrangeDen (xs : List GF256) (i : Fin xs.length) : GF256 :=
  ∏ j : Fin xs.length, if i ≠ j then xs[i] + xs[j] else 1

def lagrangeBasisAt (xs : List GF256) (t : GF256) (i : Fin xs.length) : GF256 :=
  lagrangeNum xs t i * (lagrangeDen xs i)⁻¹

noncomputable def lagrangeBasisPoly (xs : List GF256) (i : Fin xs.length) : Polynomial GF256 :=
  C ((lagrangeDen xs i)⁻¹) * ∏ j : Fin xs.length, if i ≠ j then X + C xs[j] else 1

theorem gf256_add_self (a : GF256) : a + a = 0 := by
  apply GF256.ext
  rw [GF256.add_bv, GF256.zero_bv]
  exact BitVec.xor_self

theorem gf256_add_eq_zero_iff (a b : GF256) : a + b = 0 ↔ a = b := by
  constructor
  · intro h
    have h1 : a + (a + b) = a + 0 := congrArg (a + ·) h
    rw [← add_assoc, gf256_add_self, zero_add, add_zero] at h1
    exact h1.symm
  · rintro rfl
    exact gf256_add_self a

theorem nodup_getElem_inj {α : Type _} {l : List α} (hl : l.Nodup) :
    Function.Injective (fun i : Fin l.length => l[i]) := by
  intro i j hij
  exact List.nodup_iff_injective_get.mp hl (by simpa using hij)

theorem list_nodup_getElem_ne {α : Type _} {l : List α} (hl : l.Nodup)
    {i j : Fin l.length} (hij : i ≠ j) : l[i] ≠ l[j] :=
  fun h => hij (nodup_getElem_inj hl h)

theorem lagrangeDen_ne_zero (xs : List GF256) (hnodup : xs.Nodup) (i : Fin xs.length) :
    lagrangeDen xs i ≠ 0 := by
  unfold lagrangeDen
  rw [Finset.prod_ne_zero_iff]
  intro j _
  by_cases hij : i = j
  · subst hij
    simp
  · simp only [hij, ne_eq, not_false_eq_true, ↓reduceIte]
    intro hzero
    exact list_nodup_getElem_ne hnodup hij ((gf256_add_eq_zero_iff _ _).mp hzero)

theorem lagrangeBasisPoly_eval (xs : List GF256) (i : Fin xs.length) (t : GF256) :
    (lagrangeBasisPoly xs i).eval t = lagrangeBasisAt xs t i := by
  unfold lagrangeBasisPoly lagrangeBasisAt lagrangeNum
  rw [eval_mul, eval_C, eval_prod, mul_comm]
  congr 1
  refine Finset.prod_congr rfl fun j _ => ?_
  by_cases hij : i ≠ j
  · simp [hij]
  · simp [hij]

theorem lagrangeBasisPoly_eval_self (xs : List GF256) (hnodup : xs.Nodup) (i : Fin xs.length) :
    (lagrangeBasisPoly xs i).eval xs[i] = 1 := by
  rw [lagrangeBasisPoly_eval, lagrangeBasisAt]
  change lagrangeDen xs i * (lagrangeDen xs i)⁻¹ = 1
  exact mul_inv_cancel₀ (lagrangeDen_ne_zero xs hnodup i)

theorem lagrangeBasisPoly_eval_of_ne (xs : List GF256) (i j : Fin xs.length) (hij : i ≠ j) :
    (lagrangeBasisPoly xs i).eval xs[j] = 0 := by
  rw [lagrangeBasisPoly_eval, lagrangeBasisAt, lagrangeNum]
  have hzero :
      (∏ k : Fin xs.length, if i ≠ k then xs[j] + xs[k] else 1) = 0 := by
    refine Finset.prod_eq_zero (Finset.mem_univ j) ?_
    simp [hij, gf256_add_self]
  rw [hzero, zero_mul]

theorem lagrangeBasisPoly_natDegree_le (xs : List GF256) (_hpos : 0 < xs.length)
    (i : Fin xs.length) :
    (lagrangeBasisPoly xs i).natDegree ≤ xs.length - 1 := by
  unfold lagrangeBasisPoly
  refine le_trans (natDegree_mul_le) ?_
  rw [natDegree_C, zero_add]
  refine le_trans (natDegree_prod_le _ _) ?_
  have hterm :
      ∀ j : Fin xs.length,
        (if i ≠ j then X + C xs[j] else (1 : Polynomial GF256)).natDegree ≤
          if i ≠ j then 1 else 0 := by
    intro j
    by_cases hij : i = j
    · subst hij
      simp only [ne_eq, not_true_eq_false, ↓reduceIte, natDegree_one, le_refl]
    · simp only [ne_eq, hij, not_false_eq_true, ↓reduceIte]
      refine le_trans (natDegree_add_le _ _) ?_
      rw [natDegree_X, natDegree_C]
      decide
  refine le_trans (Finset.sum_le_sum fun j _ => hterm j) ?_
  rw [← Finset.add_sum_erase Finset.univ _ (Finset.mem_univ i)]
  have hi0 : (if i ≠ i then (1 : Nat) else 0) = 0 := by simp
  rw [hi0, zero_add]
  have herase :
      (∑ j ∈ Finset.univ.erase i, if i ≠ j then (1 : Nat) else 0) =
        ∑ _j ∈ Finset.univ.erase i, (1 : Nat) := by
    refine Finset.sum_congr rfl fun j hj => ?_
    have hne : i ≠ j := Ne.symm (Finset.ne_of_mem_erase hj)
    simp [hne]
  rw [herase, Finset.sum_const, smul_eq_mul, mul_one,
    Finset.card_erase_of_mem (Finset.mem_univ i), Finset.card_fin]

private theorem poly_eval_sum {ι : Type _} (s : Finset ι)
    (f : ι → Polynomial GF256) (x : GF256) :
    (∑ i ∈ s, f i).eval x = ∑ i ∈ s, (f i).eval x :=
  map_sum (evalRingHom x) f s

theorem lagrange_interpolation (xs : List GF256) (hnodup : xs.Nodup) (hpos : 0 < xs.length)
    (P : Polynomial GF256) (hdeg : P.natDegree < xs.length) (t : GF256) :
    ∑ i : Fin xs.length, lagrangeBasisAt xs t i * P.eval xs[i] = P.eval t := by
  let L : Polynomial GF256 := ∑ i : Fin xs.length, C (P.eval xs[i]) * lagrangeBasisPoly xs i
  let Q : Polynomial GF256 := L - P
  have hQ0 : Q = 0 := by
    by_contra hne
    have hdegL : L.natDegree ≤ xs.length - 1 := by
      refine natDegree_sum_le_of_forall_le _ _ fun i _ => ?_
      refine le_trans (natDegree_mul_le) ?_
      rw [natDegree_C, zero_add]
      exact lagrangeBasisPoly_natDegree_le xs hpos i
    have hdegQ : Q.natDegree < xs.length := by
      refine lt_of_le_of_lt (natDegree_sub_le L P) ?_
      exact max_lt (lt_of_le_of_lt hdegL (Nat.sub_lt hpos Nat.one_pos)) hdeg
    let S : Finset GF256 := Finset.univ.image (fun j : Fin xs.length => xs[j])
    have hScard : S.card = xs.length := by
      rw [Finset.card_image_of_injective _ (nodup_getElem_inj hnodup), Finset.card_fin]
    have hSroots : ∀ x ∈ S, x ∈ Q.roots := by
      intro x hx
      rw [Finset.mem_image] at hx
      rcases hx with ⟨j, _, rfl⟩
      rw [mem_roots hne, IsRoot.def]
      dsimp only [Q, L]
      rw [eval_sub, poly_eval_sum]
      have hsum :
          (∑ i : Fin xs.length, (C (P.eval xs[i]) * lagrangeBasisPoly xs i).eval xs[j]) =
            P.eval xs[j] := by
        rw [← Finset.add_sum_erase Finset.univ _ (Finset.mem_univ j)]
        have hj : (C (P.eval xs[j]) * lagrangeBasisPoly xs j).eval xs[j] = P.eval xs[j] := by
          rw [eval_mul, eval_C, lagrangeBasisPoly_eval_self xs hnodup j, mul_one]
        have hrest :
            (∑ i ∈ Finset.univ.erase j,
              (C (P.eval xs[i]) * lagrangeBasisPoly xs i).eval xs[j]) = 0 := by
          refine Finset.sum_eq_zero fun i hi => ?_
          have hij : i ≠ j := Finset.ne_of_mem_erase hi
          rw [eval_mul, eval_C, lagrangeBasisPoly_eval_of_ne xs i j hij, mul_zero]
        rw [hj, hrest, add_zero]
      rw [hsum, sub_self]
    have hsub : S.val ≤ Q.roots :=
      (Multiset.le_iff_subset S.nodup).mpr fun x hx => hSroots x hx
    have hcard_le : S.card ≤ Q.roots.card := by
      simpa using Multiset.card_le_card hsub
    have hle_deg : Q.roots.card ≤ Q.natDegree := card_roots' Q
    omega
  have hQeval : Q.eval t = 0 := by rw [hQ0, eval_zero]
  dsimp only [Q, L] at hQeval
  rw [eval_sub, poly_eval_sum, sub_eq_zero] at hQeval
  calc ∑ i : Fin xs.length, lagrangeBasisAt xs t i * P.eval xs[i]
      = ∑ i : Fin xs.length, (C (P.eval xs[i]) * lagrangeBasisPoly xs i).eval t := by
        refine Finset.sum_congr rfl fun i _ => ?_
        rw [eval_mul, eval_C, lagrangeBasisPoly_eval, mul_comm]
    _ = P.eval t := hQeval

theorem lagrange_sum_one (xs : List GF256) (hnodup : xs.Nodup) (hpos : 0 < xs.length)
    (t : GF256) :
    ∑ i : Fin xs.length, lagrangeBasisAt xs t i = 1 := by
  have h := lagrange_interpolation xs hnodup hpos (1 : Polynomial GF256) (by simpa) t
  simpa using h

theorem lagrangeNum_zero_eq_prod_mul_inv (xs : List GF256) (hnz : ∀ x ∈ xs, x ≠ 0)
    (i : Fin xs.length) :
    (∏ k : Fin xs.length, xs[k]) * (xs[i])⁻¹ = lagrangeNum xs 0 i := by
  have hprod :
      (∏ k : Fin xs.length, xs[k]) = xs[i] * ∏ k ∈ Finset.univ.erase i, xs[k] := by
    rw [Finset.mul_prod_erase Finset.univ (fun k : Fin xs.length => xs[k]) (Finset.mem_univ i)]
  have hxi : xs[i] ≠ 0 := hnz xs[i] (List.getElem_mem i.isLt)
  rw [hprod]
  calc (xs[i] * ∏ k ∈ Finset.univ.erase i, xs[k]) * (xs[i])⁻¹
      = (xs[i] * (xs[i])⁻¹) * ∏ k ∈ Finset.univ.erase i, xs[k] := by ring
    _ = ∏ k ∈ Finset.univ.erase i, xs[k] := by rw [mul_inv_cancel₀ hxi, one_mul]
    _ = lagrangeNum xs 0 i := by
        unfold lagrangeNum
        rw [← Finset.mul_prod_erase Finset.univ _ (Finset.mem_univ i)]
        have hi : (if i ≠ i then (0 : GF256) + xs[i] else 1) = 1 := by simp
        rw [hi, one_mul]
        refine Finset.prod_congr rfl fun j hj => ?_
        have hij : i ≠ j := Ne.symm (Finset.ne_of_mem_erase hj)
        simp [hij]

theorem shamir_reconstruct_math (xs : List GF256) (hnodup : xs.Nodup)
    (s : GF256) (cs : List GF256) (hlen : cs.length < xs.length) :
    ∑ i : Fin xs.length, lagrangeBasisAt xs 0 i * evalPolySpec s cs xs[i] = s := by
  have hpos : 0 < xs.length := Nat.lt_of_le_of_lt (Nat.zero_le _) hlen
  have hdeg : (shamirPoly s cs).natDegree < xs.length :=
    lt_of_le_of_lt (shamirPoly_natDegree_le s cs) hlen
  have hinterp := lagrange_interpolation xs hnodup hpos (shamirPoly s cs) hdeg 0
  rw [shamirPoly_eval_zero] at hinterp
  refine Eq.trans ?_ hinterp
  refine Finset.sum_congr rfl fun i _ => ?_
  rw [shamirPoly_eval]

theorem shamir_refresh_math (xs : List GF256) (hnodup : xs.Nodup)
    (s : GF256) (cs delta_cs : List GF256)
    (hcs : cs.length < xs.length) (hd : delta_cs.length < xs.length) :
    ∑ i : Fin xs.length,
      lagrangeBasisAt xs 0 i * (evalPolySpec s cs xs[i] + evalPolySpec 0 delta_cs xs[i]) = s := by
  have h1 := shamir_reconstruct_math xs hnodup s cs hcs
  have h2 := shamir_reconstruct_math xs hnodup 0 delta_cs hd
  calc ∑ i : Fin xs.length,
        lagrangeBasisAt xs 0 i * (evalPolySpec s cs xs[i] + evalPolySpec 0 delta_cs xs[i])
      = (∑ i : Fin xs.length, lagrangeBasisAt xs 0 i * evalPolySpec s cs xs[i]) +
          (∑ i : Fin xs.length, lagrangeBasisAt xs 0 i * evalPolySpec 0 delta_cs xs[i]) := by
        simp_rw [mul_add, Finset.sum_add_distrib]
    _ = s + 0 := by rw [h1, h2]
    _ = s := add_zero s

end ShamirProofs.Spec
