module
public import ShamirProofs.Spec.GF256
public import Mathlib.Algebra.Polynomial.Basic
public import Mathlib.Algebra.Polynomial.Eval.Defs
public import Mathlib.Algebra.Polynomial.Coeff
public import Mathlib.Algebra.Polynomial.Degree.Operations
public import Mathlib.Algebra.BigOperators.Fin

@[expose] public section

namespace ShamirProofs.Spec

open Polynomial

/-!
# Milestone 2 Specification: Shamir Polynomials over GF(2⁸)

Defines the pure mathematical polynomial evaluation specification matching
`shamir_share::core_math::eval_poly_horner`:
  `P(x) = secret + sum_{j=0}^{cs.length - 1} cs[j] * x^(j + 1)`
along with bridges to `Polynomial GF256`, constant-term recovery at `x = 0`,
and XOR-linearity for proactive refresh.
-/

def evalPolySpec (s : GF256) (cs : List GF256) (x : GF256) : GF256 :=
  match cs with
  | [] => s
  | c :: rest => s + x * evalPolySpec c rest x

@[simp] theorem evalPolySpec_nil (s x : GF256) :
    evalPolySpec s [] x = s := rfl

@[simp] theorem evalPolySpec_cons (s c : GF256) (rest : List GF256) (x : GF256) :
    evalPolySpec s (c :: rest) x = s + x * evalPolySpec c rest x := rfl

@[simp] theorem evalPolySpec_zero (s : GF256) (cs : List GF256) :
    evalPolySpec s cs 0 = s := by
  cases cs <;> simp

theorem evalPolySpec_add (s1 s2 : GF256) (c1 c2 : List GF256)
    (hlen : c1.length = c2.length) (x : GF256) :
    evalPolySpec (s1 + s2) (List.zipWith (· + ·) c1 c2) x =
      evalPolySpec s1 c1 x + evalPolySpec s2 c2 x := by
  induction c1 generalizing s1 s2 c2 with
  | nil =>
    cases c2 with
    | nil => rfl
    | cons _ _ => simp at hlen
  | cons a1 rest1 ih =>
    cases c2 with
    | nil => simp at hlen
    | cons a2 rest2 =>
      simp only [List.length_cons, Nat.succ.injEq] at hlen
      simp only [List.zipWith_cons_cons, evalPolySpec_cons]
      rw [ih a1 a2 rest2 hlen]
      ring

theorem evalPolySpec_eq_sum (s : GF256) (cs : List GF256) (x : GF256) :
    evalPolySpec s cs x =
      s + ∑ j : Fin cs.length, cs[j] * x ^ (j.val + 1) := by
  induction cs generalizing s with
  | nil => simp
  | cons c rest ih =>
    simp only [evalPolySpec_cons, List.length_cons]
    rw [ih c, Fin.sum_univ_succ]
    simp only [Fin.getElem_fin, Fin.val_zero, Nat.zero_add, pow_one,
      List.getElem_cons_zero, Fin.val_succ, List.getElem_cons_succ,
      mul_add, Finset.mul_sum]
    have hrest :
        (∑ i : Fin rest.length, x * (rest[i.val] * x ^ (i.val + 1))) =
          ∑ i : Fin rest.length, rest[i.val] * x ^ (i.val + 1 + 1) := by
      refine Finset.sum_congr rfl fun i _ => ?_
      rw [pow_succ']
      ring
    rw [hrest]
    ring

-- ============================================================================
-- Mathlib `Polynomial GF256` representation and degree/evaluation bridge
-- ============================================================================

noncomputable def shamirPoly (s : GF256) (cs : List GF256) : Polynomial GF256 :=
  match cs with
  | [] => C s
  | c :: rest => C s + X * shamirPoly c rest

theorem shamirPoly_eval (s : GF256) (cs : List GF256) (x : GF256) :
    (shamirPoly s cs).eval x = evalPolySpec s cs x := by
  induction cs generalizing s with
  | nil => simp [shamirPoly]
  | cons c rest ih =>
    simp only [shamirPoly, eval_add, eval_C, eval_mul, eval_X, ih c, evalPolySpec_cons]

theorem shamirPoly_natDegree_le (s : GF256) (cs : List GF256) :
    (shamirPoly s cs).natDegree ≤ cs.length := by
  induction cs generalizing s with
  | nil => simp [shamirPoly]
  | cons c rest ih =>
    simp only [shamirPoly, List.length_cons]
    refine le_trans (natDegree_add_le _ _) (max_le (by simp) ?_)
    have hmul : (X * shamirPoly c rest).natDegree ≤ 1 + (shamirPoly c rest).natDegree := by
      simpa using natDegree_mul_le (p := X) (q := shamirPoly c rest)
    have hid := ih c
    omega

theorem shamirPoly_eval_zero (s : GF256) (cs : List GF256) :
    (shamirPoly s cs).eval 0 = s := by
  rw [shamirPoly_eval, evalPolySpec_zero]

end ShamirProofs.Spec
