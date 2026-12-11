module
public import Aeneas
public import ShamirProofs.Generated.Types
public import ShamirProofs.Generated.Funs
public import ShamirProofs.Spec.GF256

@[expose] public section

namespace ShamirProofs.Proofs

open Aeneas Aeneas.Std Result Error
open shamir_share
open ShamirProofs.Spec

/-!
# Shared Aeneas Proof Helpers

Common total-correctness extraction lemmas for `Result`, `UScalar`, `Slice`,
and `alloc.vec.Vec` reused across Milestones 1–4.
-/

theorem u8_eq_of_bv {x y : U8} (h : x.bv = y.bv) : x = y := by
  cases x; cases y; simp_all

theorem usize_eq_of_bv {x y : Usize} (h : x.bv = y.bv) : x = y := by
  cases x; cases y; simp_all

theorem result_spec_exists {α : Type _} {m : Result α} {P : α → Prop}
    (h : m ⦃ r => P r ⦄) : ∃ r, m = ok r ∧ P r := by
  cases m with
  | ret r =>
    rw [WP.spec_ok] at h
    exact ⟨r, rfl, h⟩
  | vis eff k => exact False.elim ((WP.spec_vis eff k).mp h)
  | div => exact False.elim (WP.spec_div.mp h)

theorem result_spec_eq {α : Type _} {m : Result α} {v : α}
    (h : m ⦃ r => r = v ⦄) : m = ok v := by
  rcases result_spec_exists h with ⟨r, hr, rfl⟩
  exact hr

theorem ok_inj {α : Type _} {x y : α} (h : (ok x : Result α) = ok y) : x = y :=
  Result.ok_injective h

theorem usize_sub_eq (x y : Usize) (hy : y.val ≤ x.val) :
    ∃ z : Usize, x - y = ok z ∧ z.val = x.val - y.val := by
  rcases result_spec_exists (UScalar.sub_spec (ty := .Usize) hy) with ⟨z, hz, hval, _⟩
  exact ⟨z, hz, hval⟩

theorem usize_add_eq (x y : Usize) (hmax : x.val + y.val ≤ Usize.max) :
    ∃ z : Usize, x + y = ok z ∧ z.val = x.val + y.val :=
  result_spec_exists (Usize.add_spec (by scalar_tac))

theorem slice_index_eq {α : Type _} (s : Slice α) (i : Usize)
    (hi : i.val < s.length) :
    Slice.index_usize s i = ok s.val[i.val] :=
  result_spec_eq (Slice.index_usize_spec s i hi)

theorem slice_update_eq {α : Type _} (s : Slice α) (i : Usize) (x : α)
    (hi : i.val < s.length) :
    Slice.update s i x = ok (s.set i x) :=
  result_spec_eq (Slice.update_spec s i x hi)

theorem array_index_eq {α : Type _} {n : Usize} (a : Array α n) (i : Usize)
    (hi : i.val < a.length) :
    Array.index_usize a i = ok a.val[i.val] :=
  result_spec_eq (Array.index_usize_spec a i hi)

theorem vec_push_eq {α : Type _} (v : alloc.vec.Vec α) (x : α)
    (h : v.length < Usize.max) :
    ∃ v1 : alloc.vec.Vec α, alloc.vec.Vec.push v x = ok v1 ∧ v1.val = v.val ++ [x] :=
  result_spec_exists (alloc.vec.Vec.push_spec v x h)

theorem slice_split_at_eq {T : Type _} (s : Slice T) (n : Usize)
    (hn : n.val ≤ s.length) :
    ∃ (s0 s1 : Slice T),
      core.slice.Slice.split_at s n = ok (s0, s1) ∧
      s0.length = n.val ∧ s1.length = s.length - n.val ∧
      s0.val = s.val.take n.val ∧ s1.val = s.val.drop n.val := by
  have hs := core.slice.Slice.split_at.spec s n (by exact hn)
  rcases result_spec_exists hs with ⟨⟨s0, s1⟩, heq, hlen0, hlen1, htake, hdrop⟩
  exact ⟨s0, s1, heq, hlen0, hlen1, htake, hdrop⟩

theorem core_result_try_branch_ok {T E : Type _} (v : T) :
    core.result.Result.Insts.CoreOpsTry.branch (T := T) (E := E) (.Ok v) =
      ok (.Continue v) := rfl

theorem core_result_try_branch_err {T E : Type _} (e : E) :
    core.result.Result.Insts.CoreOpsTry.branch (T := T) (E := E) (.Err e) =
      ok (.Break (.Err e)) := rfl

theorem core_result_from_residual_err {T E : Type _} (e : E) :
    core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual T
      (core.convert.FromSame E) (.Err e) = ok (.Err e) := by
  unfold core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual
    core.convert.FromSame core.convert.FromSame.from
  simp [bind_tc_ok]

end ShamirProofs.Proofs
