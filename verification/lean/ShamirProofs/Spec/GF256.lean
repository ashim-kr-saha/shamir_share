module
public import Mathlib.Algebra.Field.Basic
public import Mathlib.Algebra.Ring.Defs
public import Aeneas
@[expose] public section

open Aeneas.Std

namespace ShamirProofs.Spec

/-- One partial product term in carryless multiplication of 8-bit polynomials. -/
def clmulTerm (a : BitVec 8) (bit : Bool) (k : Nat) : BitVec 16 :=
  if bit then (a.setWidth 16) <<< k else 0#16

/-- Carryless polynomial multiplication of two 8-bit polynomials over GF(2). -/
def clmul8 (a b : BitVec 8) : BitVec 16 :=
  clmulTerm a (b.getLsbD 0) 0 ^^^
  clmulTerm a (b.getLsbD 1) 1 ^^^
  clmulTerm a (b.getLsbD 2) 2 ^^^
  clmulTerm a (b.getLsbD 3) 3 ^^^
  clmulTerm a (b.getLsbD 4) 4 ^^^
  clmulTerm a (b.getLsbD 5) 5 ^^^
  clmulTerm a (b.getLsbD 6) 6 ^^^
  clmulTerm a (b.getLsbD 7) 7

/-- One degree-reduction step modulo `0x11B` (`x^8 + x^4 + x^3 + x + 1`). -/
def redStep11B (k : Nat) (x : BitVec 16) : BitVec 16 :=
  if x.getLsbD (k + 8) then x ^^^ ((0x11B#16) <<< k) else x

/-- Reduces a degree < 15 polynomial over GF(2) modulo `0x11B`. -/
def modPoly11B (x : BitVec 16) : BitVec 8 :=
  (redStep11B 0
    (redStep11B 1
      (redStep11B 2
        (redStep11B 3
          (redStep11B 4
            (redStep11B 5
              (redStep11B 6
                (redStep11B 7 x)))))))).truncate 8

/-- Independent mathematical specification of GF(2^8) addition (polynomial XOR). -/
def gf256AddSpec (a b : BitVec 8) : BitVec 8 := a ^^^ b

/-- Independent mathematical specification of GF(2^8) multiplication modulo `0x11B`. -/
def gf256MulSpec (a b : BitVec 8) : BitVec 8 :=
  modPoly11B (clmul8 a b)

/-- Exponentiation specification in GF(2^8). -/
def gf256PowSpec (a : BitVec 8) : Nat → BitVec 8
  | 0 => 1#8
  | n + 1 => gf256MulSpec a (gf256PowSpec a n)

/-- Multiplicative inverse specification in GF(2^8) via Fermat's Little Theorem `a^254`. -/
def gf256InvSpec (a : BitVec 8) : BitVec 8 :=
  gf256PowSpec a 254

/-- Basis element `x^i` for `i < 8`. -/
def gf256Basis (i : Fin 8) : BitVec 8 := 1#8 <<< i.val

/-- Bitwise decomposition term of an 8-bit vector. -/
def gf256BitTerm (a : BitVec 8) (i : Fin 8) : BitVec 8 :=
  if a[i.val] then gf256Basis i else 0#8

/-! ### Linearity lemmas for `redStep11B`, `modPoly11B`, and `clmul8` -/

theorem clmulTerm_xor_left (a b : BitVec 8) (bit : Bool) (k : Nat) :
    clmulTerm (a ^^^ b) bit k = clmulTerm a bit k ^^^ clmulTerm b bit k := by
  cases bit <;> simp [clmulTerm, BitVec.setWidth_xor, BitVec.shiftLeft_xor_distrib]

theorem clmulTerm_xor_right (a : BitVec 8) (b1 b2 : Bool) (k : Nat) :
    clmulTerm a (b1 ^^ b2) k = clmulTerm a b1 k ^^^ clmulTerm a b2 k := by
  cases b1 <;> cases b2 <;> simp [clmulTerm]

theorem clmulTerm_zero_left (bit : Bool) (k : Nat) :
    clmulTerm 0#8 bit k = 0#16 := by
  cases bit <;> simp [clmulTerm]

theorem clmulTerm_zero_right (a : BitVec 8) (k : Nat) :
    clmulTerm a false k = 0#16 := rfl

private theorem xor8_rearrange (a0 a1 a2 a3 a4 a5 a6 a7 b0 b1 b2 b3 b4 b5 b6 b7 : BitVec 16) :
    (a0 ^^^ b0) ^^^ (a1 ^^^ b1) ^^^ (a2 ^^^ b2) ^^^ (a3 ^^^ b3) ^^^
      (a4 ^^^ b4) ^^^ (a5 ^^^ b5) ^^^ (a6 ^^^ b6) ^^^ (a7 ^^^ b7) =
    (a0 ^^^ a1 ^^^ a2 ^^^ a3 ^^^ a4 ^^^ a5 ^^^ a6 ^^^ a7) ^^^
      (b0 ^^^ b1 ^^^ b2 ^^^ b3 ^^^ b4 ^^^ b5 ^^^ b6 ^^^ b7) := by
  ac_rfl

theorem clmul8_zero_left (b : BitVec 8) : clmul8 0#8 b = 0#16 := by
  simp [clmul8, clmulTerm_zero_left]

theorem clmul8_zero_right (a : BitVec 8) : clmul8 a 0#8 = 0#16 := by
  simp [clmul8, clmulTerm_zero_right]

theorem clmul8_xor_left (a b c : BitVec 8) :
    clmul8 (a ^^^ b) c = clmul8 a c ^^^ clmul8 b c := by
  unfold clmul8
  simp only [clmulTerm_xor_left]
  exact xor8_rearrange _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _

theorem clmul8_xor_right (a b c : BitVec 8) :
    clmul8 a (b ^^^ c) = clmul8 a b ^^^ clmul8 a c := by
  unfold clmul8
  simp only [BitVec.getLsbD_xor, clmulTerm_xor_right]
  exact xor8_rearrange _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _

private theorem bool_xor_self_cancel (p q r : Bool) :
    (p ^^ q) = ((p ^^ r) ^^ (q ^^ r)) := by
  cases p <;> cases q <;> cases r <;> rfl

theorem redStep11B_xor (k : Nat) (x y : BitVec 16) :
    redStep11B k (x ^^^ y) = redStep11B k x ^^^ redStep11B k y := by
  unfold redStep11B
  simp only [BitVec.getLsbD_xor]
  cases hx : x.getLsbD (k + 8) <;> cases hy : y.getLsbD (k + 8)
  · simp
  · simp [BitVec.xor_assoc]
  · simp only [↓reduceIte]; ac_rfl
  · simp only [Bool.xor_self, Bool.false_eq_true, ↓reduceIte]
    ext j hj
    simp only [BitVec.getElem_xor]
    exact bool_xor_self_cancel _ _ _

theorem modPoly11B_xor (x y : BitVec 16) :
    modPoly11B (x ^^^ y) = modPoly11B x ^^^ modPoly11B y := by
  unfold modPoly11B
  simp only [redStep11B_xor]
  ext j hj
  simp [BitVec.truncate, BitVec.getElem_xor]

theorem modPoly11B_zero : modPoly11B 0#16 = 0#8 := by decide

theorem gf256MulSpec_zero_left (b : BitVec 8) : gf256MulSpec 0#8 b = 0#8 := by
  simp [gf256MulSpec, clmul8_zero_left, modPoly11B_zero]

theorem gf256MulSpec_zero_right (a : BitVec 8) : gf256MulSpec a 0#8 = 0#8 := by
  simp [gf256MulSpec, clmul8_zero_right, modPoly11B_zero]

theorem gf256MulSpec_xor_left (a b c : BitVec 8) :
    gf256MulSpec (a ^^^ b) c = gf256MulSpec a c ^^^ gf256MulSpec b c := by
  simp [gf256MulSpec, clmul8_xor_left, modPoly11B_xor]

theorem gf256MulSpec_xor_right (a b c : BitVec 8) :
    gf256MulSpec a (b ^^^ c) = gf256MulSpec a b ^^^ gf256MulSpec a c := by
  simp [gf256MulSpec, clmul8_xor_right, modPoly11B_xor]

/-! ### Basis induction & kernel-checked algebraic field properties -/

private theorem basis_bit_eq (i : Fin 8) : (gf256Basis i)[i.val] = true := by
  fin_cases i <;> decide

private theorem basis_bit_ne (i j : Fin 8) (h : i ≠ j) :
    (gf256Basis i)[j.val] = false := by
  fin_cases i <;> fin_cases j <;> first | contradiction | decide

private theorem bitTerm_getElem_eq (a : BitVec 8) (i : Fin 8) :
    (gf256BitTerm a i)[i.val] = a[i.val] := by
  unfold gf256BitTerm
  split <;> simp [basis_bit_eq, *]

private theorem bitTerm_getElem_ne (a : BitVec 8) (i j : Fin 8) (h : i ≠ j) :
    (gf256BitTerm a i)[j.val] = false := by
  unfold gf256BitTerm
  split <;> simp [basis_bit_ne i j h]

private theorem bitTerm_getElem_val (a : BitVec 8) (i : Fin 8) (k : Nat) (hk : k < 8) :
    (gf256BitTerm a i)[k] = if i.val = k then a[k] else false := by
  by_cases h : i = ⟨k, hk⟩
  · subst h
    have heq := bitTerm_getElem_eq a ⟨k, hk⟩
    simpa using heq
  · have hne : i.val ≠ k := fun heq => h (Fin.ext heq)
    simp [bitTerm_getElem_ne a i ⟨k, hk⟩ h, hne]

theorem gf256_decompose (a : BitVec 8) :
    a = gf256BitTerm a 0 ^^^ gf256BitTerm a 1 ^^^ gf256BitTerm a 2 ^^^
        gf256BitTerm a 3 ^^^ gf256BitTerm a 4 ^^^ gf256BitTerm a 5 ^^^
        gf256BitTerm a 6 ^^^ gf256BitTerm a 7 := by
  ext i hi
  simp only [BitVec.getElem_xor]
  rcases i with _ | _ | _ | _ | _ | _ | _ | _ | i
  · simp [bitTerm_getElem_val]
  · simp [bitTerm_getElem_val]
  · simp [bitTerm_getElem_val]
  · simp [bitTerm_getElem_val]
  · simp [bitTerm_getElem_val]
  · simp [bitTerm_getElem_val]
  · simp [bitTerm_getElem_val]
  · simp [bitTerm_getElem_val]
  · omega

theorem gf256_xor_induction (P : BitVec 8 → Prop)
    (h0 : P 0#8)
    (hxor : ∀ x y, P x → P y → P (x ^^^ y))
    (hbasis : ∀ i : Fin 8, P (gf256Basis i)) :
    ∀ a : BitVec 8, P a := by
  intro a
  rw [gf256_decompose a]
  have hbit : ∀ i : Fin 8, P (gf256BitTerm a i) := by
    intro i
    unfold gf256BitTerm
    split
    · exact hbasis i
    · exact h0
  exact hxor _ _
    (hxor _ _
      (hxor _ _
        (hxor _ _
          (hxor _ _
            (hxor _ _ (hxor _ _ (hbit 0) (hbit 1)) (hbit 2))
            (hbit 3))
          (hbit 4))
        (hbit 5))
      (hbit 6))
    (hbit 7)

private def checkBasisCommJ (i j : Nat) : Bool :=
  match j with
  | 0 => true
  | j' + 1 =>
    (gf256MulSpec (1#8 <<< i) (1#8 <<< j') == gf256MulSpec (1#8 <<< j') (1#8 <<< i)) &&
      checkBasisCommJ i j'

private def checkBasisCommI (i : Nat) : Bool :=
  match i with
  | 0 => true
  | i' + 1 => checkBasisCommJ i' 8 && checkBasisCommI i'

private theorem checkBasisCommI_sound (i j : Nat) (h : checkBasisCommI 8 = true)
    (hi : i < 8) (hj : j < 8) :
    gf256MulSpec (1#8 <<< i) (1#8 <<< j) = gf256MulSpec (1#8 <<< j) (1#8 <<< i) := by
  have hJ : ∀ n, n ≤ 8 → checkBasisCommI n = true → ∀ a b, a < n → b < 8 →
      gf256MulSpec (1#8 <<< a) (1#8 <<< b) = gf256MulSpec (1#8 <<< b) (1#8 <<< a) := by
    intro n _ hn
    induction n with
    | zero => intro a b ha; omega
    | succ n ih =>
      unfold checkBasisCommI at hn
      rw [Bool.and_eq_true] at hn
      intro a b ha hb
      by_cases han : a = n
      · subst han
        have hinner : ∀ m, checkBasisCommJ a m = true → ∀ b, b < m →
            gf256MulSpec (1#8 <<< a) (1#8 <<< b) = gf256MulSpec (1#8 <<< b) (1#8 <<< a) := by
          intro m hm
          induction m with
          | zero => intro b hb'; omega
          | succ m ihm =>
            unfold checkBasisCommJ at hm
            rw [Bool.and_eq_true, beq_iff_eq] at hm
            intro b hb'
            by_cases hbm : b = m
            · subst hbm; exact hm.1
            · exact ihm hm.2 b (by omega)
        exact hinner 8 hn.1 b hb
      · exact ih (by omega) hn.2 a b (by omega) hb
  exact hJ 8 (le_refl 8) h i j hi hj

private theorem checkBasisComm8 : checkBasisCommI 8 = true := by decide

private theorem gf256MulSpec_basis_comm :
    ∀ i j : Fin 8, gf256MulSpec (gf256Basis i) (gf256Basis j) =
      gf256MulSpec (gf256Basis j) (gf256Basis i) :=
  fun i j => checkBasisCommI_sound i.val j.val checkBasisComm8 i.isLt j.isLt

private def checkBasisAssocK (i j k : Nat) : Bool :=
  match k with
  | 0 => true
  | k' + 1 =>
    (gf256MulSpec (gf256MulSpec (1#8 <<< i) (1#8 <<< j)) (1#8 <<< k') ==
     gf256MulSpec (1#8 <<< i) (gf256MulSpec (1#8 <<< j) (1#8 <<< k'))) &&
      checkBasisAssocK i j k'

private def checkBasisAssocJ (i j : Nat) : Bool :=
  match j with
  | 0 => true
  | j' + 1 => checkBasisAssocK i j' 8 && checkBasisAssocJ i j'

private theorem checkBasisAssocJ_sound (i j k : Nat) (h : checkBasisAssocJ i 8 = true)
    (hj : j < 8) (hk : k < 8) :
    gf256MulSpec (gf256MulSpec (1#8 <<< i) (1#8 <<< j)) (1#8 <<< k) =
      gf256MulSpec (1#8 <<< i) (gf256MulSpec (1#8 <<< j) (1#8 <<< k)) := by
  have hK : ∀ a b m, checkBasisAssocK a b m = true → ∀ c, c < m →
      gf256MulSpec (gf256MulSpec (1#8 <<< a) (1#8 <<< b)) (1#8 <<< c) =
        gf256MulSpec (1#8 <<< a) (gf256MulSpec (1#8 <<< b) (1#8 <<< c)) := by
    intro a b m hm
    induction m with
    | zero => intro c hc; omega
    | succ m ih =>
      unfold checkBasisAssocK at hm
      rw [Bool.and_eq_true, beq_iff_eq] at hm
      intro c hc
      by_cases hcm : c = m
      · subst hcm; exact hm.1
      · exact ih hm.2 c (by omega)
  have hJ : ∀ a m, checkBasisAssocJ a m = true → ∀ b c, b < m → c < 8 →
      gf256MulSpec (gf256MulSpec (1#8 <<< a) (1#8 <<< b)) (1#8 <<< c) =
        gf256MulSpec (1#8 <<< a) (gf256MulSpec (1#8 <<< b) (1#8 <<< c)) := by
    intro a m hm
    induction m with
    | zero => intro b c hb; omega
    | succ m ih =>
      unfold checkBasisAssocJ at hm
      rw [Bool.and_eq_true] at hm
      intro b c hb hc
      by_cases hbm : b = m
      · subst hbm; exact hK a b 8 hm.1 c hc
      · exact ih hm.2 b c (by omega) hc
  exact hJ i 8 h j k hj hk

section
set_option maxRecDepth 2048
private theorem checkBasisAssoc0 : checkBasisAssocJ 0 8 = true := by decide
private theorem checkBasisAssoc1 : checkBasisAssocJ 1 8 = true := by decide
private theorem checkBasisAssoc2 : checkBasisAssocJ 2 8 = true := by decide
private theorem checkBasisAssoc3 : checkBasisAssocJ 3 8 = true := by decide
private theorem checkBasisAssoc4 : checkBasisAssocJ 4 8 = true := by decide
private theorem checkBasisAssoc5 : checkBasisAssocJ 5 8 = true := by decide
private theorem checkBasisAssoc6 : checkBasisAssocJ 6 8 = true := by decide
private theorem checkBasisAssoc7 : checkBasisAssocJ 7 8 = true := by decide
end

private theorem gf256MulSpec_basis_assoc :
    ∀ i j k : Fin 8,
      gf256MulSpec (gf256MulSpec (gf256Basis i) (gf256Basis j)) (gf256Basis k) =
      gf256MulSpec (gf256Basis i) (gf256MulSpec (gf256Basis j) (gf256Basis k)) := by
  intro i j k
  rcases i with ⟨i, hi⟩
  rcases i with _ | _ | _ | _ | _ | _ | _ | _ | i
  · exact checkBasisAssocJ_sound 0 j.val k.val checkBasisAssoc0 j.isLt k.isLt
  · exact checkBasisAssocJ_sound 1 j.val k.val checkBasisAssoc1 j.isLt k.isLt
  · exact checkBasisAssocJ_sound 2 j.val k.val checkBasisAssoc2 j.isLt k.isLt
  · exact checkBasisAssocJ_sound 3 j.val k.val checkBasisAssoc3 j.isLt k.isLt
  · exact checkBasisAssocJ_sound 4 j.val k.val checkBasisAssoc4 j.isLt k.isLt
  · exact checkBasisAssocJ_sound 5 j.val k.val checkBasisAssoc5 j.isLt k.isLt
  · exact checkBasisAssocJ_sound 6 j.val k.val checkBasisAssoc6 j.isLt k.isLt
  · exact checkBasisAssocJ_sound 7 j.val k.val checkBasisAssoc7 j.isLt k.isLt
  · omega

private theorem gf256MulSpec_basis_one_left :
    ∀ i : Fin 8, gf256MulSpec 1#8 (gf256Basis i) = gf256Basis i := by
  decide

theorem gf256MulSpec_comm (a b : BitVec 8) :
    gf256MulSpec a b = gf256MulSpec b a := by
  refine gf256_xor_induction (fun x => ∀ y, gf256MulSpec x y = gf256MulSpec y x)
    (fun y => by simp [gf256MulSpec_zero_left, gf256MulSpec_zero_right])
    (fun x1 x2 ih1 ih2 y => by simp [gf256MulSpec_xor_left, gf256MulSpec_xor_right, ih1 y, ih2 y])
    (fun i y => ?_) a b
  refine gf256_xor_induction (fun z => gf256MulSpec (gf256Basis i) z = gf256MulSpec z (gf256Basis i))
    (by simp [gf256MulSpec_zero_left, gf256MulSpec_zero_right])
    (fun z1 z2 ih1 ih2 => by simp [gf256MulSpec_xor_left, gf256MulSpec_xor_right, ih1, ih2])
    (fun j => gf256MulSpec_basis_comm i j) y

theorem gf256MulSpec_assoc (a b c : BitVec 8) :
    gf256MulSpec (gf256MulSpec a b) c = gf256MulSpec a (gf256MulSpec b c) := by
  refine gf256_xor_induction
    (fun x => ∀ y z, gf256MulSpec (gf256MulSpec x y) z = gf256MulSpec x (gf256MulSpec y z))
    (fun y z => by simp [gf256MulSpec_zero_left])
    (fun x1 x2 ih1 ih2 y z => by simp [gf256MulSpec_xor_left, ih1, ih2])
    (fun i y z => ?_) a b c
  refine gf256_xor_induction
    (fun w => ∀ z, gf256MulSpec (gf256MulSpec (gf256Basis i) w) z = gf256MulSpec (gf256Basis i) (gf256MulSpec w z))
    (fun z => by simp [gf256MulSpec_zero_left, gf256MulSpec_zero_right])
    (fun w1 w2 ih1 ih2 z => by simp [gf256MulSpec_xor_left, gf256MulSpec_xor_right, ih1, ih2])
    (fun j z => ?_) y z
  refine gf256_xor_induction
    (fun u => gf256MulSpec (gf256MulSpec (gf256Basis i) (gf256Basis j)) u =
              gf256MulSpec (gf256Basis i) (gf256MulSpec (gf256Basis j) u))
    (by simp [gf256MulSpec_zero_right])
    (fun u1 u2 ih1 ih2 => by simp [gf256MulSpec_xor_right, ih1, ih2])
    (fun k => gf256MulSpec_basis_assoc i j k) z

theorem gf256MulSpec_one_left (a : BitVec 8) : gf256MulSpec 1#8 a = a := by
  refine gf256_xor_induction (fun x => gf256MulSpec 1#8 x = x)
    (gf256MulSpec_zero_right 1#8)
    (fun x1 x2 ih1 ih2 => by simp [gf256MulSpec_xor_right, ih1, ih2])
    gf256MulSpec_basis_one_left a

theorem gf256MulSpec_one_right (a : BitVec 8) : gf256MulSpec a 1#8 = a := by
  rw [gf256MulSpec_comm, gf256MulSpec_one_left]

/-! ### Fast addition-chain `a^254` equivalence and exhaustive inverse check -/

/-- Addition-chain `a^254` matching `gf256_inverse_const_time` (11 multiplications). -/
def gf256InvChain (a : BitVec 8) : BitVec 8 :=
  let a2 := gf256MulSpec a a
  let a3 := gf256MulSpec a2 a
  let a6 := gf256MulSpec a3 a3
  let a12 := gf256MulSpec a6 a6
  let a14 := gf256MulSpec a12 a2
  let a15 := gf256MulSpec a14 a
  let a30 := gf256MulSpec a15 a15
  let a60 := gf256MulSpec a30 a30
  let a120 := gf256MulSpec a60 a60
  let a240 := gf256MulSpec a120 a120
  gf256MulSpec a240 a14

theorem gf256PowSpec_add (a : BitVec 8) (m n : Nat) :
    gf256PowSpec a (m + n) = gf256MulSpec (gf256PowSpec a m) (gf256PowSpec a n) := by
  induction m with
  | zero => simp [gf256PowSpec, gf256MulSpec_one_left]
  | succ m ih =>
    rw [Nat.succ_add, gf256PowSpec, ih, gf256PowSpec, gf256MulSpec_assoc]

theorem gf256InvChain_eq_invSpec (a : BitVec 8) :
    gf256InvChain a = gf256InvSpec a := by
  unfold gf256InvChain gf256InvSpec
  have h1 : a = gf256PowSpec a 1 := by simp [gf256PowSpec, gf256MulSpec_one_right]
  let a2 := gf256MulSpec a a
  have ha2 : a2 = gf256PowSpec a 2 := by
    change gf256MulSpec a a = gf256PowSpec a 2
    rw [gf256PowSpec, gf256PowSpec, gf256PowSpec, gf256MulSpec_one_right]
  let a3 := gf256MulSpec a2 a
  have ha3 : a3 = gf256PowSpec a 3 := by
    change gf256MulSpec a2 a = gf256PowSpec a 3
    rw [ha2]; nth_rw 2 [h1]; exact (gf256PowSpec_add a 2 1).symm
  let a6 := gf256MulSpec a3 a3
  have ha6 : a6 = gf256PowSpec a 6 := by
    change gf256MulSpec a3 a3 = gf256PowSpec a 6
    rw [ha3]; exact (gf256PowSpec_add a 3 3).symm
  let a12 := gf256MulSpec a6 a6
  have ha12 : a12 = gf256PowSpec a 12 := by
    change gf256MulSpec a6 a6 = gf256PowSpec a 12
    rw [ha6]; exact (gf256PowSpec_add a 6 6).symm
  let a14 := gf256MulSpec a12 a2
  have ha14 : a14 = gf256PowSpec a 14 := by
    change gf256MulSpec a12 a2 = gf256PowSpec a 14
    rw [ha12, ha2]; exact (gf256PowSpec_add a 12 2).symm
  let a15 := gf256MulSpec a14 a
  have ha15 : a15 = gf256PowSpec a 15 := by
    change gf256MulSpec a14 a = gf256PowSpec a 15
    rw [ha14]; nth_rw 2 [h1]; exact (gf256PowSpec_add a 14 1).symm
  let a30 := gf256MulSpec a15 a15
  have ha30 : a30 = gf256PowSpec a 30 := by
    change gf256MulSpec a15 a15 = gf256PowSpec a 30
    rw [ha15]; exact (gf256PowSpec_add a 15 15).symm
  let a60 := gf256MulSpec a30 a30
  have ha60 : a60 = gf256PowSpec a 60 := by
    change gf256MulSpec a30 a30 = gf256PowSpec a 60
    rw [ha30]; exact (gf256PowSpec_add a 30 30).symm
  let a120 := gf256MulSpec a60 a60
  have ha120 : a120 = gf256PowSpec a 120 := by
    change gf256MulSpec a60 a60 = gf256PowSpec a 120
    rw [ha60]; exact (gf256PowSpec_add a 60 60).symm
  let a240 := gf256MulSpec a120 a120
  have ha240 : a240 = gf256PowSpec a 240 := by
    change gf256MulSpec a120 a120 = gf256PowSpec a 240
    rw [ha120]; exact (gf256PowSpec_add a 120 120).symm
  show gf256MulSpec a240 a14 = gf256PowSpec a 254
  rw [ha240, ha14]
  exact (gf256PowSpec_add a 240 14).symm

private def checkInvRange (lo len : Nat) : Bool :=
  match len with
  | 0 => true
  | k + 1 =>
    let x := lo + k
    (if x == 0 then true else gf256MulSpec (BitVec.ofNat 8 x) (gf256InvChain (BitVec.ofNat 8 x)) == 1#8) &&
      checkInvRange lo k

private theorem checkInvRange_sound (lo len m : Nat) (h : checkInvRange lo len = true)
    (hm1 : lo ≤ m) (hm2 : m < lo + len) (hm0 : m ≠ 0) :
    gf256MulSpec (BitVec.ofNat 8 m) (gf256InvChain (BitVec.ofNat 8 m)) = 1#8 := by
  induction len with
  | zero => omega
  | succ k ih =>
    unfold checkInvRange at h
    dsimp only at h
    rw [Bool.and_eq_true] at h
    by_cases hmk : m = lo + k
    · have hne : (m == 0) = false := beq_false_of_ne hm0
      subst hmk
      rw [hne] at h
      simpa using h.1
    · exact ih h.2 (by omega)

section
set_option maxRecDepth 4096
private theorem checkInvR0 : checkInvRange 0 32 = true := by decide
private theorem checkInvR1 : checkInvRange 32 32 = true := by decide
private theorem checkInvR2 : checkInvRange 64 32 = true := by decide
private theorem checkInvR3 : checkInvRange 96 32 = true := by decide
private theorem checkInvR4 : checkInvRange 128 32 = true := by decide
private theorem checkInvR5 : checkInvRange 160 32 = true := by decide
private theorem checkInvR6 : checkInvRange 192 32 = true := by decide
private theorem checkInvR7 : checkInvRange 224 32 = true := by decide
end

theorem gf256MulSpec_inv_right :
    ∀ a : BitVec 8, a ≠ 0#8 → gf256MulSpec a (gf256InvSpec a) = 1#8 := by
  intro a ha
  rw [← gf256InvChain_eq_invSpec]
  have hnat : a.toNat ≠ 0 := fun h => ha (by ext i hi; simp [BitVec.getElem_eq_testBit_toNat, h])
  have hlt : a.toNat < 256 := a.isLt
  have hres : gf256MulSpec (BitVec.ofNat 8 a.toNat) (gf256InvChain (BitVec.ofNat 8 a.toNat)) = 1#8 := by
    by_cases h0 : a.toNat < 32
    · exact checkInvRange_sound 0 32 a.toNat checkInvR0 (by omega) h0 hnat
    · by_cases h1 : a.toNat < 64
      · exact checkInvRange_sound 32 32 a.toNat checkInvR1 (by omega) h1 hnat
      · by_cases h2 : a.toNat < 96
        · exact checkInvRange_sound 64 32 a.toNat checkInvR2 (by omega) h2 hnat
        · by_cases h3 : a.toNat < 128
          · exact checkInvRange_sound 96 32 a.toNat checkInvR3 (by omega) h3 hnat
          · by_cases h4 : a.toNat < 160
            · exact checkInvRange_sound 128 32 a.toNat checkInvR4 (by omega) h4 hnat
            · by_cases h5 : a.toNat < 192
              · exact checkInvRange_sound 160 32 a.toNat checkInvR5 (by omega) h5 hnat
              · by_cases h6 : a.toNat < 224
                · exact checkInvRange_sound 192 32 a.toNat checkInvR6 (by omega) h6 hnat
                · exact checkInvRange_sound 224 32 a.toNat checkInvR7 (by omega) hlt hnat
  simpa [BitVec.ofNat_toNat] using hres

theorem gf256MulSpec_inv_zero : gf256InvSpec 0#8 = 0#8 := by
  rw [← gf256InvChain_eq_invSpec]
  simp [gf256InvChain, gf256MulSpec_zero_left]

theorem gf256MulSpec_no_zero_divisors (a b : BitVec 8) (ha : a ≠ 0#8) (hb : b ≠ 0#8) :
    gf256MulSpec a b ≠ 0#8 := by
  intro hab
  have hinv := gf256MulSpec_inv_right a ha
  have h1 : gf256MulSpec (gf256MulSpec (gf256InvSpec a) a) b =
      gf256MulSpec (gf256InvSpec a) (gf256MulSpec a b) := gf256MulSpec_assoc _ _ _
  rw [gf256MulSpec_comm (gf256InvSpec a) a, hinv, gf256MulSpec_one_left, hab,
    gf256MulSpec_zero_right] at h1
  exact hb h1

/-! ### `GF256` algebraic field type (`Field GF256`) -/

/-- Algebraic GF(2^8) field element backed by `BitVec 8`. -/
@[ext]
structure GF256 where
  bv : BitVec 8
  deriving DecidableEq, Repr, Inhabited

namespace GF256

def ofU8 (x : U8) : GF256 := ⟨x.bv⟩
def toU8 (x : GF256) : U8 := ⟨x.bv⟩

@[simp] theorem ofU8_toU8 (x : GF256) : ofU8 (toU8 x) = x := rfl
@[simp] theorem toU8_ofU8 (x : U8) : toU8 (ofU8 x) = x := by cases x; rfl

instance : Zero GF256 := ⟨⟨0#8⟩⟩
instance : One GF256 := ⟨⟨1#8⟩⟩
instance : Add GF256 := ⟨fun a b => ⟨gf256AddSpec a.bv b.bv⟩⟩
instance : Sub GF256 := ⟨fun a b => ⟨gf256AddSpec a.bv b.bv⟩⟩
instance : Neg GF256 := ⟨fun a => a⟩
instance : Mul GF256 := ⟨fun a b => ⟨gf256MulSpec a.bv b.bv⟩⟩
instance : Inv GF256 := ⟨fun a => ⟨gf256InvSpec a.bv⟩⟩
instance : Div GF256 := ⟨fun a b => a * b⁻¹⟩

@[simp] theorem zero_bv : (0 : GF256).bv = 0#8 := rfl
@[simp] theorem one_bv : (1 : GF256).bv = 1#8 := rfl
@[simp] theorem add_bv (a b : GF256) : (a + b).bv = a.bv ^^^ b.bv := rfl
@[simp] theorem sub_bv (a b : GF256) : (a - b).bv = a.bv ^^^ b.bv := rfl
@[simp] theorem neg_bv (a : GF256) : (-a).bv = a.bv := rfl
@[simp] theorem mul_bv (a b : GF256) : (a * b).bv = gf256MulSpec a.bv b.bv := rfl
@[simp] theorem inv_bv (a : GF256) : (a⁻¹).bv = gf256InvSpec a.bv := rfl

private theorem one_ne_zero : (1 : GF256) ≠ (0 : GF256) := by decide

instance : CommRing GF256 where
  add := (· + ·)
  add_assoc a b c := by ext; simp [BitVec.xor_assoc]
  zero := 0
  zero_add a := by ext; simp
  add_zero a := by ext; simp
  nsmul := nsmulRec
  neg := (- ·)
  sub := (· - ·)
  sub_eq_add_neg a b := rfl
  zsmul := zsmulRec
  neg_add_cancel a := by ext; simp
  add_comm a b := by ext; simp [BitVec.xor_comm]
  mul := (· * ·)
  left_distrib a b c := by ext; simp [gf256MulSpec_xor_right]
  right_distrib a b c := by ext; simp [gf256MulSpec_xor_left]
  zero_mul a := by ext; simp [gf256MulSpec_zero_left]
  mul_zero a := by ext; simp [gf256MulSpec_zero_right]
  mul_assoc a b c := by ext; simp [gf256MulSpec_assoc]
  one := 1
  one_mul a := by ext; simp [gf256MulSpec_one_left]
  mul_one a := by ext; simp [gf256MulSpec_one_right]
  mul_comm a b := by ext; simp [gf256MulSpec_comm]

instance : Field GF256 where
  exists_pair_ne := ⟨⟨0#8⟩, ⟨1#8⟩, by decide⟩
  mul_inv_cancel a ha := by
    apply GF256.ext
    simp only [mul_bv, inv_bv, one_bv]
    exact gf256MulSpec_inv_right a.bv (fun h => ha (GF256.ext h))
  inv_zero := by apply GF256.ext; simp [gf256MulSpec_inv_zero]
  nnqsmul := _
  nnqsmul_def := fun _ _ => rfl
  qsmul := _
  qsmul_def := fun _ _ => rfl

@[simp] theorem pow_bv (a : GF256) (n : Nat) : (a ^ n).bv = gf256PowSpec a.bv n := by
  induction n with
  | zero =>
    rw [pow_zero]
    rfl
  | succ n ih =>
    rw [pow_succ', mul_bv, ih]
    rfl

end GF256

end ShamirProofs.Spec
