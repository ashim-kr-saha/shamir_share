module
public import Aeneas
public import ShamirProofs.Generated.Types
public import ShamirProofs.Generated.Funs
public import ShamirProofs.Spec.WireFormat
public import ShamirProofs.Proofs.Common

@[expose] public section

namespace ShamirProofs.Proofs

open Aeneas Aeneas.Std Result ControlFlow Error
open shamir_share
open ShamirProofs.Spec
open scoped Classical

/-!
# Milestone 4 Proofs: Canonical Wire Format, Share Round-Trip & Config Validation

Proves totality (panic-freedom across both 32-bit and 64-bit `usize` targets) and
exact functional correctness for:
- `core_math::{CORE_MAX_SHARE_DATA_LEN, CORE_MAX_CONFIG_CHUNK_SIZE}`
- `core_math::{validate_share_meta, encoded_share_len}`
- `core_math::{encode_share_into, decode_share_slice}` (including soundness and round-trip)
- `core_math::validate_config_fields`
-/

-- ============================================================================
-- Platform-independent 32/64-bit bounds and bit-level helpers
-- ============================================================================

private theorem usize_max_ge_u32 : 4294967295 ≤ Usize.max := by
  rcases Usize.bounds_eq with h | h <;> rw [h]
  · rw [U32.max_eq]
  · rw [U64.max_eq]; omega

private theorem u32_shr_eq (e : U32) (k : I32) (hk0 : 0 ≤ k.val) (hk32 : k.val < 32) :
    e >>> k = ok ⟨e.bv >>> k.toNat⟩ := by
  apply result_spec_eq
  refine WP.spec_mono (U32.ShiftRight_IScalar_spec e k hk0 hk32) ?_
  rintro z ⟨_, hbv⟩
  cases z
  simp_all

private theorem u32_shl_eq (e : U32) (k : I32) (hk0 : 0 ≤ k.val) (hk32 : k.val < 32) :
    e <<< k = ok ⟨e.bv <<< k.toNat⟩ := by
  apply result_spec_eq
  refine WP.spec_mono (U32.ShiftLeft_IScalar_spec e k hk0 hk32) ?_
  rintro z ⟨_, hbv⟩
  cases z
  simp_all

private theorem usize_mul_eq (x y : Usize) (hmax : x.val * y.val ≤ Usize.max) :
    ∃ z : Usize, x * y = ok z ∧ z.val = x.val * y.val := by
  rcases result_spec_exists (UScalar.mul_bv_spec (ty := .Usize)
      (by simpa [UScalar.max_USize_eq] using hmax)) with ⟨z, hz, hval, _⟩
  exact ⟨z, hz, hval⟩

private theorem u32_eq_of_bv {a b : U32} (h : a.bv = b.bv) : a = b := by
  cases a; cases b; cases h; rfl

private theorem u8_cast_u32_eq_setWidth (v : U32) :
    UScalar.cast .U8 v = ⟨BitVec.setWidth 8 v.bv⟩ := by
  apply u8_eq_of_bv
  apply BitVec.eq_of_toNat_eq
  simp

private theorem u32_cast_u8_bv (b : U8) :
    (UScalar.cast .U32 b).bv = BitVec.setWidth 32 b.bv := by
  apply BitVec.eq_of_toNat_eq
  have hv : (UScalar.cast .U32 b).val = b.val := U8.cast_U32_val_eq b
  have hlt : b.bv.toNat < 2 ^ 32 := Nat.lt_trans b.bv.isLt (by decide)
  change (UScalar.cast .U32 b).val = (BitVec.setWidth 32 b.bv).toNat
  rw [hv, BitVec.toNat_setWidth, Nat.mod_eq_of_lt hlt]
  rfl

private theorem cast_usize_u32_bv (x : Usize) (_hx : x.val < 2 ^ 32) :
    (UScalar.cast .U32 x).bv = BitVec.ofNat 32 x.val := by
  apply BitVec.eq_of_toNat_eq
  simp

private theorem list_eq_13 (l1 l2 : List U8)
    (h1 : l1.length = 13) (h2 : l2.length = 13)
    (p0 : l1[0]'(by omega) = l2[0]'(by omega))
    (p1 : l1[1]'(by omega) = l2[1]'(by omega))
    (p2 : l1[2]'(by omega) = l2[2]'(by omega))
    (p3 : l1[3]'(by omega) = l2[3]'(by omega))
    (p4 : l1[4]'(by omega) = l2[4]'(by omega))
    (p5 : l1[5]'(by omega) = l2[5]'(by omega))
    (p6 : l1[6]'(by omega) = l2[6]'(by omega))
    (p7 : l1[7]'(by omega) = l2[7]'(by omega))
    (p8 : l1[8]'(by omega) = l2[8]'(by omega))
    (p9 : l1[9]'(by omega) = l2[9]'(by omega))
    (p10 : l1[10]'(by omega) = l2[10]'(by omega))
    (p11 : l1[11]'(by omega) = l2[11]'(by omega))
    (p12 : l1[12]'(by omega) = l2[12]'(by omega)) :
    l1 = l2 := by
  apply List.ext_getElem (h1.trans h2.symm)
  intro k hk1 _
  match k with
  | 0 => exact p0
  | 1 => exact p1
  | 2 => exact p2
  | 3 => exact p3
  | 4 => exact p4
  | 5 => exact p5
  | 6 => exact p6
  | 7 => exact p7
  | 8 => exact p8
  | 9 => exact p9
  | 10 => exact p10
  | 11 => exact p11
  | 12 => exact p12
  | _ + 13 => exfalso; omega

-- ============================================================================
-- Constant size limits
-- ============================================================================

theorem CORE_MAX_SHARE_DATA_LEN_eq :
    ∃ m : Usize, core_math.CORE_MAX_SHARE_DATA_LEN = ok m ∧ m.val = MAX_SHARE_DATA_LEN := by
  unfold core_math.CORE_MAX_SHARE_DATA_LEN
  have hmax := usize_max_ge_u32
  have h64 : (64#usize).val = 64 := by decide
  have h1024 : (1024#usize).val = 1024 := by decide
  rcases usize_mul_eq 64#usize 1024#usize (by rw [h64, h1024]; omega) with ⟨m1, hm1, hm1v⟩
  have hm1v' : m1.val = 65536 := by simpa [h64, h1024] using hm1v
  rcases usize_mul_eq m1 1024#usize (by rw [hm1v', h1024]; omega) with ⟨m2, hm2, hm2v⟩
  rw [hm1, bind_ok, hm2]
  refine ⟨m2, rfl, ?_⟩
  simpa [MAX_SHARE_DATA_LEN, hm1v', h1024] using hm2v

theorem CORE_MAX_CONFIG_CHUNK_SIZE_eq :
    ∃ m : Usize, core_math.CORE_MAX_CONFIG_CHUNK_SIZE = ok m ∧ m.val = MAX_CONFIG_CHUNK_SIZE := by
  unfold core_math.CORE_MAX_CONFIG_CHUNK_SIZE
  have hmax := usize_max_ge_u32
  have h64 : (64#usize).val = 64 := by decide
  have h1024 : (1024#usize).val = 1024 := by decide
  rcases usize_mul_eq 64#usize 1024#usize (by rw [h64, h1024]; omega) with ⟨m1, hm1, hm1v⟩
  have hm1v' : m1.val = 65536 := by simpa [h64, h1024] using hm1v
  rcases usize_mul_eq m1 1024#usize (by rw [hm1v', h1024]; omega) with ⟨m2, hm2, hm2v⟩
  rw [hm1, bind_ok, hm2]
  refine ⟨m2, rfl, ?_⟩
  simpa [MAX_CONFIG_CHUNK_SIZE, hm1v', h1024] using hm2v

-- ============================================================================
-- `validate_share_meta` and `encoded_share_len`
-- ============================================================================

theorem validate_share_meta_eq (m : core_math.ShareMeta) (data_len : Usize) :
    core_math.validate_share_meta m data_len =
      ok (if shareMetaValid m data_len.val then
            core.result.Result.Ok ()
          else
            core.result.Result.Err core_math.CoreError.InvalidShareFormat) := by
  unfold core_math.validate_share_meta shareMetaValid
  rcases CORE_MAX_SHARE_DATA_LEN_eq with ⟨maxLen, hmaxEq, hmaxVal⟩
  rw [hmaxEq]
  by_cases h0 : m.index = 0#u8
  · simp [h0]
  · by_cases h1 : m.total_shares.val < m.index.val
    · have h1not : ¬ (m.index.val ≤ m.total_shares.val) := by omega
      simp [h0, h1, h1not]
    · have h1le : m.index.val ≤ m.total_shares.val := by omega
      by_cases h2 : m.threshold.val < 2
      · have h2u : m.threshold < 2#u8 := by
          change m.threshold.val < (2#u8).val
          have : (2#u8).val = 2 := by decide
          omega
        have h2not : ¬ (2 ≤ m.threshold.val) := by omega
        simp [h0, h1, h2u, h2not]
      · have h2ge : 2 ≤ m.threshold.val := by omega
        have h2unot : ¬ (m.threshold < 2#u8) := by
          change ¬ (m.threshold.val < (2#u8).val)
          have : (2#u8).val = 2 := by decide
          omega
        by_cases h3 : m.total_shares.val < m.threshold.val
        · have h3not : ¬ (m.threshold.val ≤ m.total_shares.val) := by omega
          simp [h0, h1, h2unot, h3, h3not]
        · have h3le : m.threshold.val ≤ m.total_shares.val := by omega
          by_cases hd0 : data_len = 0#usize
          · have hd0' : ¬ (1 ≤ data_len.val) := by
              have : data_len.val = 0 := by simp [hd0]
              omega
            cases hc : m.compression <;> cases hi : m.integrity_check <;>
              simp [h0, h1, h2unot, h3, hd0]
          · have hd0_ne : data_len.val ≠ 0 := fun hv =>
              hd0 (usize_eq_of_bv (BitVec.eq_of_toNat_eq hv))
            have hd0' : 1 ≤ data_len.val := by omega
            by_cases hdm : maxLen.val < data_len.val
            · have hdm' : ¬ (data_len.val ≤ MAX_SHARE_DATA_LEN) := by omega
              cases hc : m.compression <;> cases hi : m.integrity_check <;>
                simp [h0, h1, h2unot, h3, hd0, hdm, hdm', bind_ok]
            · have hdm' : data_len.val ≤ MAX_SHARE_DATA_LEN := by omega
              cases hc : m.compression <;> cases hi : m.integrity_check <;>
                simp [h0, h1, h2unot, h3, hd0, hdm, bind_ok, h1le, h2ge, h3le, hd0', hdm']

theorem validate_share_meta_total (m : core_math.ShareMeta) (data_len : Usize) :
    ∃ r, core_math.validate_share_meta m data_len = ok r :=
  ⟨_, validate_share_meta_eq m data_len⟩

theorem validate_share_meta_ok_iff (m : core_math.ShareMeta) (data_len : Usize) :
    core_math.validate_share_meta m data_len = ok (core.result.Result.Ok ()) ↔
      shareMetaValid m data_len.val := by
  rw [validate_share_meta_eq]
  constructor
  · intro h
    have h1 := ok_inj h
    by_cases hv : shareMetaValid m data_len.val
    · exact hv
    · simp [hv] at h1
  · intro hv
    simp [hv]

theorem validate_share_meta_err_of_not (m : core_math.ShareMeta) (data_len : Usize)
    (hnot : ¬ shareMetaValid m data_len.val) :
    core_math.validate_share_meta m data_len =
      ok (core.result.Result.Err core_math.CoreError.InvalidShareFormat) := by
  rw [validate_share_meta_eq, ite_eq_right hnot]

theorem encoded_share_len_eq (data_len : Usize) :
    if data_len.val = 0 ∨ data_len.val > MAX_SHARE_DATA_LEN then
      core_math.encoded_share_len data_len =
        ok (core.result.Result.Err core_math.CoreError.InvalidShareFormat)
    else
      ∃ total : Usize,
        core_math.encoded_share_len data_len = ok (core.result.Result.Ok total) ∧
        total.val = HEADER_LEN + data_len.val := by
  unfold core_math.encoded_share_len
  rcases CORE_MAX_SHARE_DATA_LEN_eq with ⟨maxLen, hmaxEq, hmaxVal⟩
  rw [hmaxEq]
  by_cases hbad : data_len.val = 0 ∨ data_len.val > MAX_SHARE_DATA_LEN
  · simp only [hbad, ↓reduceIte]
    rcases hbad with hz | hbig
    · have h0 : data_len = 0#usize := usize_eq_of_bv (BitVec.eq_of_toNat_eq hz)
      simp [h0]
    · by_cases h0 : data_len = 0#usize
      · simp [h0]
      · have hgt : maxLen.val < data_len.val := by omega
        simp [h0, hgt, bind_ok]
  · simp only [hbad, ↓reduceIte]
    push Not at hbad
    have hnz : data_len ≠ 0#usize := fun h => hbad.1 (congrArg UScalar.val h)
    have hle : ¬ (maxLen.val < data_len.val) := by omega
    have hmax := usize_max_ge_u32
    have hh : (core_math.CORE_SHARE_HEADER_LEN).val = 13 := by
      unfold core_math.CORE_SHARE_HEADER_LEN; decide
    have hadd_le : (core_math.CORE_SHARE_HEADER_LEN).val + data_len.val ≤ Usize.max := by
      have : MAX_SHARE_DATA_LEN = 67108864 := rfl
      omega
    rcases usize_add_eq core_math.CORE_SHARE_HEADER_LEN data_len hadd_le with ⟨z, hz, hzval⟩
    refine ⟨z, ?_, ?_⟩
    · simp [hnz, hle, bind_ok, hz]
    · have hh' : HEADER_LEN = 13 := rfl
      omega

theorem encoded_share_len_total (data_len : Usize) :
    ∃ r, core_math.encoded_share_len data_len = ok r := by
  have h := encoded_share_len_eq data_len
  split_ifs at h with hbad
  · exact ⟨_, h⟩
  · rcases h with ⟨t, ht, _⟩
    exact ⟨_, ht⟩

-- ============================================================================
-- `encode_share_into`
-- ============================================================================

private theorem encode_share_into_loop_spec
    (out0 data : Slice U8)
    (hlen : out0.length = HEADER_LEN + data.length) :
    core_math.encode_share_into_loop out0 data 0#usize ⦃ out1 =>
      out1.length = out0.length ∧
      out1.val = out0.val.take HEADER_LEN ++ data.val ⦄ := by
  let measure : (Slice U8 × Usize) → Nat := fun s => data.length - s.2.val
  let inv : (Slice U8 × Usize) → Prop :=
    fun (out, i) =>
      i.val ≤ data.length ∧
      out.length = out0.length ∧
      (∀ k, k < HEADER_LEN → ∀ hk : k < out.length, ∀ hk0 : k < out0.length,
        out.val[k]'hk = out0.val[k]'hk0) ∧
      (∀ k, k < i.val → ∀ hk : out.length > HEADER_LEN + k, ∀ hkd : k < data.length,
        out.val[HEADER_LEN + k]'hk = data.val[k]'hkd)
  refine loop.spec_decr_nat measure inv _
    (fun (out1, i1) => core_math.encode_share_into_loop.body data out1 i1)
    (out0, 0#usize) ?_ ⟨by simp, rfl, fun _ _ _ _ => rfl, fun k hk => by scalar_tac⟩
  · rintro ⟨out, i⟩ ⟨hi, houtlen, hhdr, hpay⟩
    dsimp only
    unfold core_math.encode_share_into_loop.body
    by_cases hlt : i.val < data.length
    · have hif : i < Slice.len data := hlt
      simp only [hif, ↓reduceIte]
      rw [slice_index_eq data i hlt, bind_ok]
      have hh : (core_math.CORE_SHARE_HEADER_LEN).val = HEADER_LEN := by
        unfold core_math.CORE_SHARE_HEADER_LEN HEADER_LEN; decide
      have hadd_hdr_le : (core_math.CORE_SHARE_HEADER_LEN).val + i.val ≤ Usize.max := by
        have hout_le : out0.length ≤ Usize.max := out0.property
        rw [hh]
        omega
      rcases usize_add_eq core_math.CORE_SHARE_HEADER_LEN i hadd_hdr_le with
        ⟨pos, hpos, hposval⟩
      have hposval' : pos.val = HEADER_LEN + i.val := by simpa [hh] using hposval
      have hpos_lt : pos.val < out.length := by omega
      rw [hpos, bind_ok, slice_update_eq out pos _ hpos_lt, bind_ok]
      have hi_max : i.val + 1 ≤ Usize.max := by scalar_tac
      rcases usize_add_eq i 1#usize hi_max with ⟨i1, hi1, hi1val⟩
      have hi1val' : i1.val = i.val + 1 := by simpa using hi1val
      rw [hi1, bind_ok]
      simp only [WP.spec_ok]
      refine ⟨⟨by omega, by simp [houtlen], ?_, ?_⟩,
        by change data.length - i1.val < data.length - i.val; omega⟩
      · intro k hk hkl hk0
        have hkne : pos.val ≠ k := by omega
        simp only [Slice.set_val_eq, List.getElem_set_ne hkne]
        have hk_old : k < out.length := by simpa [houtlen] using hkl
        exact hhdr k hk hk_old hk0
      · intro k hk hkl hkd
        by_cases hki : k < i.val
        · have hkne : pos.val ≠ HEADER_LEN + k := by omega
          simp only [Slice.set_val_eq, List.getElem_set_ne hkne]
          have hk_old : HEADER_LEN + k < out.length := by omega
          exact hpay k hki hk_old hkd
        · have keq : k = i.val := by omega
          subst keq
          have hk_set : HEADER_LEN + i.val = pos.val := by omega
          simp only [Slice.set_val_eq, hk_set, List.getElem_set_self]
    · have hif : ¬ (i < Slice.len data) := by simpa using hlt
      simp only [hif, ↓reduceIte, WP.spec_ok]
      have hieq : i.val = data.length := by omega
      refine ⟨houtlen, ?_⟩
      have hlen_all : out.val.length = (out0.val.take HEADER_LEN ++ data.val).length := by
        simp [List.length_take, houtlen, hlen]
      apply List.ext_getElem hlen_all
      intro k hk1 _
      by_cases hkh : k < HEADER_LEN
      · have hk_lhs : k < out.length := hk1
        have hk_rhs : k < (out0.val.take HEADER_LEN).length := by
          simp [List.length_take, hlen, hkh]
        rw [List.getElem_append_left hk_rhs, List.getElem_take]
        exact hhdr k hkh hk_lhs (by omega)
      · have hk_sub : k - HEADER_LEN < data.length := by
          have : k < out0.length := by simpa [houtlen] using hk1
          omega
        have hk_lhs : HEADER_LEN + (k - HEADER_LEN) = k := by omega
        have hk_ge : (out0.val.take HEADER_LEN).length ≤ k := by
          simp [List.length_take, hlen]; omega
        rw [List.getElem_append_right hk_ge]
        have htake_len : (out0.val.take HEADER_LEN).length = HEADER_LEN := by
          simp [List.length_take, hlen]
        have hpay_k := hpay (k - HEADER_LEN) (by omega) (by omega) hk_sub
        simpa [htake_len, hk_lhs] using hpay_k

theorem encode_share_into_eq
    (out : Slice U8) (m : core_math.ShareMeta) (data : Slice U8) :
    if ¬ shareMetaValid m data.length ∨ out.length ≠ HEADER_LEN + data.length then
      core_math.encode_share_into out m data =
        ok (core.result.Result.Err core_math.CoreError.InvalidShareFormat, out)
    else
      ∃ (total : Usize) (out' : Slice U8),
        core_math.encode_share_into out m data =
          ok (core.result.Result.Ok total, out') ∧
        total.val = HEADER_LEN + data.length ∧
        out'.val = encodeShareSpec m data.val := by
  unfold core_math.encode_share_into
  dsimp only
  by_cases hmeta : shareMetaValid m data.length
  · have hmeta_eq := (validate_share_meta_ok_iff m (Slice.len data)).mpr (by simpa using hmeta)
    rw [hmeta_eq, bind_ok, core_result_try_branch_ok, bind_ok]
    dsimp only
    have hdata_max : data.length ≤ MAX_SHARE_DATA_LEN := hmeta.2.2.2.2.2.2
    have hmax := usize_max_ge_u32
    have hh : (core_math.CORE_SHARE_HEADER_LEN).val = HEADER_LEN := by
      unfold core_math.CORE_SHARE_HEADER_LEN HEADER_LEN; decide
    have hadd_le : (core_math.CORE_SHARE_HEADER_LEN).val + (Slice.len data).val ≤ Usize.max := by
      have : MAX_SHARE_DATA_LEN = 67108864 := rfl
      have : HEADER_LEN = 13 := rfl
      rw [hh]
      change HEADER_LEN + data.length ≤ Usize.max
      omega
    rcases usize_add_eq core_math.CORE_SHARE_HEADER_LEN (Slice.len data) hadd_le with
      ⟨expected_len, hexp, hexpval⟩
    have hexpval' : expected_len.val = HEADER_LEN + data.length := by
      simpa [hh] using hexpval
    rw [hexp, bind_ok]
    by_cases hlen : out.length = HEADER_LEN + data.length
    · have hnot : ¬ (¬ shareMetaValid m data.length ∨ out.length ≠ HEADER_LEN + data.length) := by
        simp [hmeta, hlen]
      simp only [hnot, ↓reduceIte]
      have hne_if : ¬ ((Slice.len out != expected_len) = true) := by
        simp only [bne_iff_ne, ne_eq, not_not]
        apply usize_eq_of_bv
        apply BitVec.eq_of_toNat_eq
        change out.length = expected_len.val
        omega
      rw [ite_eq_right hne_if]
      have hmlen : core_math.CORE_SHARE_WIRE_MAGIC.length = 4 := by
        simp [core_math.CORE_SHARE_WIRE_MAGIC]
      have h0 : (0#usize).val < core_math.CORE_SHARE_WIRE_MAGIC.length := by rw [hmlen]; decide
      have h1 : (1#usize).val < core_math.CORE_SHARE_WIRE_MAGIC.length := by rw [hmlen]; decide
      have h2 : (2#usize).val < core_math.CORE_SHARE_WIRE_MAGIC.length := by rw [hmlen]; decide
      have h3 : (3#usize).val < core_math.CORE_SHARE_WIRE_MAGIC.length := by rw [hmlen]; decide
      rw [array_index_eq _ 0#usize h0, bind_ok,
        slice_update_eq _ 0#usize _ (by have : HEADER_LEN = 13 := rfl; simp [hlen]; omega), bind_ok,
        array_index_eq _ 1#usize h1, bind_ok,
        slice_update_eq _ 1#usize _ (by have : HEADER_LEN = 13 := rfl; simp [hlen]; omega), bind_ok,
        array_index_eq _ 2#usize h2, bind_ok,
        slice_update_eq _ 2#usize _ (by have : HEADER_LEN = 13 := rfl; simp [hlen]; omega), bind_ok,
        array_index_eq _ 3#usize h3, bind_ok,
        slice_update_eq _ 3#usize _ (by have : HEADER_LEN = 13 := rfl; simp [hlen]; omega), bind_ok,
        slice_update_eq _ 4#usize _ (by have : HEADER_LEN = 13 := rfl; simp [hlen]; omega), bind_ok]
      have hif_int : (if m.integrity_check then ok 1#u8 else ok 0#u8) =
          ok (if m.integrity_check then 1#u8 else 0#u8) := by
        cases m.integrity_check <;> rfl
      have hif_cmp : (if m.compression then ok 2#u8 else ok 0#u8) =
          ok (if m.compression then 2#u8 else 0#u8) := by
        cases m.compression <;> rfl
      rw [hif_int, bind_ok, hif_cmp, bind_ok]
      simp only [lift, bind_ok]
      rw [slice_update_eq _ 5#usize _ (by have : HEADER_LEN = 13 := rfl; simp [hlen]; omega), bind_ok,
        slice_update_eq _ 6#usize _ (by have : HEADER_LEN = 13 := rfl; simp [hlen]; omega), bind_ok,
        slice_update_eq _ 7#usize _ (by have : HEADER_LEN = 13 := rfl; simp [hlen]; omega), bind_ok,
        slice_update_eq _ 8#usize _ (by have : HEADER_LEN = 13 := rfl; simp [hlen]; omega), bind_ok,
        slice_update_eq _ 9#usize _ (by have : HEADER_LEN = 13 := rfl; simp [hlen]; omega), bind_ok,
        u32_shr_eq _ 8#i32 (by decide) (by decide), bind_ok,
        slice_update_eq _ 10#usize _ (by have : HEADER_LEN = 13 := rfl; simp [hlen]; omega), bind_ok,
        u32_shr_eq _ 16#i32 (by decide) (by decide), bind_ok,
        slice_update_eq _ 11#usize _ (by have : HEADER_LEN = 13 := rfl; simp [hlen]; omega), bind_ok,
        u32_shr_eq _ 24#i32 (by decide) (by decide), bind_ok,
        slice_update_eq _ 12#usize _ (by have : HEADER_LEN = 13 := rfl; simp [hlen]; omega), bind_ok]
      have hs8 : (8#i32).toNat = 8 := by decide
      have hs16 : (16#i32).toNat = 16 := by decide
      have hs24 : (24#i32).toNat = 24 := by decide
      simp only [hs8, hs16, hs24]
      set sHdr := ((((((((((((out.set 0#usize
          core_math.CORE_SHARE_WIRE_MAGIC.val[(0#usize).val]).set
          1#usize core_math.CORE_SHARE_WIRE_MAGIC.val[(1#usize).val]).set
          2#usize core_math.CORE_SHARE_WIRE_MAGIC.val[(2#usize).val]).set
          3#usize core_math.CORE_SHARE_WIRE_MAGIC.val[(3#usize).val]).set
          4#usize core_math.CORE_SHARE_WIRE_VERSION).set
          5#usize ((if m.integrity_check then 1#u8 else 0#u8) |||
            (if m.compression then 2#u8 else 0#u8))).set
          6#usize m.index).set 7#usize m.threshold).set 8#usize m.total_shares).set
          9#usize (UScalar.cast .U8 (UScalar.cast .U32 (Slice.len data) &&& 255#u32))).set
          10#usize (UScalar.cast .U8 ((⟨(UScalar.cast .U32 (Slice.len data)).bv >>> 8⟩ : U32) &&& 255#u32))).set
          11#usize (UScalar.cast .U8 ((⟨(UScalar.cast .U32 (Slice.len data)).bv >>> 16⟩ : U32) &&& 255#u32))).set
          12#usize (UScalar.cast .U8 ((⟨(UScalar.cast .U32 (Slice.len data)).bv >>> 24⟩ : U32) &&& 255#u32))
      have hsHdr_len : sHdr.length = HEADER_LEN + data.length := by
        simp [sHdr, Slice.length, Slice.set_val_eq, hlen]
      rcases result_spec_exists (encode_share_into_loop_spec sHdr data hsHdr_len) with
        ⟨out13, hout13_eq, hout13_len, hout13_val⟩
      rw [hout13_eq, bind_ok]
      refine ⟨expected_len, out13, rfl, hexpval', ?_⟩
      rw [hout13_val]
      unfold encodeShareSpec
      apply congrArg (· ++ data.val)
      have htake_len : (sHdr.val.take HEADER_LEN).length = 13 := by
        simp [List.length_take, hsHdr_len, HEADER_LEN]
      have hspec_len : (encodeShareHeaderSpec m (BitVec.ofNat 32 data.length)).length = 13 := by
        simp [encodeShareHeaderSpec, WIRE_MAGIC, encodeLeU32Bytes]
      have hdata32 : (Slice.len data).val < 2 ^ 32 := by
        have hdl : (Slice.len data).val = data.length := rfl
        have : MAX_SHARE_DATA_LEN = 67108864 := rfl
        omega
      have hcbv := cast_usize_u32_bv (Slice.len data) hdata32
      have hcbv_u32 : UScalar.cast .U32 (Slice.len data) =
          (⟨BitVec.ofNat 32 data.length⟩ : U32) :=
        u32_eq_of_bv hcbv
      have hsetW : BitVec.setWidth 32 (Slice.len data).bv = BitVec.ofNat 32 data.length := by
        apply BitVec.eq_of_toNat_eq
        simp [BitVec.toNat_setWidth]
      have hb9 : (UScalar.cast .U8 (UScalar.cast .U32 (Slice.len data) &&& 255#u32)) =
          ⟨BitVec.setWidth 8 (BitVec.ofNat 32 data.length &&& 255#32)⟩ := by
        rw [hcbv_u32, u8_cast_u32_eq_setWidth]; rfl
      apply list_eq_13 _ _ htake_len hspec_len <;>
        simp [sHdr, Slice.set_val_eq, hlen, HEADER_LEN, encodeShareHeaderSpec,
          WIRE_MAGIC, WIRE_VERSION, packFlags, encodeLeU32Bytes,
          core_math.CORE_SHARE_WIRE_MAGIC, core_math.CORE_SHARE_WIRE_VERSION,
          hb9, hsetW, u8_cast_u32_eq_setWidth]
    · have hbad : ¬ shareMetaValid m data.length ∨ out.length ≠ HEADER_LEN + data.length :=
        Or.inr hlen
      simp only [hbad, ↓reduceIte]
      have hne_if : (Slice.len out != expected_len) = true := by
        simp only [bne_iff_ne, ne_eq]
        intro heq
        apply hlen
        have := congrArg UScalar.val heq
        change out.length = expected_len.val at this
        omega
      simp [hne_if]
  · have hbad : ¬ shareMetaValid m data.length ∨ out.length ≠ HEADER_LEN + data.length :=
      Or.inl hmeta
    simp only [hbad, ↓reduceIte]
    have hmeta_err := validate_share_meta_err_of_not m (Slice.len data) (by simpa using hmeta)
    rw [hmeta_err, bind_ok, core_result_try_branch_err, bind_ok]
    dsimp only
    erw [core_result_from_residual_err, bind_ok]

theorem encode_share_into_total (out : Slice U8) (m : core_math.ShareMeta) (data : Slice U8) :
    ∃ r, core_math.encode_share_into out m data = ok r := by
  have h := encode_share_into_eq out m data
  split_ifs at h with hbad
  · exact ⟨_, h⟩
  · rcases h with ⟨t, o, h, _⟩
    exact ⟨_, h⟩

-- ============================================================================
-- `decode_share_slice` (soundness, totality, and round-trip)
-- ============================================================================

private theorem bv32_255_getLsbD_all_wf :
    ∀ k : Fin 8, (255#32 : BitVec 32).getLsbD k.val = true := by decide

private theorem bv32_255_getLsbD_wf {k : Nat} (hk : k < 8) :
    (255#32 : BitVec 32).getLsbD k = true :=
  bv32_255_getLsbD_all_wf ⟨k, hk⟩

private theorem encode_decodeLeU32Bytes_eq (b0 b1 b2 b3 : BitVec 8) :
    [ (⟨b0⟩ : U8), (⟨b1⟩ : U8), (⟨b2⟩ : U8), (⟨b3⟩ : U8) ] =
      encodeLeU32Bytes (decodeLeU32Bytes b0 b1 b2 b3) := by
  let w : BitVec 32 := decodeLeU32Bytes b0 b1 b2 b3
  have hv0 : BitVec.setWidth 8 (w &&& 255#32) = b0 := by
    apply BitVec.eq_of_getLsbD_eq
    intro i hi
    have h255 := bv32_255_getLsbD_wf hi
    simp only [w, decodeLeU32Bytes, BitVec.getLsbD_setWidth, BitVec.getLsbD_and,
      BitVec.getLsbD_or, BitVec.getLsbD_shiftLeft]
    simp [hi, show i < 32 by omega, show i < 16 by omega, show i < 24 by omega,
      h255]
  have hv1 : BitVec.setWidth 8 ((w >>> 8) &&& 255#32) = b1 := by
    apply BitVec.eq_of_getLsbD_eq
    intro i hi
    have h255 := bv32_255_getLsbD_wf hi
    simp only [w, decodeLeU32Bytes, BitVec.getLsbD_setWidth, BitVec.getLsbD_and,
      BitVec.getLsbD_ushiftRight, BitVec.getLsbD_or, BitVec.getLsbD_shiftLeft]
    simp [hi, show i < 32 by omega, show 8 + i < 32 by omega,
      show 8 + i < 16 by omega, show 8 + i < 24 by omega,
      show 8 ≤ 8 + i by omega, show ¬ (8 + i < 8) by omega,
      show 8 + i - 8 = i by omega, h255]
  have hv2 : BitVec.setWidth 8 ((w >>> 16) &&& 255#32) = b2 := by
    apply BitVec.eq_of_getLsbD_eq
    intro i hi
    have h255 := bv32_255_getLsbD_wf hi
    simp only [w, decodeLeU32Bytes, BitVec.getLsbD_setWidth, BitVec.getLsbD_and,
      BitVec.getLsbD_ushiftRight, BitVec.getLsbD_or, BitVec.getLsbD_shiftLeft]
    simp [hi, show i < 32 by omega, show 16 + i < 32 by omega,
      show ¬ (16 + i < 16) by omega, show 16 + i < 24 by omega,
      show ¬ (16 + i < 8) by omega, show 8 ≤ 16 + i by omega,
      show 8 ≤ 16 + i - 8 by omega, show 16 + i - 16 = i by omega, h255]
  have hv3 : BitVec.setWidth 8 ((w >>> 24) &&& 255#32) = b3 := by
    apply BitVec.eq_of_getLsbD_eq
    intro i hi
    have h255 := bv32_255_getLsbD_wf hi
    simp only [w, decodeLeU32Bytes, BitVec.getLsbD_setWidth, BitVec.getLsbD_and,
      BitVec.getLsbD_ushiftRight, BitVec.getLsbD_or, BitVec.getLsbD_shiftLeft]
    simp [hi, show i < 32 by omega, show 24 + i < 32 by omega,
      show ¬ (24 + i < 24) by omega, show ¬ (24 + i < 16) by omega,
      show ¬ (24 + i < 8) by omega, show 8 ≤ 24 + i by omega,
      show 8 ≤ 24 + i - 8 by omega, show 8 ≤ 24 + i - 16 by omega,
      show 24 + i - 24 = i by omega, h255]
  unfold encodeLeU32Bytes
  change [(⟨b0⟩ : U8), (⟨b1⟩ : U8), (⟨b2⟩ : U8), (⟨b3⟩ : U8)] =
    [ (⟨BitVec.setWidth 8 (w &&& 255#32)⟩ : U8),
      (⟨BitVec.setWidth 8 ((w >>> 8) &&& 255#32)⟩ : U8),
      (⟨BitVec.setWidth 8 ((w >>> 16) &&& 255#32)⟩ : U8),
      (⟨BitVec.setWidth 8 ((w >>> 24) &&& 255#32)⟩ : U8) ]
  rw [hv0, hv1, hv2, hv3]

private theorem u8_flags_pack_eq {f : U8} (hunused : (f &&& ~~~3#u8) = 0#u8) :
    f = packFlags ((f &&& 1#u8) != 0#u8) ((f &&& 2#u8) != 0#u8) := by
  have hall : ∀ x : BitVec 8,
      (x &&& ~~~3#8) ≠ 0#8 ∨
      x = ((if (x &&& 1#8) != 0#8 then 1#8 else 0#8) |||
           (if (x &&& 2#8) != 0#8 then 2#8 else 0#8)) := by
    decide
  have hbv0 : (f.bv &&& ~~~3#8) = 0#8 := congrArg UScalar.bv hunused
  rcases hall f.bv with hbad | hok
  · exact False.elim (hbad hbv0)
  · apply u8_eq_of_bv
    by_cases h1 : (f.bv &&& 1#8) = 0#8
    · have h1u : f &&& 1#u8 = 0#u8 := u8_eq_of_bv h1
      have h1b : ((f &&& 1#u8) != 0#u8) = false := by rw [h1u]; decide
      have h1bv : ((f.bv &&& 1#8) != 0#8) = false := by rw [h1]; decide
      rw [h1bv] at hok
      by_cases h2 : (f.bv &&& 2#8) = 0#8
      · have h2u : f &&& 2#u8 = 0#u8 := u8_eq_of_bv h2
        have h2b : ((f &&& 2#u8) != 0#u8) = false := by rw [h2u]; decide
        have h2bv : ((f.bv &&& 2#8) != 0#8) = false := by rw [h2]; decide
        rw [h2bv] at hok
        dsimp only [packFlags]; rw [h1b, h2b]; exact hok
      · have h2u : f &&& 2#u8 ≠ 0#u8 := fun e => h2 (congrArg UScalar.bv e)
        have h2b : ((f &&& 2#u8) != 0#u8) = true := bne_iff_ne.mpr h2u
        have h2bv : ((f.bv &&& 2#8) != 0#8) = true := bne_iff_ne.mpr h2
        rw [h2bv] at hok
        dsimp only [packFlags]; rw [h1b, h2b]; exact hok
    · have h1u : f &&& 1#u8 ≠ 0#u8 := fun e => h1 (congrArg UScalar.bv e)
      have h1b : ((f &&& 1#u8) != 0#u8) = true := bne_iff_ne.mpr h1u
      have h1bv : ((f.bv &&& 1#8) != 0#8) = true := bne_iff_ne.mpr h1
      rw [h1bv] at hok
      by_cases h2 : (f.bv &&& 2#8) = 0#8
      · have h2u : f &&& 2#u8 = 0#u8 := u8_eq_of_bv h2
        have h2b : ((f &&& 2#u8) != 0#u8) = false := by rw [h2u]; decide
        have h2bv : ((f.bv &&& 2#8) != 0#8) = false := by rw [h2]; decide
        rw [h2bv] at hok
        dsimp only [packFlags]; rw [h1b, h2b]; exact hok
      · have h2u : f &&& 2#u8 ≠ 0#u8 := fun e => h2 (congrArg UScalar.bv e)
        have h2b : ((f &&& 2#u8) != 0#u8) = true := bne_iff_ne.mpr h2u
        have h2bv : ((f.bv &&& 2#8) != 0#8) = true := bne_iff_ne.mpr h2
        rw [h2bv] at hok
        dsimp only [packFlags]; rw [h1b, h2b]; exact hok

private theorem decode_tail_spec
    (bytes : Slice U8) (hlen13 : 13 ≤ bytes.val.length)
    (i12 i13 : U8) :
    (do
      let index ← Slice.index_usize bytes 6#usize
      let threshold ← Slice.index_usize bytes 7#usize
      let total_shares ← Slice.index_usize bytes 8#usize
      if index = 0#u8 then ok (core.result.Result.Err core_math.CoreError.InvalidShareFormat)
      else if index > total_shares then ok (core.result.Result.Err core_math.CoreError.InvalidShareFormat)
      else if threshold < 2#u8 then ok (core.result.Result.Err core_math.CoreError.InvalidShareFormat)
      else if threshold > total_shares then ok (core.result.Result.Err core_math.CoreError.InvalidShareFormat)
      else
        let i14 ← Slice.index_usize bytes 9#usize
        let i15 ← lift (UScalar.cast .U32 i14)
        let i16 ← Slice.index_usize bytes 10#usize
        let i17 ← lift (UScalar.cast .U32 i16)
        let i18 ← i17 <<< 8#i32
        let i19 ← lift (i15 ||| i18)
        let i20 ← Slice.index_usize bytes 11#usize
        let i21 ← lift (UScalar.cast .U32 i20)
        let i22 ← i21 <<< 16#i32
        let i23 ← lift (i19 ||| i22)
        let i24 ← Slice.index_usize bytes 12#usize
        let i25 ← lift (UScalar.cast .U32 i24)
        let i26 ← i25 <<< 24#i32
        let len_u32 ← lift (i23 ||| i26)
        if len_u32 = 0#u32 then ok (core.result.Result.Err core_math.CoreError.InvalidShareFormat)
        else
          let i27 ← core_math.CORE_MAX_SHARE_DATA_LEN
          let i28 ← lift (UScalar.cast .U32 i27)
          if len_u32 > i28 then ok (core.result.Result.Err core_math.CoreError.InvalidShareFormat)
          else
            let len ← lift (UScalar.cast .Usize len_u32)
            let i29 := Slice.len bytes
            let i30 ← core_math.CORE_SHARE_HEADER_LEN + len
            if i29 != i30 then ok (core.result.Result.Err core_math.CoreError.InvalidShareFormat)
            else
              let (_, payload) ← core.slice.Slice.split_at bytes core_math.CORE_SHARE_HEADER_LEN
              ok (core.result.Result.Ok
                (({ index, threshold, total_shares,
                    integrity_check := (i12 != 0#u8),
                    compression := (i13 != 0#u8) } : core_math.ShareMeta), payload))) =
      ok (
        let index := bytes.val[6]'(by omega)
        let threshold := bytes.val[7]'(by omega)
        let total_shares := bytes.val[8]'(by omega)
        let len_bv : BitVec 32 :=
          decodeLeU32Bytes
            (bytes.val[9]'(by omega)).bv (bytes.val[10]'(by omega)).bv
            (bytes.val[11]'(by omega)).bv (bytes.val[12]'(by omega)).bv
        if index = 0#u8 ∨ index > total_shares ∨ threshold < 2#u8 ∨ threshold > total_shares ∨
            len_bv.toNat = 0 ∨ len_bv.toNat > MAX_SHARE_DATA_LEN ∨
            bytes.val.length ≠ HEADER_LEN + len_bv.toNat then
          core.result.Result.Err core_math.CoreError.InvalidShareFormat
        else
          let payload := Slice.from (bytes.val.drop HEADER_LEN) (by
            have := bytes.property
            simp [List.length_drop]; omega)
          core.result.Result.Ok
            (({ index, threshold, total_shares,
                integrity_check := (i12 != 0#u8),
                compression := (i13 != 0#u8) } : core_math.ShareMeta), payload)) := by
  have hk6 : (6#usize).val < bytes.length := by
    have : (6#usize).val = 6 := by decide
    change (6#usize).val < bytes.val.length; omega
  have hk7 : (7#usize).val < bytes.length := by
    have : (7#usize).val = 7 := by decide
    change (7#usize).val < bytes.val.length; omega
  have hk8 : (8#usize).val < bytes.length := by
    have : (8#usize).val = 8 := by decide
    change (8#usize).val < bytes.val.length; omega
  have hk9 : (9#usize).val < bytes.length := by
    have : (9#usize).val = 9 := by decide
    change (9#usize).val < bytes.val.length; omega
  have hk10 : (10#usize).val < bytes.length := by
    have : (10#usize).val = 10 := by decide
    change (10#usize).val < bytes.val.length; omega
  have hk11 : (11#usize).val < bytes.length := by
    have : (11#usize).val = 11 := by decide
    change (11#usize).val < bytes.val.length; omega
  have hk12 : (12#usize).val < bytes.length := by
    have : (12#usize).val = 12 := by decide
    change (12#usize).val < bytes.val.length; omega
  have hv6 : (6#usize).val = 6 := by decide
  have hv7 : (7#usize).val = 7 := by decide
  have hv8 : (8#usize).val = 8 := by decide
  have hv9 : (9#usize).val = 9 := by decide
  have hv10 : (10#usize).val = 10 := by decide
  have hv11 : (11#usize).val = 11 := by decide
  have hv12 : (12#usize).val = 12 := by decide
  rw [slice_index_eq bytes 6#usize hk6, bind_ok,
    slice_index_eq bytes 7#usize hk7, bind_ok,
    slice_index_eq bytes 8#usize hk8, bind_ok]
  simp only [hv6, hv7, hv8]
  by_cases h0 : bytes.val[6]'(by omega) = 0#u8
  · simp [h0]
  · by_cases h1 : (bytes.val[8]'(by omega)).val < (bytes.val[6]'(by omega)).val
    · have h1' : bytes.val[6]'(by omega) > bytes.val[8]'(by omega) := h1
      simp [h0, h1']
    · have h1' : ¬ (bytes.val[6]'(by omega) > bytes.val[8]'(by omega)) := h1
      by_cases h2 : (bytes.val[7]'(by omega)).val < 2
      · have h2' : bytes.val[7]'(by omega) < 2#u8 := by
          change (bytes.val[7]'(by omega)).val < (2#u8).val
          have : (2#u8).val = 2 := by decide
          omega
        simp [h0, h1', h2']
      · have h2' : ¬ (bytes.val[7]'(by omega) < 2#u8) := by
          change ¬ ((bytes.val[7]'(by omega)).val < (2#u8).val)
          have : (2#u8).val = 2 := by decide
          omega
        by_cases h3 : (bytes.val[8]'(by omega)).val < (bytes.val[7]'(by omega)).val
        · have h3' : bytes.val[7]'(by omega) > bytes.val[8]'(by omega) := h3
          simp [h0, h1', h2', h3']
        · have h3' : ¬ (bytes.val[7]'(by omega) > bytes.val[8]'(by omega)) := h3
          rw [ite_eq_right h0, ite_eq_right h1', ite_eq_right h2', ite_eq_right h3']
          rw [slice_index_eq bytes 9#usize hk9,
            slice_index_eq bytes 10#usize hk10,
            slice_index_eq bytes 11#usize hk11,
            slice_index_eq bytes 12#usize hk12]
          simp only [lift, bind_ok]
          rw [u32_shl_eq _ 8#i32 (by decide) (by decide),
            u32_shl_eq _ 16#i32 (by decide) (by decide),
            u32_shl_eq _ 24#i32 (by decide) (by decide)]
          have hs8 : (8#i32).toNat = 8 := by decide
          have hs16 : (16#i32).toNat = 16 := by decide
          have hs24 : (24#i32).toNat = 24 := by decide
          simp only [bind_ok, hv9, hv10, hv11, hv12, hs8, hs16, hs24]
          rcases CORE_MAX_SHARE_DATA_LEN_eq with ⟨maxLen, hmaxEq, hmaxVal⟩
          rw [hmaxEq, bind_ok]
          set len_u32 : U32 :=
            UScalar.cast .U32 (bytes.val[9]'(by omega)) |||
            (⟨(UScalar.cast .U32 (bytes.val[10]'(by omega))).bv <<< 8⟩ : U32) |||
            (⟨(UScalar.cast .U32 (bytes.val[11]'(by omega))).bv <<< 16⟩ : U32) |||
            (⟨(UScalar.cast .U32 (bytes.val[12]'(by omega))).bv <<< 24⟩ : U32)
          have hlen_bv : len_u32.bv =
              decodeLeU32Bytes (bytes.val[9]'(by omega)).bv (bytes.val[10]'(by omega)).bv
                (bytes.val[11]'(by omega)).bv (bytes.val[12]'(by omega)).bv := by
            simp [len_u32, decodeLeU32Bytes]
          have hmax_u32 : (UScalar.cast .U32 maxLen).val = MAX_SHARE_DATA_LEN := by
            have hlt32 : maxLen.val < 4294967296 := by
              have : MAX_SHARE_DATA_LEN = 67108864 := rfl
              omega
            simpa [Nat.mod_eq_of_lt hlt32] using hmaxVal
          by_cases hl0 : len_u32 = 0#u32
          · have hl0' : (decodeLeU32Bytes (bytes.val[9]'(by omega)).bv (bytes.val[10]'(by omega)).bv
                (bytes.val[11]'(by omega)).bv (bytes.val[12]'(by omega)).bv).toNat = 0 := by
              rw [← hlen_bv, hl0]; rfl
            rw [ite_eq_left hl0]
            simp [hl0']
          · have hl0' : (decodeLeU32Bytes (bytes.val[9]'(by omega)).bv (bytes.val[10]'(by omega)).bv
                (bytes.val[11]'(by omega)).bv (bytes.val[12]'(by omega)).bv).toNat ≠ 0 := by
              intro h
              apply hl0
              cases hlu : len_u32
              apply congrArg UScalar.mk
              apply BitVec.eq_of_toNat_eq
              rw [← hlen_bv, hlu] at h
              exact h
            by_cases hlm : (UScalar.cast .U32 maxLen).val < len_u32.val
            · have hlm' : (decodeLeU32Bytes (bytes.val[9]'(by omega)).bv (bytes.val[10]'(by omega)).bv
                  (bytes.val[11]'(by omega)).bv (bytes.val[12]'(by omega)).bv).toNat > MAX_SHARE_DATA_LEN := by
                rw [← hlen_bv]
                change MAX_SHARE_DATA_LEN < len_u32.val
                omega
              have hlmu : len_u32 > UScalar.cast .U32 maxLen := hlm
              rw [ite_eq_right hl0, ite_eq_left hlmu]
              simp [hlm']
            · have hlm' : ¬ ((decodeLeU32Bytes (bytes.val[9]'(by omega)).bv (bytes.val[10]'(by omega)).bv
                  (bytes.val[11]'(by omega)).bv (bytes.val[12]'(by omega)).bv).toNat > MAX_SHARE_DATA_LEN) := by
                rw [← hlen_bv]
                change ¬ (MAX_SHARE_DATA_LEN < len_u32.val)
                omega
              have hlmu : ¬ (len_u32 > UScalar.cast .U32 maxLen) := hlm
              have hlen_u32_le : len_u32.val ≤ MAX_SHARE_DATA_LEN := by omega
              have hmax := usize_max_ge_u32
              have hlen_cast : (UScalar.cast .Usize len_u32).val = len_u32.val :=
                U32.cast_Usize_val_eq len_u32
              have hh : (core_math.CORE_SHARE_HEADER_LEN).val = 13 := by
                unfold core_math.CORE_SHARE_HEADER_LEN; decide
              have hadd_le : (core_math.CORE_SHARE_HEADER_LEN).val +
                  (UScalar.cast .Usize len_u32).val ≤ Usize.max := by
                have : MAX_SHARE_DATA_LEN = 67108864 := rfl
                omega
              rcases usize_add_eq core_math.CORE_SHARE_HEADER_LEN (UScalar.cast .Usize len_u32) hadd_le with
                ⟨exp, hexp, hexpval⟩
              have hexpval' : exp.val = HEADER_LEN + len_u32.val := by
                have hh' : HEADER_LEN = 13 := rfl
                omega
              rw [ite_eq_right hl0, ite_eq_right hlmu]
              rw [hexp, bind_ok]
              by_cases hlencmp : Slice.len bytes = exp
              · have hlencmp' : bytes.val.length = HEADER_LEN +
                    (decodeLeU32Bytes (bytes.val[9]'(by omega)).bv (bytes.val[10]'(by omega)).bv
                      (bytes.val[11]'(by omega)).bv (bytes.val[12]'(by omega)).bv).toNat := by
                  have h1eq : (Slice.len bytes).val = exp.val := congrArg UScalar.val hlencmp
                  rw [← hlen_bv]
                  exact h1eq.trans hexpval'
                rcases slice_split_at_eq bytes core_math.CORE_SHARE_HEADER_LEN (by change 13 ≤ bytes.val.length at hlen13; rw [hh]; exact hlen13) with
                  ⟨_, payload, hsplit, _, _, _, hpdrop⟩
                have hpayeq : payload =
                    Slice.from (bytes.val.drop HEADER_LEN) (by
                      have := bytes.property; simp [List.length_drop]; omega) :=
                  Slice.ext _ _ (by simp [hpdrop, hh, HEADER_LEN])
                have hrhs : ¬ (bytes.val[6]'(by omega) = 0#u8 ∨
                    bytes.val[6]'(by omega) > bytes.val[8]'(by omega) ∨
                    bytes.val[7]'(by omega) < 2#u8 ∨
                    bytes.val[7]'(by omega) > bytes.val[8]'(by omega) ∨
                    (decodeLeU32Bytes (bytes.val[9]'(by omega)).bv (bytes.val[10]'(by omega)).bv
                      (bytes.val[11]'(by omega)).bv (bytes.val[12]'(by omega)).bv).toNat = 0 ∨
                    (decodeLeU32Bytes (bytes.val[9]'(by omega)).bv (bytes.val[10]'(by omega)).bv
                      (bytes.val[11]'(by omega)).bv (bytes.val[12]'(by omega)).bv).toNat > MAX_SHARE_DATA_LEN ∨
                    bytes.val.length ≠ HEADER_LEN +
                      (decodeLeU32Bytes (bytes.val[9]'(by omega)).bv (bytes.val[10]'(by omega)).bv
                        (bytes.val[11]'(by omega)).bv (bytes.val[12]'(by omega)).bv).toNat) := by
                  by_contra h
                  rcases h with h | h | h | h | h | h | h <;> contradiction
                have hblhs : ¬ ((Slice.len bytes != exp) = true) := by simp [hlencmp]
                rw [ite_eq_right hblhs, ite_eq_right hrhs, hsplit, bind_ok, hpayeq]
                rfl
              · have hlencmp' : bytes.val.length ≠ HEADER_LEN +
                    (decodeLeU32Bytes (bytes.val[9]'(by omega)).bv (bytes.val[10]'(by omega)).bv
                      (bytes.val[11]'(by omega)).bv (bytes.val[12]'(by omega)).bv).toNat := by
                  intro h
                  apply hlencmp
                  apply usize_eq_of_bv
                  apply BitVec.eq_of_toNat_eq
                  change bytes.val.length = exp.val
                  have hlen_nat : len_u32.val = (decodeLeU32Bytes (bytes.val[9]'(by omega)).bv
                      (bytes.val[10]'(by omega)).bv (bytes.val[11]'(by omega)).bv
                      (bytes.val[12]'(by omega)).bv).toNat :=
                    congrArg BitVec.toNat hlen_bv
                  rw [hexpval', hlen_nat]
                  exact h
                have hbne : (Slice.len bytes != exp) = true := by simp [hlencmp]
                simp [hbne, hl0', hlm', hlencmp']

theorem decode_share_slice_eq (bytes : Slice U8) :
    core_math.decode_share_slice bytes =
      ok (if h13 : bytes.val.length < 13 then
            core.result.Result.Err core_math.CoreError.InvalidShareFormat
          else if bytes.val[0]'(by omega) ≠ 83#u8 ∨ bytes.val[1]'(by omega) ≠ 72#u8 ∨
                  bytes.val[2]'(by omega) ≠ 83#u8 ∨ bytes.val[3]'(by omega) ≠ 49#u8 ∨
                  bytes.val[4]'(by omega) ≠ 3#u8 ∨ (bytes.val[5]'(by omega) &&& ~~~3#u8) ≠ 0#u8 ∨
                  ((bytes.val[5]'(by omega) &&& 2#u8) ≠ 0#u8 ∧ (bytes.val[5]'(by omega) &&& 1#u8) = 0#u8) then
            core.result.Result.Err core_math.CoreError.InvalidShareFormat
          else
            let index := bytes.val[6]'(by omega)
            let threshold := bytes.val[7]'(by omega)
            let total_shares := bytes.val[8]'(by omega)
            let len_bv : BitVec 32 :=
              decodeLeU32Bytes
                (bytes.val[9]'(by omega)).bv (bytes.val[10]'(by omega)).bv
                (bytes.val[11]'(by omega)).bv (bytes.val[12]'(by omega)).bv
            if index = 0#u8 ∨ index > total_shares ∨ threshold < 2#u8 ∨
               threshold > total_shares ∨ len_bv.toNat = 0 ∨
               len_bv.toNat > MAX_SHARE_DATA_LEN ∨
               bytes.val.length ≠ HEADER_LEN + len_bv.toNat then
              core.result.Result.Err core_math.CoreError.InvalidShareFormat
            else
              let payload := Slice.from (bytes.val.drop HEADER_LEN) (by
                have := bytes.property; simp [List.length_drop]; omega)
              core.result.Result.Ok
                (({ index, threshold, total_shares,
                    integrity_check := ((bytes.val[5]'(by omega) &&& 1#u8) != 0#u8),
                    compression := ((bytes.val[5]'(by omega) &&& 2#u8) != 0#u8) } : core_math.ShareMeta), payload)) := by
  unfold core_math.decode_share_slice
  have hh : (core_math.CORE_SHARE_HEADER_LEN).val = 13 := by
    unfold core_math.CORE_SHARE_HEADER_LEN; decide
  by_cases h13 : bytes.val.length < 13
  · have hif : Slice.len bytes < core_math.CORE_SHARE_HEADER_LEN := by
      change bytes.val.length < (core_math.CORE_SHARE_HEADER_LEN).val
      omega
    simp [h13, hif]
  · have hge13 : 13 ≤ bytes.val.length := by omega
    have hif : ¬ (Slice.len bytes < core_math.CORE_SHARE_HEADER_LEN) := by
      change ¬ (bytes.val.length < (core_math.CORE_SHARE_HEADER_LEN).val)
      omega
    simp only [h13, ↓reduceDIte, hif, ↓reduceIte]
    have hmlen : core_math.CORE_SHARE_WIRE_MAGIC.length = 4 := by
      simp [core_math.CORE_SHARE_WIRE_MAGIC]
    have ha0 : (0#usize).val < core_math.CORE_SHARE_WIRE_MAGIC.length := by rw [hmlen]; decide
    have ha1 : (1#usize).val < core_math.CORE_SHARE_WIRE_MAGIC.length := by rw [hmlen]; decide
    have ha2 : (2#usize).val < core_math.CORE_SHARE_WIRE_MAGIC.length := by rw [hmlen]; decide
    have ha3 : (3#usize).val < core_math.CORE_SHARE_WIRE_MAGIC.length := by rw [hmlen]; decide
    have hb0 : (0#usize).val < bytes.length := by
      have : (0#usize).val = 0 := by decide
      change (0#usize).val < bytes.val.length; omega
    have hb1 : (1#usize).val < bytes.length := by
      have : (1#usize).val = 1 := by decide
      change (1#usize).val < bytes.val.length; omega
    have hb2 : (2#usize).val < bytes.length := by
      have : (2#usize).val = 2 := by decide
      change (2#usize).val < bytes.val.length; omega
    have hb3 : (3#usize).val < bytes.length := by
      have : (3#usize).val = 3 := by decide
      change (3#usize).val < bytes.val.length; omega
    have hb4 : (4#usize).val < bytes.length := by
      have : (4#usize).val = 4 := by decide
      change (4#usize).val < bytes.val.length; omega
    have hb5 : (5#usize).val < bytes.length := by
      have : (5#usize).val = 5 := by decide
      change (5#usize).val < bytes.val.length; omega
    have hmagic0 : core_math.CORE_SHARE_WIRE_MAGIC.val[(0#usize).val] = 83#u8 := by
      simp [core_math.CORE_SHARE_WIRE_MAGIC]
    have hmagic1 : core_math.CORE_SHARE_WIRE_MAGIC.val[(1#usize).val] = 72#u8 := by
      simp [core_math.CORE_SHARE_WIRE_MAGIC]
    have hmagic2 : core_math.CORE_SHARE_WIRE_MAGIC.val[(2#usize).val] = 83#u8 := by
      simp [core_math.CORE_SHARE_WIRE_MAGIC]
    have hmagic3 : core_math.CORE_SHARE_WIRE_MAGIC.val[(3#usize).val] = 49#u8 := by
      simp [core_math.CORE_SHARE_WIRE_MAGIC]
    have hver : core_math.CORE_SHARE_WIRE_VERSION = 3#u8 := by
      unfold core_math.CORE_SHARE_WIRE_VERSION; rfl
    have hv0 : (0#usize).val = 0 := by decide
    have hv1 : (1#usize).val = 1 := by decide
    have hv2 : (2#usize).val = 2 := by decide
    have hv3 : (3#usize).val = 3 := by decide
    have hv4 : (4#usize).val = 4 := by decide
    have hv5 : (5#usize).val = 5 := by decide
    rw [slice_index_eq bytes 0#usize hb0, bind_ok,
      array_index_eq _ 0#usize ha0, bind_ok, hmagic0]
    simp only [hv0]
    by_cases hm0 : bytes.val[0]'(by omega) = 83#u8
    · simp only [hm0, ne_eq, not_true_eq_false, false_or]
      rw [ite_eq_right (by decide : ¬ ((83#u8 != 83#u8) = true))]
      rw [slice_index_eq bytes 1#usize hb1, bind_ok,
        array_index_eq _ 1#usize ha1, bind_ok, hmagic1]
      simp only [hv1]
      by_cases hm1 : bytes.val[1]'(by omega) = 72#u8
      · simp only [hm1, not_true_eq_false, false_or]
        rw [ite_eq_right (by decide : ¬ ((72#u8 != 72#u8) = true))]
        rw [slice_index_eq bytes 2#usize hb2, bind_ok,
          array_index_eq _ 2#usize ha2, bind_ok, hmagic2]
        simp only [hv2]
        by_cases hm2 : bytes.val[2]'(by omega) = 83#u8
        · simp only [hm2, not_true_eq_false, false_or]
          rw [ite_eq_right (by decide : ¬ ((83#u8 != 83#u8) = true))]
          rw [slice_index_eq bytes 3#usize hb3, bind_ok,
            array_index_eq _ 3#usize ha3, bind_ok, hmagic3]
          simp only [hv3]
          by_cases hm3 : bytes.val[3]'(by omega) = 49#u8
          · simp only [hm3, not_true_eq_false, false_or]
            rw [ite_eq_right (by decide : ¬ ((49#u8 != 49#u8) = true))]
            rw [slice_index_eq bytes 4#usize hb4, bind_ok, hver]
            simp only [hv4]
            by_cases hv : bytes.val[4]'(by omega) = 3#u8
            · simp only [hv, not_true_eq_false, false_or]
              rw [ite_eq_right (by decide : ¬ ((3#u8 != 3#u8) = true))]
              rw [slice_index_eq bytes 5#usize hb5, bind_ok]
              simp only [lift, bind_ok, hv5]
              by_cases hu : (bytes.val[5]'(by omega) &&& ~~~3#u8) = 0#u8
              · have hu_f : ¬ (((bytes.val[5]'(by omega) &&& ~~~3#u8) != 0#u8) = true) := by
                  rw [hu]; decide
                rw [ite_eq_right hu_f]
                simp only [hu, not_true_eq_false, false_or]
                by_cases hcmp : (bytes.val[5]'(by omega) &&& 2#u8) = 0#u8
                · have hcmp_f : ¬ (((bytes.val[5]'(by omega) &&& 2#u8) != 0#u8) = true) := by
                    rw [hcmp]; decide
                  have hci_f : ¬ ((bytes.val[5]'(by omega) &&& 2#u8) ≠ 0#u8 ∧
                      (bytes.val[5]'(by omega) &&& 1#u8) = 0#u8) := by
                    simp [hcmp]
                  rw [ite_eq_right hcmp_f, ite_eq_right hci_f]
                  have htail := decode_tail_spec bytes hge13 (bytes.val[5]'(by omega) &&& 1#u8)
                    (bytes.val[5]'(by omega) &&& 2#u8)
                  dsimp only at htail
                  simp only [lift, bind_ok, ne_eq] at htail
                  exact htail
                · have hcmp_bne : ((bytes.val[5]'(by omega) &&& 2#u8) != 0#u8) = true :=
                    bne_iff_ne.mpr hcmp
                  by_cases hint : (bytes.val[5]'(by omega) &&& 1#u8) = 0#u8
                  · have hint_f : ¬ (((bytes.val[5]'(by omega) &&& 1#u8) != 0#u8) = true) := by
                      rw [hint]; decide
                    rw [ite_eq_left hcmp_bne, ite_eq_right hint_f]
                    simp [hcmp, hint]
                  · have hint_bne : ((bytes.val[5]'(by omega) &&& 1#u8) != 0#u8) = true :=
                      bne_iff_ne.mpr hint
                    have hci_f : ¬ ((bytes.val[5]'(by omega) &&& 2#u8) ≠ 0#u8 ∧
                        (bytes.val[5]'(by omega) &&& 1#u8) = 0#u8) := by
                      simp [hint]
                    rw [ite_eq_left hcmp_bne, ite_eq_left hint_bne, ite_eq_right hci_f]
                    have htail := decode_tail_spec bytes hge13 (bytes.val[5]'(by omega) &&& 1#u8)
                      (bytes.val[5]'(by omega) &&& 2#u8)
                    dsimp only at htail
                    simp only [lift, bind_ok, ne_eq] at htail
                    exact htail
              · have hu' : ((bytes.val[5]'(by omega) &&& ~~~3#u8) != 0#u8) = true :=
                  bne_iff_ne.mpr hu
                rw [ite_eq_left hu', ite_eq_left (Or.inl hu)]
            · have hv' : (bytes.val[4]'(by omega) != 3#u8) = true := bne_iff_ne.mpr hv
              rw [ite_eq_left hv']
              simp [hv]
          · have hm3' : (bytes.val[3]'(by omega) != 49#u8) = true := bne_iff_ne.mpr hm3
            rw [ite_eq_left hm3']
            simp [hm3]
        · have hm2' : (bytes.val[2]'(by omega) != 83#u8) = true := bne_iff_ne.mpr hm2
          rw [ite_eq_left hm2']
          simp [hm2]
      · have hm1' : (bytes.val[1]'(by omega) != 72#u8) = true := bne_iff_ne.mpr hm1
        rw [ite_eq_left hm1']
        simp [hm1]
    · have hm0' : (bytes.val[0]'(by omega) != 83#u8) = true := bne_iff_ne.mpr hm0
      rw [ite_eq_left hm0']
      simp [hm0]

theorem decode_share_slice_total (bytes : Slice U8) :
    ∃ r, core_math.decode_share_slice bytes = ok r :=
  ⟨_, decode_share_slice_eq bytes⟩

theorem decode_share_slice_sound
    (bytes : Slice U8) (m : core_math.ShareMeta) (payload : Slice U8)
    (hok : core_math.decode_share_slice bytes = ok (core.result.Result.Ok (m, payload))) :
    shareMetaValid m payload.length ∧
    bytes.val = encodeShareSpec m payload.val := by
  rw [decode_share_slice_eq] at hok
  have hres := ok_inj hok
  by_cases h13 : bytes.val.length < 13
  · simp [h13] at hres
  · have hge13 : 13 ≤ bytes.val.length := by omega
    simp only [h13, ↓reduceDIte] at hres
    by_cases hhdr : bytes.val[0]'(by omega) ≠ 83#u8 ∨ bytes.val[1]'(by omega) ≠ 72#u8 ∨
        bytes.val[2]'(by omega) ≠ 83#u8 ∨ bytes.val[3]'(by omega) ≠ 49#u8 ∨
        bytes.val[4]'(by omega) ≠ 3#u8 ∨ (bytes.val[5]'(by omega) &&& ~~~3#u8) ≠ 0#u8 ∨
        ((bytes.val[5]'(by omega) &&& 2#u8) ≠ 0#u8 ∧ (bytes.val[5]'(by omega) &&& 1#u8) = 0#u8)
    · rw [ite_eq_left hhdr] at hres
      cases hres
    · rw [ite_eq_right hhdr] at hres
      push Not at hhdr
      rcases hhdr with ⟨hm0, hm1, hm2, hm3, hv, hu, hci⟩
      set len_bv : BitVec 32 :=
        decodeLeU32Bytes (bytes.val[9]'(by omega)).bv (bytes.val[10]'(by omega)).bv
          (bytes.val[11]'(by omega)).bv (bytes.val[12]'(by omega)).bv
      by_cases hbad : bytes.val[6]'(by omega) = 0#u8 ∨
          bytes.val[6]'(by omega) > bytes.val[8]'(by omega) ∨
          bytes.val[7]'(by omega) < 2#u8 ∨ bytes.val[7]'(by omega) > bytes.val[8]'(by omega) ∨
          len_bv.toNat = 0 ∨ len_bv.toNat > MAX_SHARE_DATA_LEN ∨
          bytes.val.length ≠ HEADER_LEN + len_bv.toNat
      · rw [ite_eq_left hbad] at hres
        cases hres
      · rw [ite_eq_right hbad] at hres
        simp only [core.result.Result.Ok.injEq, Prod.mk.injEq] at hres
        push Not at hbad
        rcases hres with ⟨rfl, rfl⟩
        rcases hbad with ⟨hi0, hit, ht2, htt, hl0, hlm, hlen_eq⟩
        have hpay_len : (Slice.from (bytes.val.drop HEADER_LEN) (by
            have := bytes.property; simp [List.length_drop]; omega)).length = len_bv.toNat := by
          have : HEADER_LEN = 13 := rfl
          simp [List.length_drop]
          omega
        unfold shareMetaValid
        dsimp only
        refine ⟨⟨hi0, ?_, ?_, ?_, ?_, ?_, ?_⟩, ?_⟩
        · change (bytes.val[6]'(by omega)).val ≤ (bytes.val[8]'(by omega)).val at hit; omega
        · change (2#u8).val ≤ (bytes.val[7]'(by omega)).val at ht2
          have : (2#u8).val = 2 := by decide
          omega
        · change (bytes.val[7]'(by omega)).val ≤ (bytes.val[8]'(by omega)).val at htt; omega
        · intro hcmp
          simp only [bne_iff_ne, ne_eq] at hcmp ⊢
          exact hci hcmp
        · omega
        · omega
        · unfold encodeShareSpec encodeShareHeaderSpec
          have hdrop_coe : (Slice.from (bytes.val.drop HEADER_LEN) (by
              have := bytes.property; simp [List.length_drop]; omega)).val =
              bytes.val.drop HEADER_LEN := by simp
          rw [hdrop_coe]
          conv_lhs => rw [← List.take_append_drop HEADER_LEN bytes.val]
          congr 1
          have htake_len : (bytes.val.take HEADER_LEN).length = 13 := by
            simp [List.length_take, HEADER_LEN]; omega
          have hspec_len : (WIRE_MAGIC ++
              [WIRE_VERSION, packFlags ((bytes.val[5]'(by omega) &&& 1#u8) != 0#u8)
                ((bytes.val[5]'(by omega) &&& 2#u8) != 0#u8),
               bytes.val[6]'(by omega), bytes.val[7]'(by omega), bytes.val[8]'(by omega)] ++
              encodeLeU32Bytes len_bv).length = 13 := by
            simp [WIRE_MAGIC, encodeLeU32Bytes]
          have hbv_eq : BitVec.ofNat 32 (bytes.val.drop HEADER_LEN).length = len_bv := by
            have hlen_drop : (bytes.val.drop HEADER_LEN).length = len_bv.toNat := by
              simpa [Slice.length, hdrop_coe] using hpay_len
            rw [hlen_drop]
            apply BitVec.eq_of_toNat_eq
            simp
          rw [hbv_eq]
          dsimp only
          have hflags := u8_flags_pack_eq hu
          have hle := encode_decodeLeU32Bytes_eq (bytes.val[9]'(by omega)).bv
            (bytes.val[10]'(by omega)).bv (bytes.val[11]'(by omega)).bv (bytes.val[12]'(by omega)).bv
          change [(bytes.val[9]'(by omega)), (bytes.val[10]'(by omega)),
              (bytes.val[11]'(by omega)), (bytes.val[12]'(by omega))] =
            encodeLeU32Bytes len_bv at hle
          have hb9 : bytes.val[9]'(by omega) = (encodeLeU32Bytes len_bv)[0]'(by simp [encodeLeU32Bytes]) :=
            congrArg (fun l => l[0]!) hle
          have hb10 : bytes.val[10]'(by omega) = (encodeLeU32Bytes len_bv)[1]'(by simp [encodeLeU32Bytes]) :=
            congrArg (fun l => l[1]!) hle
          have hb11 : bytes.val[11]'(by omega) = (encodeLeU32Bytes len_bv)[2]'(by simp [encodeLeU32Bytes]) :=
            congrArg (fun l => l[2]!) hle
          have hb12 : bytes.val[12]'(by omega) = (encodeLeU32Bytes len_bv)[3]'(by simp [encodeLeU32Bytes]) :=
            congrArg (fun l => l[3]!) hle
          apply list_eq_13 _ _ htake_len hspec_len
          · simp only [List.getElem_take, HEADER_LEN, WIRE_MAGIC, List.cons_append,
              List.nil_append, List.getElem_cons_zero]; exact hm0
          · simp only [List.getElem_take, HEADER_LEN, WIRE_MAGIC, List.cons_append,
              List.nil_append, List.getElem_cons_succ, List.getElem_cons_zero]; exact hm1
          · simp only [List.getElem_take, HEADER_LEN, WIRE_MAGIC, List.cons_append,
              List.nil_append, List.getElem_cons_succ, List.getElem_cons_zero]; exact hm2
          · simp only [List.getElem_take, HEADER_LEN, WIRE_MAGIC, List.cons_append,
              List.nil_append, List.getElem_cons_succ, List.getElem_cons_zero]; exact hm3
          · simp only [List.getElem_take, HEADER_LEN, WIRE_MAGIC, WIRE_VERSION, List.cons_append,
              List.nil_append, List.getElem_cons_succ, List.getElem_cons_zero]; exact hv
          · simp only [List.getElem_take, HEADER_LEN, WIRE_MAGIC, List.cons_append,
              List.nil_append, List.getElem_cons_succ, List.getElem_cons_zero]; exact hflags
          · simp only [List.getElem_take, HEADER_LEN, WIRE_MAGIC, List.cons_append,
              List.nil_append, List.getElem_cons_succ, List.getElem_cons_zero]
          · simp only [List.getElem_take, HEADER_LEN, WIRE_MAGIC, List.cons_append,
              List.nil_append, List.getElem_cons_succ, List.getElem_cons_zero]
          · simp only [List.getElem_take, HEADER_LEN, WIRE_MAGIC, List.cons_append,
              List.nil_append, List.getElem_cons_succ, List.getElem_cons_zero]
          · simp only [List.getElem_take, HEADER_LEN, WIRE_MAGIC, encodeLeU32Bytes, List.cons_append,
              List.nil_append, List.getElem_cons_succ, List.getElem_cons_zero] at hb9 ⊢
            exact hb9
          · simp only [List.getElem_take, HEADER_LEN, WIRE_MAGIC, encodeLeU32Bytes, List.cons_append,
              List.nil_append, List.getElem_cons_succ, List.getElem_cons_zero] at hb10 ⊢
            exact hb10
          · simp only [List.getElem_take, HEADER_LEN, WIRE_MAGIC, encodeLeU32Bytes, List.cons_append,
              List.nil_append, List.getElem_cons_succ, List.getElem_cons_zero] at hb11 ⊢
            exact hb11
          · simp only [List.getElem_take, HEADER_LEN, WIRE_MAGIC, encodeLeU32Bytes, List.cons_append,
              List.nil_append, List.getElem_cons_succ, List.getElem_cons_zero] at hb12 ⊢
            exact hb12

private theorem decode_share_slice_encodeShareSpec
    (bytes : Slice U8) (m : core_math.ShareMeta) (data : Slice U8)
    (hmeta : shareMetaValid m data.length)
    (hbytes : bytes.val = encodeShareSpec m data.val) :
    core_math.decode_share_slice bytes = ok (core.result.Result.Ok (m, data)) := by
  rw [decode_share_slice_eq]
  have hlen : bytes.length = HEADER_LEN + data.length := by
    have h1 : bytes.val.length = (encodeShareSpec m data.val).length := congrArg List.length hbytes
    simp [encodeShareSpec, encodeShareHeaderSpec, WIRE_MAGIC, encodeLeU32Bytes] at h1
    change bytes.val.length = 13 + data.val.length
    omega
  have hlen_val : bytes.val.length = HEADER_LEN + data.length := hlen
  have hn13 : ¬ (bytes.val.length < 13) := by unfold HEADER_LEN at hlen_val; omega
  have hb (k : Nat) (hk : k < bytes.length) :
      bytes.val[k] = (encodeShareSpec m data.val)[k]'(by
        have hlen' : bytes.val.length = (encodeShareSpec m data.val).length :=
          congrArg List.length hbytes
        omega) := by
    simp [hbytes]
  have hb0 : bytes.val[0]'(by omega) = 83#u8 := by
    simpa [encodeShareSpec, encodeShareHeaderSpec, WIRE_MAGIC] using hb 0 (by unfold HEADER_LEN at hlen; omega)
  have hb1 : bytes.val[1]'(by omega) = 72#u8 := by
    simpa [encodeShareSpec, encodeShareHeaderSpec, WIRE_MAGIC] using hb 1 (by unfold HEADER_LEN at hlen; omega)
  have hb2 : bytes.val[2]'(by omega) = 83#u8 := by
    simpa [encodeShareSpec, encodeShareHeaderSpec, WIRE_MAGIC] using hb 2 (by unfold HEADER_LEN at hlen; omega)
  have hb3 : bytes.val[3]'(by omega) = 49#u8 := by
    simpa [encodeShareSpec, encodeShareHeaderSpec, WIRE_MAGIC] using hb 3 (by unfold HEADER_LEN at hlen; omega)
  have hb4 : bytes.val[4]'(by omega) = 3#u8 := by
    simpa [encodeShareSpec, encodeShareHeaderSpec, WIRE_MAGIC, WIRE_VERSION] using hb 4 (by unfold HEADER_LEN at hlen; omega)
  have hb5 : bytes.val[5]'(by omega) = packFlags m.integrity_check m.compression := by
    simpa [encodeShareSpec, encodeShareHeaderSpec, WIRE_MAGIC] using hb 5 (by unfold HEADER_LEN at hlen; omega)
  have hb6 : bytes.val[6]'(by omega) = m.index := by
    simpa [encodeShareSpec, encodeShareHeaderSpec, WIRE_MAGIC] using hb 6 (by unfold HEADER_LEN at hlen; omega)
  have hb7 : bytes.val[7]'(by omega) = m.threshold := by
    simpa [encodeShareSpec, encodeShareHeaderSpec, WIRE_MAGIC] using hb 7 (by unfold HEADER_LEN at hlen; omega)
  have hb8 : bytes.val[8]'(by omega) = m.total_shares := by
    simpa [encodeShareSpec, encodeShareHeaderSpec, WIRE_MAGIC] using hb 8 (by unfold HEADER_LEN at hlen; omega)
  have hb9 : bytes.val[9]'(by omega) = ⟨BitVec.setWidth 8 (BitVec.ofNat 32 data.length &&& 255#32)⟩ := by
    simpa [encodeShareSpec, encodeShareHeaderSpec, WIRE_MAGIC, encodeLeU32Bytes] using
      hb 9 (by unfold HEADER_LEN at hlen; omega)
  have hb10 : bytes.val[10]'(by omega) = ⟨BitVec.setWidth 8 ((BitVec.ofNat 32 data.length >>> 8) &&& 255#32)⟩ := by
    simpa [encodeShareSpec, encodeShareHeaderSpec, WIRE_MAGIC, encodeLeU32Bytes] using
      hb 10 (by unfold HEADER_LEN at hlen; omega)
  have hb11 : bytes.val[11]'(by omega) = ⟨BitVec.setWidth 8 ((BitVec.ofNat 32 data.length >>> 16) &&& 255#32)⟩ := by
    simpa [encodeShareSpec, encodeShareHeaderSpec, WIRE_MAGIC, encodeLeU32Bytes] using
      hb 11 (by unfold HEADER_LEN at hlen; omega)
  have hb12 : bytes.val[12]'(by omega) = ⟨BitVec.setWidth 8 ((BitVec.ofNat 32 data.length >>> 24) &&& 255#32)⟩ := by
    simpa [encodeShareSpec, encodeShareHeaderSpec, WIRE_MAGIC, encodeLeU32Bytes] using
      hb 12 (by unfold HEADER_LEN at hlen; omega)
  have hu : (bytes.val[5]'(by omega) &&& ~~~3#u8) = 0#u8 := by
    rw [hb5]; exact packFlags_unused_zero m.integrity_check m.compression
  have hint_flag : ((bytes.val[5]'(by omega) &&& 1#u8) != 0#u8) = m.integrity_check := by
    rw [hb5]; exact packFlags_integrity m.integrity_check m.compression
  have hcmp_flag : ((bytes.val[5]'(by omega) &&& 2#u8) != 0#u8) = m.compression := by
    rw [hb5]; exact packFlags_compression m.integrity_check m.compression
  have hci_ok : ¬ ((bytes.val[5]'(by omega) &&& 2#u8) ≠ 0#u8 ∧ (bytes.val[5]'(by omega) &&& 1#u8) = 0#u8) := by
    rintro ⟨hc, hi⟩
    have hc' : m.compression = true := by rw [← hcmp_flag]; simp [hc]
    have hi' : m.integrity_check = false := by rw [← hint_flag]; simp [hi]
    have := hmeta.2.2.2.2.1 hc'
    rw [hi'] at this
    cases this
  have hlen_bv : decodeLeU32Bytes (bytes.val[9]'(by omega)).bv (bytes.val[10]'(by omega)).bv
      (bytes.val[11]'(by omega)).bv (bytes.val[12]'(by omega)).bv = BitVec.ofNat 32 data.length := by
    rw [hb9, hb10, hb11, hb12]
    exact decode_encodeLeU32Bytes (BitVec.ofNat 32 data.length)
  have hlt32 : data.length < 2 ^ 32 := by
    have hmaxd := hmeta.2.2.2.2.2.2
    have h67 : MAX_SHARE_DATA_LEN = 67108864 := rfl
    change data.val.length ≤ MAX_SHARE_DATA_LEN at hmaxd
    change data.val.length < 2 ^ 32
    rw [h67] at hmaxd
    omega
  have hbv_nat : (BitVec.ofNat 32 data.length).toNat = data.length := by
    rw [BitVec.toNat_ofNat]
    exact Nat.mod_eq_of_lt hlt32
  have hi0 : bytes.val[6]'(by omega) ≠ 0#u8 := by rw [hb6]; exact hmeta.1
  have hit : ¬ (bytes.val[6]'(by omega) > bytes.val[8]'(by omega)) := by
    rw [hb6, hb8]; change ¬ (m.total_shares.val < m.index.val); have := hmeta.2.1; omega
  have ht2 : ¬ (bytes.val[7]'(by omega) < 2#u8) := by
    rw [hb7]; change ¬ (m.threshold.val < (2#u8).val)
    have : (2#u8).val = 2 := by decide
    have := hmeta.2.2.1; omega
  have htt : ¬ (bytes.val[7]'(by omega) > bytes.val[8]'(by omega)) := by
    rw [hb7, hb8]; change ¬ (m.total_shares.val < m.threshold.val); have := hmeta.2.2.2.1; omega
  have hl1 : data.length ≠ 0 := by have := hmeta.2.2.2.2.2.1; omega
  have hlm : ¬ (data.length > MAX_SHARE_DATA_LEN) := by have := hmeta.2.2.2.2.2.2; omega
  have hpay_eq : Slice.from (bytes.val.drop HEADER_LEN) (by
      have := bytes.property; simp [List.length_drop]; omega) = data := by
    apply Slice.ext_getElem
    · simp [List.length_drop, hlen]
    · intro k hk1 _
      have hdrop : bytes.val.drop HEADER_LEN = data.val := by
        rw [hbytes]
        simp [encodeShareSpec, encodeShareHeaderSpec, WIRE_MAGIC, encodeLeU32Bytes, HEADER_LEN]
      simp [hdrop]
  have hm_eq : core_math.ShareMeta.mk
      (bytes.val[6]'(by omega)) (bytes.val[7]'(by omega))
      (bytes.val[8]'(by omega))
      ((bytes.val[5]'(by omega) &&& 1#u8) != 0#u8)
      ((bytes.val[5]'(by omega) &&& 2#u8) != 0#u8) = m := by
    cases m
    simp [hb6, hb7, hb8, hint_flag, hcmp_flag]
  simp only [hn13, ↓reduceDIte]
  simp only [hb0, hb1, hb2, hb3, hb4, hu, hci_ok, not_true_eq_false,
    false_or, ne_eq, ↓reduceIte, hlen_bv, hbv_nat, hi0, hit, ht2, htt, hl1, hlm, hlen_val,
    hpay_eq, hm_eq]

/-- **Canonical Encode-Decode Round-Trip Theorem**:
Encoding any valid `(meta, data)` pair into an exact-sized output slice via
`core_math.encode_share_into` and decoding it via `core_math.decode_share_slice`
always succeeds without panic and recovers `(meta, data)` identically. -/
theorem encode_decode_roundtrip
    (out : Slice U8) (m : core_math.ShareMeta) (data : Slice U8)
    (hmeta : shareMetaValid m data.length)
    (hout : out.length = HEADER_LEN + data.length) :
    ∃ (total : Usize) (encoded decoded : Slice U8),
      core_math.encode_share_into out m data = ok (core.result.Result.Ok total, encoded) ∧
      total.val = HEADER_LEN + data.length ∧
      core_math.decode_share_slice encoded = ok (core.result.Result.Ok (m, decoded)) ∧
      decoded = data := by
  have henc := encode_share_into_eq out m data
  have hcond : ¬ (¬ shareMetaValid m data.length ∨ out.length ≠ HEADER_LEN + data.length) := by
    simp [hmeta, hout]
  rw [ite_eq_right hcond] at henc
  rcases henc with ⟨total, out', henc_eq, htot, hout'⟩
  refine ⟨total, out', data, henc_eq, htot,
    decode_share_slice_encodeShareSpec out' m data hmeta hout', rfl⟩

-- ============================================================================
-- `validate_config_fields`
-- ============================================================================

theorem validate_config_fields_eq
    (chunk_size : Usize)
    (compression integrity_check has_auth_key compress_feature_enabled : Bool) :
    core_math.validate_config_fields chunk_size compression integrity_check has_auth_key
        compress_feature_enabled =
      ok (validateConfigSpec chunk_size.val compression integrity_check has_auth_key
        compress_feature_enabled) := by
  unfold core_math.validate_config_fields validateConfigSpec
  rcases CORE_MAX_CONFIG_CHUNK_SIZE_eq with ⟨maxChunk, hmaxEq, hmaxVal⟩
  rw [hmaxEq, bind_ok]
  by_cases h0 : chunk_size = 0#usize
  · simp [h0]
  · have h0' : chunk_size.val ≠ 0 := fun h => h0 (usize_eq_of_bv (BitVec.eq_of_toNat_eq h))
    by_cases hm : maxChunk.val < chunk_size.val
    · have hm' : chunk_size.val > MAX_CONFIG_CHUNK_SIZE := by omega
      have hmu : chunk_size > maxChunk := hm
      rw [ite_eq_right h0, ite_eq_left hmu]
      simp [h0', hm']
    · have hm' : ¬ (chunk_size.val > MAX_CONFIG_CHUNK_SIZE) := by omega
      have hmu : ¬ (chunk_size > maxChunk) := hm
      rw [ite_eq_right h0, ite_eq_right hmu]
      cases compression <;> cases integrity_check <;> cases has_auth_key <;>
        cases compress_feature_enabled <;>
        simp [h0', hm']

theorem validate_config_fields_total
    (chunk_size : Usize)
    (compression integrity_check has_auth_key compress_feature_enabled : Bool) :
    ∃ r, core_math.validate_config_fields chunk_size compression integrity_check has_auth_key
      compress_feature_enabled = ok r :=
  ⟨_, validate_config_fields_eq chunk_size compression integrity_check has_auth_key
    compress_feature_enabled⟩

end ShamirProofs.Proofs
