module
public import Aeneas
public import ShamirProofs.Generated.Types

@[expose] public section

namespace ShamirProofs.Spec

open Aeneas.Std
open shamir_share

/-!
# Milestone 4 Specification: Canonical Wire Format & Config Validation

Pure invariants and specifications matching `shamir_share::core_math`:
- Share header constants (`WIRE_MAGIC`, `WIRE_VERSION`, `HEADER_LEN`, `MAX_SHARE_DATA_LEN`)
- `shareMetaValid`: structural validity bounds on `ShareMeta` and payload length
- Canonical 4-byte little-endian `u32` encoding/decoding & flag bit packing
- `configValid`: exact specification for `validate_config_fields`
-/

def WIRE_MAGIC : List U8 := [83#u8, 72#u8, 83#u8, 49#u8]
def WIRE_VERSION : U8 := 3#u8
def HEADER_LEN : Nat := 13
def MAX_SHARE_DATA_LEN : Nat := 67108864
def MAX_CONFIG_CHUNK_SIZE : Nat := 67108864

def shareMetaValid (m : core_math.ShareMeta) (data_len : Nat) : Prop :=
  m.index ≠ 0#u8 ∧
  m.index.val ≤ m.total_shares.val ∧
  2 ≤ m.threshold.val ∧
  m.threshold.val ≤ m.total_shares.val ∧
  (m.compression = true → m.integrity_check = true) ∧
  1 ≤ data_len ∧
  data_len ≤ MAX_SHARE_DATA_LEN

def packFlags (integrity compression : Bool) : U8 :=
  (if integrity then 1#u8 else 0#u8) ||| (if compression then 2#u8 else 0#u8)

theorem packFlags_unused_zero (integrity compression : Bool) :
    (packFlags integrity compression &&& ~~~3#u8) = 0#u8 := by
  cases integrity <;> cases compression <;> decide

theorem packFlags_integrity (integrity compression : Bool) :
    ((packFlags integrity compression &&& 1#u8) != 0#u8) = integrity := by
  cases integrity <;> cases compression <;> decide

theorem packFlags_compression (integrity compression : Bool) :
    ((packFlags integrity compression &&& 2#u8) != 0#u8) = compression := by
  cases integrity <;> cases compression <;> decide

def encodeLeU32Bytes (n : BitVec 32) : List U8 :=
  [ ⟨BitVec.setWidth 8 (n &&& 255#32)⟩,
    ⟨BitVec.setWidth 8 ((n >>> 8) &&& 255#32)⟩,
    ⟨BitVec.setWidth 8 ((n >>> 16) &&& 255#32)⟩,
    ⟨BitVec.setWidth 8 ((n >>> 24) &&& 255#32)⟩ ]

def decodeLeU32Bytes (b0 b1 b2 b3 : BitVec 8) : BitVec 32 :=
  (BitVec.setWidth 32 b0) |||
    ((BitVec.setWidth 32 b1) <<< 8) |||
    ((BitVec.setWidth 32 b2) <<< 16) |||
    ((BitVec.setWidth 32 b3) <<< 24)

private theorem bv32_255_getElem_all :
    ∀ k : Fin 8, (255#32 : BitVec 32)[k.val] = true := by decide

private theorem bv32_255_getElem {k : Nat} (hk : k < 8) :
    (255#32 : BitVec 32)[k] = true :=
  bv32_255_getElem_all ⟨k, hk⟩

theorem decode_encodeLeU32Bytes (n : BitVec 32) :
    decodeLeU32Bytes
      (BitVec.setWidth 8 (n &&& 255#32))
      (BitVec.setWidth 8 ((n >>> 8) &&& 255#32))
      (BitVec.setWidth 8 ((n >>> 16) &&& 255#32))
      (BitVec.setWidth 8 ((n >>> 24) &&& 255#32)) = n := by
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [decodeLeU32Bytes, BitVec.getLsbD_or, BitVec.getLsbD_shiftLeft,
    BitVec.getLsbD_setWidth, BitVec.getLsbD_and, BitVec.getLsbD_ushiftRight]
  by_cases h0 : i < 8
  · simp [hi, h0, show i < 16 by omega, show i < 24 by omega, bv32_255_getElem h0]
  · by_cases h1 : i < 16
    · have hsub8 : i - 8 < 8 := by omega
      have hsub8_32 : i - 8 < 32 := by omega
      simp [hi, h0, h1, hsub8, hsub8_32, show i < 24 by omega, bv32_255_getElem hsub8,
        show 8 + (i - 8) = i by omega]
    · by_cases h2 : i < 24
      · have hsub16 : i - 16 < 8 := by omega
        have hsub16_32 : i - 16 < 32 := by omega
        simp [hi, h0, h1, h2, show ¬ (i - 8 < 8) by omega, hsub16, hsub16_32,
          bv32_255_getElem hsub16, show 16 + (i - 16) = i by omega]
      · have hsub24 : i - 24 < 8 := by omega
        have hsub24_32 : i - 24 < 32 := by omega
        simp [hi, h0, h1, h2, show ¬ (i - 8 < 8) by omega,
          show ¬ (i - 16 < 8) by omega, hsub24, hsub24_32,
          bv32_255_getElem hsub24, show 24 + (i - 24) = i by omega]

def encodeShareHeaderSpec (m : core_math.ShareMeta) (dataLen : BitVec 32) : List U8 :=
  WIRE_MAGIC ++
    [ WIRE_VERSION,
      packFlags m.integrity_check m.compression,
      m.index,
      m.threshold,
      m.total_shares ] ++
    encodeLeU32Bytes dataLen

def encodeShareSpec (m : core_math.ShareMeta) (data : List U8) : List U8 :=
  encodeShareHeaderSpec m (BitVec.ofNat 32 data.length) ++ data

def validateConfigSpec
    (chunk_size : Nat) (compression integrity_check has_auth_key compress_feature_enabled : Bool) :
    core.result.Result Unit core_math.CoreError :=
  if chunk_size = 0 ∨ chunk_size > MAX_CONFIG_CHUNK_SIZE then
    .Err .InvalidConfigChunkSize
  else if compression ∧ !integrity_check then
    .Err .InvalidConfigCompressionWithoutIntegrity
  else if has_auth_key ∧ !integrity_check then
    .Err .InvalidConfigAuthKeyWithoutIntegrity
  else if compression ∧ !compress_feature_enabled then
    .Err .InvalidConfigCompressFeatureDisabled
  else
    .Ok ()

end ShamirProofs.Spec
