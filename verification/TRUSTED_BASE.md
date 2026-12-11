# Trusted Computing Base (TCB) for `shamir_share` Formal Verification

This document records every assumption, external primitive model, and thin wrapper boundary outside the machine-checked Lean 4 proofs in `verification/lean/ShamirProofs/`.

## 1. Verification Toolchain
- **Rust -> LLBC extraction:** `Charon` (`charon cargo --preset=aeneas --start-from shamir_share::finite_field --start-from shamir_share::core_math --opaque subtle -- --no-default-features --locked`)
- **LLBC -> Lean 4 translation:** `Aeneas` (`aeneas -backend lean -split-files -dest verification/lean -subdir ShamirProofs/Generated verification/shamir_core.llbc`)
- **Proof checker:** Lean 4 kernel (`leanprover/lean4:v4.36.0`) via `lake build`
- **Axiom policy:** Zero `sorryAx`, zero custom `axiom` declarations, and only standard Lean 4 axioms (`propext`, `Classical.choice`, `Quot.sound`) enforced by `ShamirProofs/AxiomCheck.lean`.

## 2. Modeled `subtle` Primitives (`verification/lean/ShamirProofs/External/`)

Because `subtle` (`v2.6.1`, feature `core_hint_black_box`) enforces constant-time execution using `core::hint::black_box` hints and `Choice` bit wrappers, `subtle` is treated as opaque during Charon extraction and modeled with transparent Lean `def`s (no `axiom` declarations) in `External/TypesExternal.lean` and `External/FunsExternal.lean`:

1. **`subtle::Choice`** -> `Bool`
2. **`subtle::CtOption<T>`** -> `{ value : T, is_some : Choice }`
3. **`subtle::Choice::from(input: u8)`** (`subtle.Choice.Insts.CoreConvertFromU8.from`)
   - Modeled faithfully to `subtle`'s `debug_assert!(input == 0 || input == 1)` contract: returns `ok false` for `0#u8`, `ok true` for `1#u8`, and `fail .panic` otherwise (so proofs must establish bit inputs are in `{0, 1}`).
4. **`bool::from(choice: Choice)`** (`Bool.Insts.CoreConvertFromChoice.from`) -> `ok c`
5. **`!choice`** (`subtle.Choice.Insts.CoreOpsBitNotChoice.not`) -> `ok (!c)`
6. **`u8::ct_eq(a: &u8, b: &u8)`** (`U8.Insts.SubtleConstantTimeEq.ct_eq`) -> `ok (a == b)`
7. **`u8::conditional_select(a: &u8, b: &u8, choice: Choice)`** (`U8.Insts.SubtleConditionallySelectable.conditional_select`) -> `ok (if choice then b else a)`
8. **`subtle::CtOption::new(value: T, is_some: Choice)`** (`subtle.CtOption.new`) -> `ok { value, is_some }`
9. **`Option::from(ct_option: CtOption<T>)`** (`core.option.Option.Insts.CoreConvertFromCtOption.from`) -> `ok (if co.is_some then some co.value else none)`

## 3. Thin Outer Wrapper Boundary (Excluded from Aeneas)

Only the core math, field arithmetic, Lagrange, slice codec, refresh byte/metadata, and config validation functions in `src/finite_field.rs` and `src/core_math.rs` are extracted and verified in Lean 4. The following outer layers in `src/` remain outside the Aeneas boundary:

1. **Error Formatting & Mapping (`src/error.rs`)**: `From<CoreError> for ShamirError` maps `Copy` `CoreError` variants to public `ShamirError` variants and `alloc::format!` strings.
2. **Fallible Allocation & Memory Hygiene (`src/shamir.rs`, `src/lib.rs`)**:
   - `Share::new`, `Share::to_bytes`, `Share::from_bytes`, and `ShareHelper::try_from` delegate all validation, framing, and decoding to `core_math::{validate_share_meta, encoded_share_len, encode_share_into, decode_share_slice}` *before* performing `Vec::try_reserve_exact`, `Vec::resize`, `extend_from_slice`, and wrapping buffers in `Zeroizing`.
   - `Share::apply_refresh_delta` delegates metadata validation and XOR mutation to `core_math::{validate_refresh_metadata, xor_slices_in_place}`.
3. **Config Pass-Through (`src/config.rs`)**: `Config::with_chunk_size` and `Config::validate` delegate all field invariants to `core_math::validate_config_fields` passing `cfg!(feature = "compress")`.
4. **Scheme Orchestration, Parallelism, RNG, Hashing, Compression & Streaming (`src/shamir.rs`, `src/hsss.rs`)**:
   - `ChaCha20Rng` / `SysRng` / caller `CryptoRng`, SHA-256 / HMAC-SHA256 digests, `zstd` compression/decompression, `rayon` parallel chunking (which calls `core_math::eval_poly_horner` and `core_math::xor_scaled_slice`), streaming framing/I/O, and HSSS orchestration sit outside the Lean proof boundary and are verified by Rust unit/integration/proptest/fuzz tests and `just audit-full`.
5. **Side-Channel Constant-Time Property**: Lean 4 verifies functional correctness, panic-freedom, and overflow-freedom; constant-time branchless codegen is separately verified at the machine-code level by `just audit-asm`.
