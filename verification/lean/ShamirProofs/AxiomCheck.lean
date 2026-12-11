import ShamirProofs

/-!
# Axiom Hygiene Gate (`AxiomCheck.lean`)

Prints the axiom dependencies of every top-level specification and verified
implementation theorem across Milestones 1–4. Every theorem must depend solely
on standard Lean 4 axioms (`propext`, `Classical.choice`, `Quot.sound`) — with
zero `sorryAx`, zero `Lean.ofReduceBool`/`Lean.trustCompiler`, and zero custom
axioms.
-/

-- Mathematical specifications (Specs)
#print axioms ShamirProofs.Spec.gf256MulSpec_comm
#print axioms ShamirProofs.Spec.gf256MulSpec_assoc
#print axioms ShamirProofs.Spec.gf256MulSpec_inv_right
#print axioms ShamirProofs.Spec.gf256MulSpec_inv_zero
#print axioms ShamirProofs.Spec.gf256MulSpec_no_zero_divisors
#print axioms ShamirProofs.Spec.evalPolySpec_add
#print axioms ShamirProofs.Spec.shamirPoly_eval
#print axioms ShamirProofs.Spec.shamirPoly_natDegree_le
#print axioms ShamirProofs.Spec.shamirPoly_eval_zero
#print axioms ShamirProofs.Spec.lagrange_interpolation
#print axioms ShamirProofs.Spec.lagrange_sum_one
#print axioms ShamirProofs.Spec.shamir_reconstruct_math
#print axioms ShamirProofs.Spec.shamir_refresh_math
#print axioms ShamirProofs.Spec.decode_encodeLeU32Bytes

-- Milestone 1: GF(256) constant-time arithmetic & field laws (`src/finite_field.rs`)
#print axioms ShamirProofs.Proofs.gf256_multiply_const_time_total
#print axioms ShamirProofs.Proofs.gf256_multiply_const_time_eq
#print axioms ShamirProofs.Proofs.FiniteField_new_eq
#print axioms ShamirProofs.Proofs.FiniteField_multiply_eq
#print axioms ShamirProofs.Proofs.FiniteField_mul_eq
#print axioms ShamirProofs.Proofs.FiniteField_add_eq
#print axioms ShamirProofs.Proofs.FiniteField_sub_eq
#print axioms ShamirProofs.Proofs.FiniteField_add_comm
#print axioms ShamirProofs.Proofs.FiniteField_add_assoc
#print axioms ShamirProofs.Proofs.FiniteField_add_zero
#print axioms ShamirProofs.Proofs.FiniteField_add_self
#print axioms ShamirProofs.Proofs.FiniteField_mul_comm
#print axioms ShamirProofs.Proofs.FiniteField_mul_assoc
#print axioms ShamirProofs.Proofs.FiniteField_mul_one
#print axioms ShamirProofs.Proofs.FiniteField_mul_zero
#print axioms ShamirProofs.Proofs.FiniteField_left_distrib
#print axioms ShamirProofs.Proofs.FiniteField_right_distrib
#print axioms ShamirProofs.Proofs.FiniteField_no_zero_divisors
#print axioms ShamirProofs.Proofs.FiniteField_inverse_eq
#print axioms ShamirProofs.Proofs.FiniteField_inverse_zero
#print axioms ShamirProofs.Proofs.FiniteField_inverse_nonzero
#print axioms ShamirProofs.Proofs.FiniteField_exp_total
#print axioms ShamirProofs.Proofs.FiniteField_exp_eq

-- Milestone 2: Horner polynomial evaluation (`src/core_math.rs`)
#print axioms ShamirProofs.Proofs.eval_poly_horner_total
#print axioms ShamirProofs.Proofs.eval_poly_horner_eq
#print axioms ShamirProofs.Proofs.eval_poly_horner_empty
#print axioms ShamirProofs.Proofs.eval_poly_horner_at_zero
#print axioms ShamirProofs.Proofs.eval_poly_horner_eq_shamirPoly
#print axioms ShamirProofs.Proofs.eval_poly_horner_xor_linear

-- Milestone 3: Share index validation, Lagrange interpolation & proactive refresh (`src/core_math.rs`)
#print axioms ShamirProofs.Proofs.validate_share_indices_eq
#print axioms ShamirProofs.Proofs.validate_share_indices_ok_iff
#print axioms ShamirProofs.Proofs.compute_lagrange_coefficients_from_indices_spec
#print axioms ShamirProofs.Proofs.compute_lagrange_basis_at_target_spec
#print axioms ShamirProofs.Proofs.compute_lagrange_basis_at_target_zero_eq
#print axioms ShamirProofs.Proofs.xor_scaled_slice_eq
#print axioms ShamirProofs.Proofs.validate_refresh_metadata_eq
#print axioms ShamirProofs.Proofs.xor_slices_in_place_eq
#print axioms ShamirProofs.Proofs.shamir_reconstruction_correct
#print axioms ShamirProofs.Proofs.shamir_proactive_refresh_correct

-- Milestone 4: Canonical wire format, round-trip codec & config validation (`src/core_math.rs`)
#print axioms ShamirProofs.Proofs.CORE_MAX_SHARE_DATA_LEN_eq
#print axioms ShamirProofs.Proofs.CORE_MAX_CONFIG_CHUNK_SIZE_eq
#print axioms ShamirProofs.Proofs.validate_share_meta_total
#print axioms ShamirProofs.Proofs.validate_share_meta_eq
#print axioms ShamirProofs.Proofs.validate_share_meta_ok_iff
#print axioms ShamirProofs.Proofs.encoded_share_len_total
#print axioms ShamirProofs.Proofs.encoded_share_len_eq
#print axioms ShamirProofs.Proofs.encode_share_into_total
#print axioms ShamirProofs.Proofs.encode_share_into_eq
#print axioms ShamirProofs.Proofs.decode_share_slice_total
#print axioms ShamirProofs.Proofs.decode_share_slice_eq
#print axioms ShamirProofs.Proofs.decode_share_slice_sound
#print axioms ShamirProofs.Proofs.encode_decode_roundtrip
#print axioms ShamirProofs.Proofs.validate_config_fields_total
#print axioms ShamirProofs.Proofs.validate_config_fields_eq
