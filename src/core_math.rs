use alloc::vec::Vec;

use crate::finite_field::FiniteField;

/// Magic bytes for canonical binary serialized shares (`"SHS1"`).
pub(crate) const CORE_SHARE_WIRE_MAGIC: [u8; 4] = *b"SHS1";
/// Canonical wire format version for binary serialized shares.
pub(crate) const CORE_SHARE_WIRE_VERSION: u8 = 3;
/// Maximum allowed share data length for wire serialization and deserialization (64 MiB).
pub(crate) const CORE_MAX_SHARE_DATA_LEN: usize = 64 * 1024 * 1024;
/// Fixed header size of canonical binary serialized shares in bytes.
pub(crate) const CORE_SHARE_HEADER_LEN: usize = 13;
/// Maximum allowed chunk size for streaming and configuration (64 MiB).
pub(crate) const CORE_MAX_CONFIG_CHUNK_SIZE: usize = 64 * 1024 * 1024;

/// Pure, copyable error enum for Aeneas-verified core operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CoreError {
    InvalidShareIndex(u8),
    InvalidShareFormat,
    InconsistentShareLength,
    InvalidConfigChunkSize,
    InvalidConfigCompressionWithoutIntegrity,
    InvalidConfigAuthKeyWithoutIntegrity,
    InvalidConfigCompressFeatureDisabled,
}

/// Pure, copyable metadata descriptor for share validation and wire framing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ShareMeta {
    pub index: u8,
    pub threshold: u8,
    pub total_shares: u8,
    pub integrity_check: bool,
    pub compression: bool,
}

/// Evaluates `P(x) = secret_byte + sum_{j=1}^{k-1} coeffs[j-1] * x^j` in GF(2^8)
/// using Horner's method.
///
/// Total and panic-free for all `coeffs` slices, including empty slices (returning `secret_byte`).
#[inline(always)]
pub(crate) fn eval_poly_horner(secret_byte: u8, coeffs: &[u8], x: u8) -> u8 {
    if coeffs.is_empty() {
        return secret_byte;
    }
    let x_ff = FiniteField::new(x);
    let mut idx = coeffs.len() - 1;
    let mut acc = FiniteField::new(coeffs[idx]);
    while idx > 0 {
        idx -= 1;
        let coeff = FiniteField::new(coeffs[idx]);
        acc = acc * x_ff + coeff;
    }
    (acc * x_ff + FiniteField::new(secret_byte)).0
}

fn has_zero(indices: &[u8]) -> bool {
    let mut i = 0;
    while i < indices.len() {
        if indices[i] == 0 {
            return true;
        }
        i += 1;
    }
    false
}

fn has_duplicate_from(indices: &[u8], start: usize, val: u8) -> bool {
    let mut j = start;
    while j < indices.len() {
        if indices[j] == val {
            return true;
        }
        j += 1;
    }
    false
}

fn has_duplicate(indices: &[u8]) -> bool {
    let mut a = 0;
    while a < indices.len() {
        if has_duplicate_from(indices, a + 1, indices[a]) {
            return true;
        }
        a += 1;
    }
    false
}

/// Validates that all share x-coordinates are non-zero and pairwise distinct.
pub(crate) fn validate_share_indices(indices: &[u8]) -> core::result::Result<(), CoreError> {
    if has_zero(indices) {
        return Err(CoreError::InvalidShareIndex(0));
    }
    if has_duplicate(indices) {
        return Err(CoreError::InvalidShareFormat);
    }
    Ok(())
}

/// Computes Lagrange interpolation coefficients `L_i(0)` in GF(2^8) for the given share indices.
pub(crate) fn compute_lagrange_coefficients_from_indices(
    indices: &[u8],
) -> core::result::Result<Vec<FiniteField>, CoreError> {
    validate_share_indices(indices)?;

    let mut p = FiniteField::new(1);
    let mut k = 0;
    while k < indices.len() {
        p = p * FiniteField::new(indices[k]);
        k += 1;
    }

    let mut coeffs = Vec::with_capacity(indices.len());
    let mut i = 0;
    while i < indices.len() {
        let x_i = FiniteField::new(indices[i]);
        let x_i_inv = match x_i.inverse() {
            Some(inv) => inv,
            None => return Err(CoreError::InvalidShareIndex(0)),
        };
        let numerator = p * x_i_inv;
        let mut denominator = FiniteField::new(1);
        let mut j = 0;
        while j < indices.len() {
            if i != j {
                let x_j = FiniteField::new(indices[j]);
                denominator = denominator * (x_i + x_j);
            }
            j += 1;
        }
        let den_inv = match denominator.inverse() {
            Some(inv) => inv,
            None => return Err(CoreError::InvalidShareFormat),
        };
        coeffs.push(numerator * den_inv);
        i += 1;
    }

    Ok(coeffs)
}

/// Computes the Lagrange basis polynomials `l_i(target_x)` in GF(2^8) for the given share indices.
///
/// Rejects `0` and duplicate elements in `indices`, while allowing any `target_x` (including `0`).
pub(crate) fn compute_lagrange_basis_at_target(
    indices: &[u8],
    target_x: u8,
) -> core::result::Result<Vec<FiniteField>, CoreError> {
    validate_share_indices(indices)?;

    let target = FiniteField::new(target_x);
    let mut basis = Vec::with_capacity(indices.len());
    let mut i = 0;
    while i < indices.len() {
        let x_i = FiniteField::new(indices[i]);
        let mut num = FiniteField::new(1);
        let mut den = FiniteField::new(1);
        let mut j = 0;
        while j < indices.len() {
            if i != j {
                let x_j = FiniteField::new(indices[j]);
                num = num * (target + x_j);
                den = den * (x_i + x_j);
            }
            j += 1;
        }
        let den_inv = match den.inverse() {
            Some(inv) => inv,
            None => return Err(CoreError::InvalidShareFormat),
        };
        basis.push(num * den_inv);
        i += 1;
    }

    Ok(basis)
}

/// Accumulates `out[i] ^= (coeff * share_data[i])` in GF(2^8) across equal-length slices.
#[inline(always)]
pub(crate) fn xor_scaled_slice(
    out: &mut [u8],
    coeff: FiniteField,
    share_data: &[u8],
) -> core::result::Result<(), CoreError> {
    if out.len() != share_data.len() {
        return Err(CoreError::InconsistentShareLength);
    }
    let len = out.len();
    let out = &mut out[..len];
    let share_data = &share_data[..len];
    let mut i = 0;
    while i < len {
        let term = (coeff * FiniteField::new(share_data[i])).0;
        out[i] ^= term;
        i += 1;
    }
    Ok(())
}

/// Validates share and refresh-delta metadata and lengths before applying a refresh delta.
#[cfg_attr(not(feature = "refresh"), allow(dead_code))]
pub(crate) fn validate_refresh_metadata(
    target: ShareMeta,
    delta: ShareMeta,
    target_len: usize,
    delta_len: usize,
) -> core::result::Result<(), CoreError> {
    if target.index != delta.index {
        return Err(CoreError::InvalidShareIndex(delta.index));
    }
    if target.threshold != delta.threshold
        || target.total_shares != delta.total_shares
        || target.integrity_check != delta.integrity_check
        || target.compression != delta.compression
    {
        return Err(CoreError::InvalidShareFormat);
    }
    if delta_len != target_len {
        return Err(CoreError::InconsistentShareLength);
    }
    Ok(())
}

/// Applies `dst[i] ^= delta[i]` in-place across equal-length slices.
#[cfg_attr(not(feature = "refresh"), allow(dead_code))]
#[inline(always)]
pub(crate) fn xor_slices_in_place(
    dst: &mut [u8],
    delta: &[u8],
) -> core::result::Result<(), CoreError> {
    if dst.len() != delta.len() {
        return Err(CoreError::InconsistentShareLength);
    }
    let len = dst.len();
    let dst = &mut dst[..len];
    let delta = &delta[..len];
    let mut i = 0;
    while i < len {
        dst[i] ^= delta[i];
        i += 1;
    }
    Ok(())
}

/// Validates share metadata and payload length invariants.
pub(crate) fn validate_share_meta(
    meta: ShareMeta,
    data_len: usize,
) -> core::result::Result<(), CoreError> {
    if meta.index == 0
        || meta.index > meta.total_shares
        || meta.threshold < 2
        || meta.threshold > meta.total_shares
    {
        return Err(CoreError::InvalidShareFormat);
    }
    if meta.compression && !meta.integrity_check {
        return Err(CoreError::InvalidShareFormat);
    }
    if data_len == 0 || data_len > CORE_MAX_SHARE_DATA_LEN {
        return Err(CoreError::InvalidShareFormat);
    }
    Ok(())
}

/// Computes the exact wire-encoded byte length for a valid share payload length.
pub(crate) fn encoded_share_len(data_len: usize) -> core::result::Result<usize, CoreError> {
    if data_len == 0 || data_len > CORE_MAX_SHARE_DATA_LEN {
        return Err(CoreError::InvalidShareFormat);
    }
    Ok(CORE_SHARE_HEADER_LEN + data_len)
}

/// Encodes canonical wire format v3 (`SHS1`) into `out`, returning the total byte length written.
#[inline]
pub(crate) fn encode_share_into(
    out: &mut [u8],
    meta: ShareMeta,
    data: &[u8],
) -> core::result::Result<usize, CoreError> {
    validate_share_meta(meta, data.len())?;
    let expected_len = CORE_SHARE_HEADER_LEN + data.len();
    if out.len() != expected_len {
        return Err(CoreError::InvalidShareFormat);
    }

    out[0] = CORE_SHARE_WIRE_MAGIC[0];
    out[1] = CORE_SHARE_WIRE_MAGIC[1];
    out[2] = CORE_SHARE_WIRE_MAGIC[2];
    out[3] = CORE_SHARE_WIRE_MAGIC[3];
    out[4] = CORE_SHARE_WIRE_VERSION;

    let integrity_flag: u8 = if meta.integrity_check { 1 } else { 0 };
    let compression_flag: u8 = if meta.compression { 2 } else { 0 };
    out[5] = integrity_flag | compression_flag;

    out[6] = meta.index;
    out[7] = meta.threshold;
    out[8] = meta.total_shares;

    let len_u32 = data.len() as u32;
    out[9] = (len_u32 & 0xff) as u8;
    out[10] = ((len_u32 >> 8) & 0xff) as u8;
    out[11] = ((len_u32 >> 16) & 0xff) as u8;
    out[12] = ((len_u32 >> 24) & 0xff) as u8;

    out[CORE_SHARE_HEADER_LEN..].copy_from_slice(data);

    Ok(expected_len)
}

/// Validates and decodes canonical wire format v3 (`SHS1`) without allocating.
#[inline]
pub(crate) fn decode_share_slice(
    bytes: &[u8],
) -> core::result::Result<(ShareMeta, &[u8]), CoreError> {
    if bytes.len() < CORE_SHARE_HEADER_LEN {
        return Err(CoreError::InvalidShareFormat);
    }
    if bytes[0] != CORE_SHARE_WIRE_MAGIC[0]
        || bytes[1] != CORE_SHARE_WIRE_MAGIC[1]
        || bytes[2] != CORE_SHARE_WIRE_MAGIC[2]
        || bytes[3] != CORE_SHARE_WIRE_MAGIC[3]
    {
        return Err(CoreError::InvalidShareFormat);
    }
    if bytes[4] != CORE_SHARE_WIRE_VERSION {
        return Err(CoreError::InvalidShareFormat);
    }

    let flags = bytes[5];
    if (flags & !0b11) != 0 {
        return Err(CoreError::InvalidShareFormat);
    }
    let integrity_check = (flags & 1) != 0;
    let compression = (flags & 2) != 0;
    if compression && !integrity_check {
        return Err(CoreError::InvalidShareFormat);
    }

    let index = bytes[6];
    let threshold = bytes[7];
    let total_shares = bytes[8];
    if index == 0 || index > total_shares || threshold < 2 || threshold > total_shares {
        return Err(CoreError::InvalidShareFormat);
    }

    let len_u32: u32 = (bytes[9] as u32)
        | ((bytes[10] as u32) << 8)
        | ((bytes[11] as u32) << 16)
        | ((bytes[12] as u32) << 24);
    if len_u32 == 0 || len_u32 > CORE_MAX_SHARE_DATA_LEN as u32 {
        return Err(CoreError::InvalidShareFormat);
    }

    let len = len_u32 as usize;
    if bytes.len() != CORE_SHARE_HEADER_LEN + len {
        return Err(CoreError::InvalidShareFormat);
    }

    let (_, payload) = bytes.split_at(CORE_SHARE_HEADER_LEN);
    let meta = ShareMeta {
        index,
        threshold,
        total_shares,
        integrity_check,
        compression,
    };
    Ok((meta, payload))
}

/// Validates `Config` field invariants without formatting or allocation.
pub(crate) fn validate_config_fields(
    chunk_size: usize,
    compression: bool,
    integrity_check: bool,
    has_auth_key: bool,
    compress_feature_enabled: bool,
) -> core::result::Result<(), CoreError> {
    if chunk_size == 0 || chunk_size > CORE_MAX_CONFIG_CHUNK_SIZE {
        return Err(CoreError::InvalidConfigChunkSize);
    }
    if compression && !integrity_check {
        return Err(CoreError::InvalidConfigCompressionWithoutIntegrity);
    }
    if has_auth_key && !integrity_check {
        return Err(CoreError::InvalidConfigAuthKeyWithoutIntegrity);
    }
    if !compress_feature_enabled && compression {
        return Err(CoreError::InvalidConfigCompressFeatureDisabled);
    }
    Ok(())
}
