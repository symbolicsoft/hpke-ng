//! `SHAKE256.LabeledDerive` (draft-ietf-hpke-hpke §4), shared by the `pq` and
//! `hqc-draft` KEM modules for their `DeriveKeyPair`.

use crate::HpkeError;

/// `DeriveKeyPair` label — draft-ietf-hpke-pq §3.2 (ML-KEM) and §4.2 (hybrids),
/// and draft-reddy-hpke-hqc §3 (HQC).
pub(crate) const DERIVE_KEY_PAIR_LABEL: &[u8] = b"DeriveKeyPair";

/// `SHAKE256.LabeledDerive(ikm, label, context, L)` — the one-stage-KDF labeled
/// derivation of draft-ietf-hpke-hpke §4:
///
/// ```text
/// labeled_ikm = ikm || "HPKE-v1" || suite_id
///               || lengthPrefixed(label) || I2OSP(L, 2) || context
/// return SHAKE256(labeled_ikm, L)
/// ```
///
/// where `lengthPrefixed(x) = I2OSP(len(x), 2) || x`. `context` is empty at
/// every call site here, so it is not a parameter.
///
/// The field order deliberately differs from RFC 9180's `LabeledExpand`, which
/// leads with `I2OSP(L, 2)` and does not length-prefix the label. This is a
/// separate construction introduced for XOF-based KDFs; do not unify them.
pub(crate) fn shake256_labeled_derive(
	suite_id: [u8; 5],
	label: &[u8],
	ikm: &[u8],
	out: &mut [u8],
) -> Result<(), HpkeError> {
	use shake::digest::{ExtendableOutput, Update, XofReader};

	// Both lengths are compile-time constants at every call site (a 13-byte
	// label, a 32- or 64-byte output). Converting fallibly rather than with a
	// truncating cast keeps this free of unreachable panics.
	let label_len = u16::try_from(label.len()).map_err(|_| HpkeError::DeriveKeyPairError)?;
	let out_len = u16::try_from(out.len()).map_err(|_| HpkeError::DeriveKeyPairError)?;

	let mut h = shake::Shake256::default();
	h.update(ikm);
	h.update(b"HPKE-v1");
	h.update(&suite_id);
	h.update(&label_len.to_be_bytes());
	h.update(label);
	h.update(&out_len.to_be_bytes());
	h.finalize_xof().read(out);
	Ok(())
}
