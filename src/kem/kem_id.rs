//! Compile-time validation for caller-chosen HPKE KEM IDs.
//!
//! KEMs that have no IANA codepoint yet are generic over their KEM ID. The ID
//! feeds `suite_id`, so it must never collide with the reserved value or with
//! an ID IANA has assigned to a different KEM.

/// `0x0000` (reserved) and every value in the IANA "HPKE KEM Identifiers"
/// registry (checked 2026-12-03).
pub(crate) const RESERVED_OR_REGISTERED_KEM_IDS: &[u16] = &[
	0x0000, // Reserved
	0x0010, 0x0011, 0x0012, // DHKEM(P-256/P-384/P-521)
	0x0013, 0x0014, 0x0015, // DHKEM(CP-256/CP-384/CP-521)
	0x0016, // DHKEM(secp256k1)
	0x0020, 0x0021, 0x0022, // DHKEM(X25519/X448/X25519+Elligator)
	0x0030, // X25519Kyber768Draft00
	0x0040, 0x0041, 0x0042, // ML-KEM-512/768/1024
	0x0050, 0x0051, // MLKEM768-P256, MLKEM1024-P384
	0x647A, // X-Wing
];

/// Returns `id`, or fails const evaluation if it is reserved or registered.
pub(crate) const fn checked_kem_id(id: u16) -> u16 {
	let mut i = 0;
	while i < RESERVED_OR_REGISTERED_KEM_IDS.len() {
		assert!(
			RESERVED_OR_REGISTERED_KEM_IDS[i] != id,
			"KEM ID is 0x0000 or already assigned by IANA to another KEM"
		);
		i += 1;
	}
	id
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::kem::Kem;

	#[test]
	fn accepts_unassigned() {
		for id in [0x0001, 0x0043, 0x1234, 0xFF11, 0xFFFF] {
			assert_eq!(checked_kem_id(id), id);
		}
	}

	#[test]
	fn rejects_reserved_and_registered() {
		for &id in RESERVED_OR_REGISTERED_KEM_IDS {
			assert!(
				std::panic::catch_unwind(|| checked_kem_id(id)).is_err(),
				"0x{id:04X}"
			);
		}
	}

	#[test]
	fn covers_this_crates_registered_kems() {
		use crate::{
			DhKemK256HkdfSha256, DhKemP256HkdfSha256, DhKemP384HkdfSha384, DhKemP521HkdfSha512,
			DhKemX448HkdfSha512, DhKemX25519HkdfSha256,
		};
		for id in [
			DhKemP256HkdfSha256::ID,
			DhKemP384HkdfSha384::ID,
			DhKemP521HkdfSha512::ID,
			DhKemK256HkdfSha256::ID,
			DhKemX25519HkdfSha256::ID,
			DhKemX448HkdfSha512::ID,
		] {
			assert!(RESERVED_OR_REGISTERED_KEM_IDS.contains(&id), "0x{id:04X}");
		}
		#[cfg(feature = "pq")]
		for id in [
			crate::MlKem768::ID,
			crate::MlKem1024::ID,
			crate::XWingDraft06::ID,
		] {
			assert!(RESERVED_OR_REGISTERED_KEM_IDS.contains(&id), "0x{id:04X}");
		}
	}
}
