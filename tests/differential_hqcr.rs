//! Cross-implementation tests for the HQC KEMs.
//!
//! 1. KEM layer against `hqcr`, an independent HQC implementation that tracks
//!    the 2025-08-22 specification the draft pins: seed expansion, and
//!    encapsulate-here/decapsulate-there in both directions.
//! 2. `DeriveKeyPair` against seeds computed with Python's `hashlib.shake_256`
//!    from the draft's `LabeledDerive` definition.
//! 3. KEM-ID agility: two different IDs give different `DeriveKeyPair` output
//!    and cannot open each other's messages; equal IDs interoperate.

use hpke_ng::*;
use rand::rngs::SysRng;
use rand_core::{Rng, UnwrapErr};

/// Wire interoperability: public keys and ciphertexts exchanged as bytes, each
/// side holding its own private key.
macro_rules! wire {
	($(#[$attr:meta])* $name:ident, $kem:ty, $params:ty) => {
		#[test]
		$(#[$attr])*
		fn $name() {
			let mut os = SysRng;
			let mut rng = UnwrapErr(&mut os);
			for _ in 0..25 {
				// hpke-ng owns the key pair; hqcr encapsulates to its public key.
				let (sk_ng, pk_ng) = <$kem as Kem>::generate(&mut rng).unwrap();
				let pk_ref = hqcr::PublicKey::<$params>::from_bytes(pk_ng.as_ref()).unwrap();
				let mut m = vec![0u8; <$params as hqcr::HqcParams>::K];
				let mut salt = [0u8; hqcr::SALT_BYTES];
				rng.fill_bytes(&mut m);
				rng.fill_bytes(&mut salt);
				let (ss_ref, ct) = hqcr::kem::encaps_deterministic::<$params>(&pk_ref, &m, &salt);
				let enc = <$kem as Kem>::enc_from_bytes(&ct).unwrap();
				assert_eq!(<$kem as Kem>::decap(&enc, &sk_ng).unwrap().as_ref(), &ss_ref[..]);

				// hqcr owns the key pair; hpke-ng encapsulates to its public key.
				let mut seed = [0u8; 32];
				rng.fill_bytes(&mut seed);
				let (pk_ref, dk_ref) = hqcr::kem::keygen_from_seed::<$params>(&seed);
				let pk_ng = <$kem as Kem>::pk_from_bytes(&pk_ref.to_bytes()).unwrap();
				let (ss_ng, enc) = <$kem as Kem>::encap(&mut rng, &pk_ng).unwrap();
				assert_eq!(ss_ng.as_ref(), &hqcr::decaps::<$params>(&dk_ref, enc.as_ref())[..]);
			}
		}
	};
}

// HQC-3 ciphertexts happen to agree across the two HQC revisions; HQC-1 and
// HQC-5 do not. v5.0.0 pads XOF reads to 8-byte units and the later reference
// does not, which shifts the encryption sampling unless 4 * omega_r is a
// multiple of 8 (omega_r = 75, 114, 149).
wire!(
	#[ignore = "HQC revision mismatch: hqc-kem (reference 161cd4f) vs hqcr (spec 2025-08-22)"]
	hqc1_wire_vs_hqcr,
	Hqc1Draft01,
	hqcr::Hqc128
);
wire!(hqc3_wire_vs_hqcr, Hqc3Draft01, hqcr::Hqc192);
wire!(
	#[ignore = "HQC revision mismatch: hqc-kem (reference 161cd4f) vs hqcr (spec 2025-08-22)"]
	hqc5_wire_vs_hqcr,
	Hqc5Draft01,
	hqcr::Hqc256
);

/// Seed portability: the same 32-byte private key must expand to the same
/// public key in both implementations (`ExpandSeed`, draft section 3.2).
/// Fails today for every parameter set: the key-generation sampler changed
/// between the 2025-08-22 specification and reference commit 161cd4f.
macro_rules! seed {
	($name:ident, $kem:ty, $params:ty) => {
		#[test]
		#[ignore = "HQC revision mismatch: hqc-kem (reference 161cd4f) vs hqcr (spec 2025-08-22)"]
		fn $name() {
			let seed = [0x5Au8; 32];
			let sk = <$kem as Kem>::sk_from_bytes(&seed).unwrap();
			let (pk_ref, _) = hqcr::kem::keygen_from_seed::<$params>(&seed);
			// hpke-ng has no pk(sk); compare through a KEM round trip instead.
			let mut os = SysRng;
			let mut rng = UnwrapErr(&mut os);
			let pk = <$kem as Kem>::pk_from_bytes(&pk_ref.to_bytes()).unwrap();
			let (ss, enc) = <$kem as Kem>::encap(&mut rng, &pk).unwrap();
			assert_eq!(
				<$kem as Kem>::decap(&enc, &sk).unwrap().as_ref(),
				ss.as_ref()
			);
		}
	};
}

seed!(hqc1_seed_vs_hqcr, Hqc1Draft01, hqcr::Hqc128);
seed!(hqc3_seed_vs_hqcr, Hqc3Draft01, hqcr::Hqc192);
seed!(hqc5_seed_vs_hqcr, Hqc5Draft01, hqcr::Hqc256);

include!("vectors/hqc/derive_key_pair.in");

#[test]
fn kem_id_agility() {
	type A = Hqc3Draft01WithId<0x1001>;
	type B = Hqc3Draft01WithId<0x1002>;
	type SA = Hpke<A, HkdfSha384, Aes256Gcm>;
	type SB = Hpke<B, HkdfSha384, Aes256Gcm>;
	let mut os = SysRng;
	let mut rng = UnwrapErr(&mut os);

	// DeriveKeyPair is bound to the KEM ID through suite_id.
	let (_, pa) = A::derive_key_pair(b"same ikm").unwrap();
	let (_, pb) = B::derive_key_pair(b"same ikm").unwrap();
	assert_ne!(pa.as_ref(), pb.as_ref());

	// Same key bytes, same ID: interoperates. Different ID: AEAD open fails.
	let (sk, pk) = A::generate(&mut rng).unwrap();
	let sk_b = B::sk_from_bytes(&A::sk_to_bytes(&sk)).unwrap();
	let (enc, ct) = SA::seal_base(&mut rng, &pk, b"i", b"a", b"msg").unwrap();
	assert_eq!(SA::open_base(&enc, &sk, b"i", b"a", &ct).unwrap(), b"msg");
	let enc_b = B::enc_from_bytes(enc.as_ref()).unwrap();
	assert_eq!(
		SB::open_base(&enc_b, &sk_b, b"i", b"a", &ct),
		Err(HpkeError::OpenError)
	);
}
