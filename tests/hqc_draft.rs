//! Independent checks for the HQC KEMs that need no second HQC implementation.
//!
//! 1. `DeriveKeyPair` against seeds computed with Python's `hashlib.shake_256`
//!    from the draft's `LabeledDerive` definition.
//! 2. KEM-ID agility: two different IDs give different `DeriveKeyPair` output
//!    and cannot open each other's messages; equal IDs interoperate.
//!
//! The differential tests against `hqcr` are in the `differential-hqcr` crate.

use hpke_ng::*;
use rand::rngs::SysRng;
use rand_core::UnwrapErr;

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
