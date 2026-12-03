//! KEM-layer differential tests: hpke-ng's `hqc-draft` KEMs against `hqcr`,
//! an independent HQC implementation that tracks the 2025-08-22 specification
//! the draft pins. Covers seed expansion and encapsulate-here/decapsulate-there
//! in both directions.
//!
//! The two follow different HQC revisions (hqc-kem: reference commit 161cd4f;
//! hqcr: specification of 2025-08-22), so most checks here pin a *divergence*:
//! each test states whether the implementations agree or differ, and fails if
//! that changes. A test that starts failing because they now agree means the
//! backends have converged; flip its expectation and update the README.
//!
//! This lives in its own unpublished crate so that `hqcr` is not a
//! dev-dependency of hpke-ng and is built only when these tests run.

use hpke_ng::*;
use rand::rngs::SysRng;
use rand_core::{Rng, UnwrapErr};

/// Whether hpke-ng and `hqcr` are expected to agree on a check.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Expect {
	Agree,
	Diverge,
}

fn check(what: &str, expect: Expect, ours: &[u8], theirs: &[u8]) {
	match expect {
		Expect::Agree => assert_eq!(ours, theirs, "{what}: expected agreement"),
		Expect::Diverge => assert_ne!(
			ours, theirs,
			"{what}: expected divergence (HQC revision mismatch); have the backends converged?"
		),
	}
}

/// Wire interoperability: public keys and ciphertexts exchanged as bytes, each
/// side holding its own private key. Decapsulation uses implicit rejection, so
/// a revision mismatch shows up as different shared secrets, never an error.
macro_rules! wire {
	($name:ident, $kem:ty, $params:ty, $expect:expr) => {
		#[test]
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
				let ss_ng = <$kem as Kem>::decap(&enc, &sk_ng).unwrap();
				check(
					"hqcr encap -> hpke-ng decap",
					$expect,
					ss_ng.as_ref(),
					&ss_ref[..],
				);

				// hqcr owns the key pair; hpke-ng encapsulates to its public key.
				let mut seed = [0u8; 32];
				rng.fill_bytes(&mut seed);
				let (pk_ref, dk_ref) = hqcr::kem::keygen_from_seed::<$params>(&seed);
				let pk_ng = <$kem as Kem>::pk_from_bytes(&pk_ref.to_bytes()).unwrap();
				let (ss_ng, enc) = <$kem as Kem>::encap(&mut rng, &pk_ng).unwrap();
				let ss_ref = hqcr::decaps::<$params>(&dk_ref, enc.as_ref());
				check(
					"hpke-ng encap -> hqcr decap",
					$expect,
					ss_ng.as_ref(),
					&ss_ref[..],
				);
			}
		}
	};
}

// HQC-3 ciphertexts happen to agree across the two HQC revisions; HQC-1 and
// HQC-5 do not. v5.0.0 pads XOF reads to 8-byte units and the later reference
// does not, which shifts the encryption sampling unless 4 * omega_r is a
// multiple of 8 (omega_r = 75, 114, 149).
wire!(
	hqc1_wire_vs_hqcr,
	Hqc1Draft01,
	hqcr::Hqc128,
	Expect::Diverge
);
wire!(hqc3_wire_vs_hqcr, Hqc3Draft01, hqcr::Hqc192, Expect::Agree);
wire!(
	hqc5_wire_vs_hqcr,
	Hqc5Draft01,
	hqcr::Hqc256,
	Expect::Diverge
);

/// An RNG that yields a fixed 32-byte seed, so `Kem::generate` (which draws
/// exactly one seed) expands a chosen private key.
struct SeedRng([u8; 32], bool);

impl rand_core::TryRng for SeedRng {
	type Error = core::convert::Infallible;
	fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
		unimplemented!("generate draws its seed with fill_bytes")
	}
	fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
		unimplemented!("generate draws its seed with fill_bytes")
	}
	fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
		assert!(
			!self.1 && dest.len() == 32,
			"expected a single 32-byte draw"
		);
		dest.copy_from_slice(&self.0);
		self.1 = true;
		Ok(())
	}
}
impl rand_core::TryCryptoRng for SeedRng {}

/// Seed portability: the same 32-byte private key must expand to the same
/// public key in both implementations (`ExpandSeed`, draft section 3.2).
/// Diverges today at every level: the key-generation sampler changed between
/// the 2025-08-22 specification and reference commit 161cd4f.
macro_rules! seed {
	($name:ident, $kem:ty, $params:ty, $expect:expr) => {
		#[test]
		fn $name() {
			for byte in [0x00u8, 0x5A, 0xFF] {
				let seed = [byte; 32];
				let (sk, pk_ng) = <$kem as Kem>::generate(&mut SeedRng(seed, false)).unwrap();
				assert_eq!(&<$kem as Kem>::sk_to_bytes(&sk)[..], &seed[..]);
				let (pk_ref, _) = hqcr::kem::keygen_from_seed::<$params>(&seed);
				check(
					"ExpandSeed public key",
					$expect,
					pk_ng.as_ref(),
					&pk_ref.to_bytes(),
				);
			}
		}
	};
}

seed!(
	hqc1_seed_vs_hqcr,
	Hqc1Draft01,
	hqcr::Hqc128,
	Expect::Diverge
);
seed!(
	hqc3_seed_vs_hqcr,
	Hqc3Draft01,
	hqcr::Hqc192,
	Expect::Diverge
);
seed!(
	hqc5_seed_vs_hqcr,
	Hqc5Draft01,
	hqcr::Hqc256,
	Expect::Diverge
);
