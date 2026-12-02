//! Standalone HQC KEMs for HPKE (draft-reddy-hpke-hqc-01 §3).
//!
//! Code-based, Base and PSK modes only — no [`AuthKem`](crate::kem::AuthKem).
//!
//! # KEM identifiers and interoperability
//!
//! The draft has no IANA-assigned KEM IDs yet ("TBD-HQC-n"). The KEM ID feeds
//! `suite_id`, so two peers interoperate only if they use the same value. Each
//! KEM is therefore generic over its ID: `Hqc3Draft01WithId<0x1234>` matches a
//! peer that uses `0x1234`, and the `Hqc3Draft01` alias uses this crate's
//! provisional value. Everything except the ID is fixed by the draft and the
//! HQC specification and is pinned by the official known-answer tests.
//!
//! # HQC revision
//!
//! The backend, `hqc-kem` 0.1.0-rc.0, follows HQC reference commit `161cd4f`
//! (February 2026). The draft pins the HQC specification of 22 August 2025,
//! whose sampling differs: for the same seed the two give different public
//! keys at every level, and only HQC-3 ciphertexts decapsulate across them.
//! The interoperability profile is therefore:
//!
//! > draft-reddy-hpke-hqc-01 standalone KEMs · HQC reference commit `161cd4f` ·
//! > KEM ID as agreed with the peer
//!
//! # Stability and security
//!
//! Behind the `hqc-draft` feature, which is exempt from semver: type names,
//! provisional IDs and the HQC revision may change with each draft. A
//! standalone HQC suite is not a hybrid and has no classical fallback; use it
//! as an algorithm-diversity hedge beside ML-KEM or X-Wing, not as an upgrade.
//! Prefer `Hqc3Draft01` or `Hqc5Draft01` with `HkdfSha384`/`HkdfSha512` and a
//! 256-bit AEAD; the draft recommends against HQC-1.

use alloc::boxed::Box;
use alloc::vec::Vec;

use rand_core::CryptoRng;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::HpkeError;
use crate::kem::labeled_derive::{DERIVE_KEY_PAIR_LABEL, shake256_labeled_derive};
use crate::kem::{Kem, kem_suite_id};
use crate::sealed::Sealed;

/// Shared secret produced by HQC encap/decap (32 bytes for every parameter set).
pub struct HqcSharedSecret([u8; 32]);

impl AsRef<[u8]> for HqcSharedSecret {
	fn as_ref(&self) -> &[u8] {
		&self.0
	}
}
impl Zeroize for HqcSharedSecret {
	fn zeroize(&mut self) {
		self.0.zeroize();
	}
}
impl ZeroizeOnDrop for HqcSharedSecret {}
impl Drop for HqcSharedSecret {
	fn drop(&mut self) {
		self.zeroize();
	}
}

macro_rules! hqc_variant {
	(
		$marker:ident, $alias:ident, $id_const:ident, $variant:literal, $id:expr, $nenc:expr, $npk:expr,
		$params:ty,
		$pk_wrap:ident, $sk_wrap:ident, $enc_wrap:ident, $from_seed:ident $(,)?
	) => {
		#[doc = concat!("Provisional HPKE KEM ID for `", $variant, "`. NOT an IANA assignment; will change.")]
		pub const $id_const: u16 = $id;

		#[doc = concat!("`", $variant, "` (draft-reddy-hpke-hqc-01) with an explicit HPKE KEM ID. Private keys serialize as the 32-byte seed.")]
		#[derive(Debug, Clone, Copy, Default)]
		pub struct $marker<const KEM_ID: u16>;
		impl<const KEM_ID: u16> Sealed for $marker<KEM_ID> {}

		#[doc = concat!("`", $variant, "` under this crate's provisional KEM ID.")]
		pub type $alias = $marker<$id_const>;

		#[doc = concat!("Public key for `", $variant, "`.")]
		#[derive(Clone, Debug)]
		pub struct $pk_wrap(Box<hqc_kem::EncapsulationKey<$params>>);
		impl AsRef<[u8]> for $pk_wrap {
			fn as_ref(&self) -> &[u8] {
				(*self.0).as_ref()
			}
		}

		#[doc = concat!("Private key for `", $variant, "` — 32-byte seed plus cached expanded key (boxed: multi-kilobyte).")]
		pub struct $sk_wrap {
			seed: [u8; 32],
			dk: Option<Box<hqc_kem::DecapsulationKey<$params>>>,
		}
		impl Zeroize for $sk_wrap {
			fn zeroize(&mut self) {
				self.seed.zeroize();
				self.dk = None; // upstream Drop scrubs the expanded key
			}
		}
		impl ZeroizeOnDrop for $sk_wrap {}
		impl Drop for $sk_wrap {
			fn drop(&mut self) {
				self.zeroize();
			}
		}

		#[doc = concat!("Encapsulated key (HQC ciphertext) for `", $variant, "`.")]
		#[derive(Clone, Debug)]
		pub struct $enc_wrap(Vec<u8>);
		impl AsRef<[u8]> for $enc_wrap {
			fn as_ref(&self) -> &[u8] {
				&self.0
			}
		}

		impl<const KEM_ID: u16> Kem for $marker<KEM_ID> {
			const ID: u16 = KEM_ID;
			const ENCAPPED_KEY_LEN: usize = $nenc;
			const PUBLIC_KEY_LEN: usize = $npk;
			const PRIVATE_KEY_LEN: usize = 32;
			const SHARED_SECRET_LEN: usize = 32;

			type PublicKey = $pk_wrap;
			type PrivateKey = $sk_wrap;
			type EncappedKey = $enc_wrap;
			type SharedSecret = HqcSharedSecret;

			fn generate<R: CryptoRng>(
				rng: &mut R,
			) -> Result<(Self::PrivateKey, Self::PublicKey), HpkeError> {
				let mut seed = Zeroizing::new([0u8; 32]);
				rng.fill_bytes(&mut seed[..]);
				let (sk, ek) = $from_seed(&seed);
				Ok((sk, $pk_wrap(Box::new(ek))))
			}

			fn derive_key_pair(
				ikm: &[u8],
			) -> Result<(Self::PrivateKey, Self::PublicKey), HpkeError> {
				let mut seed = Zeroizing::new([0u8; 32]);
				shake256_labeled_derive(
					kem_suite_id(Self::ID),
					DERIVE_KEY_PAIR_LABEL,
					ikm,
					&mut seed[..],
				)?;
				let (sk, ek) = $from_seed(&seed);
				Ok((sk, $pk_wrap(Box::new(ek))))
			}

			fn encap<R: CryptoRng>(
				rng: &mut R,
				pk_r: &Self::PublicKey,
			) -> Result<(Self::SharedSecret, Self::EncappedKey), HpkeError> {
				// `rand::CryptoRng` (upstream's bound) is the `rand_core` trait
				// re-exported, so hpke-ng's RNG passes straight through and
				// (m, salt) sampling stays upstream.
				let (ct, ss) = pk_r.0.encapsulate(rng);
				let mut ss_bytes = [0u8; 32];
				ss_bytes.copy_from_slice(ss.as_ref());
				Ok((HqcSharedSecret(ss_bytes), $enc_wrap(ct.as_ref().to_vec())))
			}

			fn decap(
				enc: &Self::EncappedKey,
				sk_r: &Self::PrivateKey,
			) -> Result<Self::SharedSecret, HpkeError> {
				let dk = sk_r.dk.as_ref().ok_or(HpkeError::DecapError)?;
				let ct = hqc_kem::Ciphertext::<$params>::try_from(enc.0.as_slice())
					.map_err(|_| HpkeError::InvalidEncappedKey)?;
				// Implicit rejection: no error on a bad ciphertext.
				let ss = dk.decapsulate(&ct);
				let mut ss_bytes = [0u8; 32];
				ss_bytes.copy_from_slice(ss.as_ref());
				Ok(HqcSharedSecret(ss_bytes))
			}

			fn pk_from_bytes(b: &[u8]) -> Result<Self::PublicKey, HpkeError> {
				if b.len() != Self::PUBLIC_KEY_LEN {
					return Err(HpkeError::InvalidPublicKey);
				}
				let parsed = hqc_kem::EncapsulationKey::<$params>::try_from(b)
					.map_err(|_| HpkeError::InvalidPublicKey)?;
				Ok($pk_wrap(Box::new(parsed)))
			}

			fn sk_from_bytes(b: &[u8]) -> Result<Self::PrivateKey, HpkeError> {
				if b.len() != Self::PRIVATE_KEY_LEN {
					return Err(HpkeError::InvalidPrivateKey);
				}
				let mut seed = Zeroizing::new([0u8; 32]);
				seed.copy_from_slice(b);
				// Upstream keygen always derives the public key; drop it unboxed.
				let (sk, _ek) = $from_seed(&seed);
				Ok(sk)
			}

			fn enc_from_bytes(b: &[u8]) -> Result<Self::EncappedKey, HpkeError> {
				if b.len() != Self::ENCAPPED_KEY_LEN {
					return Err(HpkeError::InvalidEncappedKey);
				}
				Ok($enc_wrap(b.to_vec()))
			}

			fn pk_to_bytes(pk: &Self::PublicKey) -> Vec<u8> {
				pk.as_ref().to_vec()
			}

			fn sk_to_bytes(sk: &Self::PrivateKey) -> Zeroizing<Vec<u8>> {
				Zeroizing::new(sk.seed.to_vec())
			}
		}

		// Takes the seed by reference so no unscrubbed by-value copy of it is
		// left on the stack. Upstream returns the multi-kilobyte expanded key
		// by value; moving it into the box would leave a moved-from stack
		// copy that never drops, so clone it to the heap instead and drop the
		// stack value, whose `Drop` scrubs it. Temporaries inside upstream
		// keygen are beyond this crate's reach (best effort, as for ML-KEM).
		fn $from_seed(seed: &[u8; 32]) -> ($sk_wrap, hqc_kem::EncapsulationKey<$params>) {
			let (ek, dk) = hqc_kem::HqcKem::<$params>::generate_key_deterministic(seed);
			let dk_boxed = Box::new(dk.clone());
			drop(dk);
			(
				$sk_wrap { seed: *seed, dk: Some(dk_boxed) },
				ek,
			)
		}
	};
}

hqc_variant!(
	Hqc1Draft01WithId,
	Hqc1Draft01,
	HQC1_PROVISIONAL_ID,
	"HQC-1",
	0xFF01,
	4433,
	2241,
	hqc_kem::Hqc128Params,
	Hqc1PublicKey,
	Hqc1PrivateKey,
	Hqc1EncappedKey,
	hqc1_from_seed
);
hqc_variant!(
	Hqc3Draft01WithId,
	Hqc3Draft01,
	HQC3_PROVISIONAL_ID,
	"HQC-3",
	0xFF03,
	8978,
	4514,
	hqc_kem::Hqc192Params,
	Hqc3PublicKey,
	Hqc3PrivateKey,
	Hqc3EncappedKey,
	hqc3_from_seed
);
hqc_variant!(
	Hqc5Draft01WithId,
	Hqc5Draft01,
	HQC5_PROVISIONAL_ID,
	"HQC-5",
	0xFF05,
	14421,
	7237,
	hqc_kem::Hqc256Params,
	Hqc5PublicKey,
	Hqc5PrivateKey,
	Hqc5EncappedKey,
	hqc5_from_seed
);

#[cfg(test)]
mod tests {
	use super::*;
	use crate::{Aes256Gcm, HkdfSha384, Hpke, Psk};
	use rand::rngs::SysRng;
	use rand_core::UnwrapErr;

	macro_rules! t {
		($name:ident, $kem:ty) => {
			#[test]
			fn $name() {
				type S = Hpke<$kem, HkdfSha384, Aes256Gcm>;
				let mut os = SysRng;
				let mut rng = UnwrapErr(&mut os);
				let (sk, pk) = <$kem>::generate(&mut rng).unwrap();
				assert_eq!(pk.as_ref().len(), <$kem>::PUBLIC_KEY_LEN);
				let skb = <$kem>::sk_to_bytes(&sk);
				assert_eq!(skb.len(), 32);
				let sk2 = <$kem>::sk_from_bytes(&skb).unwrap();
				let pk2 = <$kem>::pk_from_bytes(pk.as_ref()).unwrap();
				let (enc, ct) = S::seal_base(&mut rng, &pk2, b"i", b"a", b"hello").unwrap();
				assert_eq!(enc.as_ref().len(), <$kem>::ENCAPPED_KEY_LEN);
				assert_eq!(S::open_base(&enc, &sk2, b"i", b"a", &ct).unwrap(), b"hello");
				let psk = Psk::new(&[7u8; 32], b"id").unwrap();
				let (enc, ct) = S::seal_psk(&mut rng, &pk, b"i", b"a", b"hi", psk).unwrap();
				assert_eq!(S::open_psk(&enc, &sk, b"i", b"a", &ct, psk).unwrap(), b"hi");
				// tampered enc: implicit rejection -> AEAD failure, not a KEM error
				let mut bad = enc.as_ref().to_vec();
				bad[0] ^= 1;
				let bad = <$kem>::enc_from_bytes(&bad).unwrap();
				assert!(matches!(
					S::open_psk(&bad, &sk, b"i", b"a", &ct, psk),
					Err(HpkeError::OpenError)
				));
				let (_, d1) = <$kem>::derive_key_pair(b"ikm").unwrap();
				let (_, d2) = <$kem>::derive_key_pair(b"ikm").unwrap();
				assert_eq!(d1.as_ref(), d2.as_ref());
			}
		};
	}
	t!(hqc1, Hqc1Draft01);
	t!(hqc3, Hqc3Draft01);
	t!(hqc5, Hqc5Draft01);
}
