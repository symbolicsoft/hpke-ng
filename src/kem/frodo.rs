//! FrodoKEM (ISO/IEC 18033-2:2006/Amd 2:2026) as HPKE KEMs.
//!
//! Base and PSK modes only — no [`AuthKem`](crate::kem::AuthKem).
//!
//! # Standard
//!
//! The KEM itself is the *standard* (salted) FrodoKEM of ISO/IEC
//! 18033-2:2006/Amd 2:2026, at the 976 and 1344 parameter sets with both
//! AES-128 and SHAKE-128 matrix generation; these are the sets that the IETF
//! LAMPS certificate and CMS FrodoKEM drafts register. The ephemeral variant
//! (eFrodoKEM) is not offered: an HPKE recipient key is long-lived, and
//! eFrodoKEM must not be used with a reused public key.
//!
//! The backend is `frodo-kem-rs`, checked byte for byte against all 400
//! official known-answer vectors for these four sets (keys, ciphertexts and
//! shared secrets), driven through this module's `Kem` implementation.
//!
//! # HPKE profile
//!
//! No IETF document yet defines FrodoKEM for HPKE, so this crate fixes the
//! profile below. It follows the conventions of draft-ietf-hpke-pq for ML-KEM
//! wherever FrodoKEM permits:
//!
//! * **Keys and ciphertext** are the ISO encodings unchanged: `pk = seedA || b`,
//!   `enc = c1 || c2 || salt`, and the private key is the full ISO secret key
//!   `s || seedA || b || S^T || pkh`, so key material interoperates with
//!   ISO-conformant implementations and the LAMPS `OneAsymmetricKey` format.
//!   [`Kem::sk_from_bytes`] additionally checks that the embedded `pkh` is the
//!   hash of the embedded public key.
//! * **`DeriveKeyPair(ikm)`**:
//!   `seed = SHAKE256.LabeledDerive(ikm, "DeriveKeyPair", "", len_seed)`,
//!   then `Frodo.KeyGen` with `seed = s || seedSE || z`
//!   (`len_seed` = 88 bytes for FrodoKEM-976, 112 for FrodoKEM-1344).
//! * **`Encap`** draws `u || salt` from the RNG in one call and runs the
//!   deterministic `Frodo.Encaps`, matching the reference implementation's
//!   randomness consumption.
//! * **Shared secret** is the raw FrodoKEM shared secret (24 or 32 bytes).
//!
//! # KEM identifiers
//!
//! IANA has assigned no HPKE KEM IDs for FrodoKEM. Each KEM is generic over
//! its ID: `FrodoKem976AesWithId<0x1234>` matches a peer that uses `0x1234`,
//! and the aliases use this crate's provisional values (`0xFF11`–`0xFF14`).
//! `0x0000` and IANA-registered IDs are rejected at compile time:
//!
//! ```compile_fail
//! use hpke_ng::{FrodoKem976AesWithId, Kem};
//! // 0x0041 is ML-KEM-768.
//! let _ = FrodoKem976AesWithId::<0x0041>::derive_key_pair(b"ikm");
//! ```
//!
//! # Stability and security
//!
//! Behind the `frodokem` feature, which is exempt from semver: names,
//! provisional IDs and the profile above may change once an HPKE binding for
//! FrodoKEM is specified. The feature requires `std` (the backend does not
//! build without it). FrodoKEM keys and ciphertexts are large (15–21 KB public
//! keys and ciphertexts, 31–43 KB private keys) and operations are slower than
//! ML-KEM; choose it when its conservative, unstructured-lattice assumption is
//! the point. Pair the 1344 sets with `HkdfSha512`/`Aes256Gcm`.

use alloc::vec::Vec;

use frodo_kem_rs::{Algorithm, Ciphertext, DecryptionKey, EncryptionKey, SharedSecret};
use rand_core::CryptoRng;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::HpkeError;
use crate::kem::kem_id::checked_kem_id;
use crate::kem::labeled_derive::{DERIVE_KEY_PAIR_LABEL, shake256_labeled_derive};
use crate::kem::{Kem, kem_suite_id};
use crate::sealed::Sealed;

/// Largest `s || seedSE || z` keygen seed among the supported sets (FrodoKEM-1344).
const MAX_KEY_SEED_LEN: usize = 112;
/// Largest `u || salt` encapsulation randomness among the supported sets.
const MAX_ENCAP_RANDOMNESS_LEN: usize = 32 + 64;

/// Shared secret produced by FrodoKEM encap/decap (24 or 32 bytes).
pub struct FrodoSharedSecret(SharedSecret);

impl AsRef<[u8]> for FrodoSharedSecret {
	fn as_ref(&self) -> &[u8] {
		self.0.value()
	}
}
impl Zeroize for FrodoSharedSecret {
	fn zeroize(&mut self) {
		self.0.zeroize();
	}
}
// The wrapped `SharedSecret` zeroizes itself on drop.
impl ZeroizeOnDrop for FrodoSharedSecret {}

/// Recompute `pkh = SHAKE256(pk)` and compare it with the stored value. All
/// supported parameter sets use SHAKE256 and `len(pkh) = len(s)`.
fn pkh_matches(sk: &[u8], s_len: usize, pk_len: usize) -> bool {
	use shake::digest::{ExtendableOutput, Update, XofReader};
	let pk = &sk[s_len..s_len + pk_len];
	let stored = &sk[sk.len() - s_len..];
	let mut computed = [0u8; 32];
	let mut h = shake::Shake256::default();
	h.update(pk);
	h.finalize_xof().read(&mut computed[..s_len]);
	// Public data (pk and its hash), so a variable-time comparison is fine.
	computed[..s_len] == *stored
}

macro_rules! frodo_variant {
	(
		$marker:ident, $alias:ident, $id_const:ident, $variant:literal, $id:expr,
		$alg:ident, $pk_wrap:ident, $sk_wrap:ident, $enc_wrap:ident $(,)?
	) => {
		#[doc = concat!("Provisional HPKE KEM ID for `", $variant, "`. NOT an IANA assignment; will change.")]
		pub const $id_const: u16 = $id;

		#[doc = concat!("`", $variant, "` (ISO/IEC 18033-2:2006/Amd 2:2026) with an explicit HPKE KEM ID.")]
		///
		/// `KEM_ID` must not be `0x0000` or an IANA-registered KEM ID; either is
		/// a compile-time error wherever the KEM is used.
		#[derive(Debug, Clone, Copy, Default)]
		pub struct $marker<const KEM_ID: u16>;
		impl<const KEM_ID: u16> Sealed for $marker<KEM_ID> {}

		#[doc = concat!("`", $variant, "` under this crate's provisional KEM ID.")]
		pub type $alias = $marker<$id_const>;

		#[doc = concat!("Public key for `", $variant, "`: the ISO encoding `seedA || b`.")]
		#[derive(Clone, Debug)]
		pub struct $pk_wrap(EncryptionKey);
		impl AsRef<[u8]> for $pk_wrap {
			fn as_ref(&self) -> &[u8] {
				self.0.value()
			}
		}

		#[doc = concat!("Private key for `", $variant, "`: the full ISO secret key, zeroized on drop.")]
		pub struct $sk_wrap(DecryptionKey);
		impl Zeroize for $sk_wrap {
			fn zeroize(&mut self) {
				self.0.zeroize();
			}
		}
		// The wrapped `DecryptionKey` zeroizes itself on drop.
		impl ZeroizeOnDrop for $sk_wrap {}

		#[doc = concat!("Encapsulated key (FrodoKEM ciphertext `c1 || c2 || salt`) for `", $variant, "`.")]
		#[derive(Clone, Debug)]
		pub struct $enc_wrap(Ciphertext);
		impl AsRef<[u8]> for $enc_wrap {
			fn as_ref(&self) -> &[u8] {
				self.0.value()
			}
		}

		impl<const KEM_ID: u16> $marker<KEM_ID> {
			const ALG: Algorithm = Algorithm::$alg;

			/// `Frodo.KeyGen` from `s || seedSE || z`, shared by `generate` and
			/// `derive_key_pair`.
			///
			/// The backend's only failure is a seed of the wrong length, and
			/// both callers pass exactly `params().key_seed_length` bytes, so
			/// the error arm is unreachable. It still returns an error rather
			/// than panicking; `DeriveKeyPairError` ("a key-derivation step
			/// failed") is the nearest existing variant for either caller.
			fn keypair_from_seed(seed: &[u8]) -> Result<($sk_wrap, $pk_wrap), HpkeError> {
				let (pk, sk) = Self::ALG
					.generate_keypair_from_seed(seed)
					.map_err(|_| HpkeError::DeriveKeyPairError)?;
				Ok(($sk_wrap(sk), $pk_wrap(pk)))
			}
		}

		impl<const KEM_ID: u16> Kem for $marker<KEM_ID> {
			const ID: u16 = checked_kem_id(KEM_ID);
			const ENCAPPED_KEY_LEN: usize = Algorithm::$alg.params().ciphertext_length;
			const PUBLIC_KEY_LEN: usize = Algorithm::$alg.params().encryption_key_length;
			const PRIVATE_KEY_LEN: usize = Algorithm::$alg.params().decryption_key_length;
			const SHARED_SECRET_LEN: usize = Algorithm::$alg.params().shared_secret_length;

			type PublicKey = $pk_wrap;
			type PrivateKey = $sk_wrap;
			type EncappedKey = $enc_wrap;
			type SharedSecret = FrodoSharedSecret;

			fn generate<R: CryptoRng>(
				rng: &mut R,
			) -> Result<(Self::PrivateKey, Self::PublicKey), HpkeError> {
				const { Self::ID };
				let len = Self::ALG.params().key_seed_length;
				let mut seed = Zeroizing::new([0u8; MAX_KEY_SEED_LEN]);
				rng.fill_bytes(&mut seed[..len]);
				Self::keypair_from_seed(&seed[..len])
			}

			fn derive_key_pair(
				ikm: &[u8],
			) -> Result<(Self::PrivateKey, Self::PublicKey), HpkeError> {
				const { Self::ID };
				let len = Self::ALG.params().key_seed_length;
				let mut seed = Zeroizing::new([0u8; MAX_KEY_SEED_LEN]);
				shake256_labeled_derive(
					kem_suite_id(Self::ID),
					DERIVE_KEY_PAIR_LABEL,
					ikm,
					&mut seed[..len],
				)?;
				Self::keypair_from_seed(&seed[..len])
			}

			fn encap<R: CryptoRng>(
				rng: &mut R,
				pk_r: &Self::PublicKey,
			) -> Result<(Self::SharedSecret, Self::EncappedKey), HpkeError> {
				const { Self::ID };
				let p = Self::ALG.params();
				let (mu_len, salt_len) = (p.message_length, p.salt_length);
				// One draw of `u || salt`, as the reference implementation does.
				let mut r = Zeroizing::new([0u8; MAX_ENCAP_RANDOMNESS_LEN]);
				rng.fill_bytes(&mut r[..mu_len + salt_len]);
				let (ct, ss) = Self::ALG
					.encapsulate(&pk_r.0, &r[..mu_len], &r[mu_len..mu_len + salt_len])
					.map_err(|_| HpkeError::EncapError)?;
				Ok((FrodoSharedSecret(ss), $enc_wrap(ct)))
			}

			fn decap(
				enc: &Self::EncappedKey,
				sk_r: &Self::PrivateKey,
			) -> Result<Self::SharedSecret, HpkeError> {
				const { Self::ID };
				// Implicit rejection: a malformed ciphertext yields an unrelated
				// secret, not an error. `_mu` is zeroized on drop.
				let (ss, _mu) = Self::ALG
					.decapsulate(&sk_r.0, &enc.0)
					.map_err(|_| HpkeError::DecapError)?;
				Ok(FrodoSharedSecret(ss))
			}

			fn pk_from_bytes(b: &[u8]) -> Result<Self::PublicKey, HpkeError> {
				const { Self::ID };
				if b.len() != Self::PUBLIC_KEY_LEN {
					return Err(HpkeError::InvalidPublicKey);
				}
				let pk = Self::ALG
					.encryption_key_from_bytes(b)
					.map_err(|_| HpkeError::InvalidPublicKey)?;
				Ok($pk_wrap(pk))
			}

			fn sk_from_bytes(b: &[u8]) -> Result<Self::PrivateKey, HpkeError> {
				const { Self::ID };
				if b.len() != Self::PRIVATE_KEY_LEN {
					return Err(HpkeError::InvalidPrivateKey);
				}
				if !pkh_matches(b, Self::SHARED_SECRET_LEN, Self::PUBLIC_KEY_LEN) {
					return Err(HpkeError::InvalidPrivateKey);
				}
				let sk = Self::ALG
					.decryption_key_from_bytes(b)
					.map_err(|_| HpkeError::InvalidPrivateKey)?;
				Ok($sk_wrap(sk))
			}

			fn enc_from_bytes(b: &[u8]) -> Result<Self::EncappedKey, HpkeError> {
				const { Self::ID };
				if b.len() != Self::ENCAPPED_KEY_LEN {
					return Err(HpkeError::InvalidEncappedKey);
				}
				let ct = Self::ALG
					.ciphertext_from_bytes(b)
					.map_err(|_| HpkeError::InvalidEncappedKey)?;
				Ok($enc_wrap(ct))
			}

			fn pk_to_bytes(pk: &Self::PublicKey) -> Vec<u8> {
				const { Self::ID };
				pk.as_ref().to_vec()
			}

			fn sk_to_bytes(sk: &Self::PrivateKey) -> Zeroizing<Vec<u8>> {
				const { Self::ID };
				Zeroizing::new(sk.0.value().to_vec())
			}
		}
	};
}

frodo_variant!(
	FrodoKem976AesWithId,
	FrodoKem976Aes,
	FRODOKEM976AES_PROVISIONAL_ID,
	"FrodoKEM-976-AES",
	0xFF11,
	FrodoKem976Aes,
	FrodoKem976AesPublicKey,
	FrodoKem976AesPrivateKey,
	FrodoKem976AesEncappedKey,
);
frodo_variant!(
	FrodoKem976ShakeWithId,
	FrodoKem976Shake,
	FRODOKEM976SHAKE_PROVISIONAL_ID,
	"FrodoKEM-976-SHAKE",
	0xFF12,
	FrodoKem976Shake,
	FrodoKem976ShakePublicKey,
	FrodoKem976ShakePrivateKey,
	FrodoKem976ShakeEncappedKey,
);
frodo_variant!(
	FrodoKem1344AesWithId,
	FrodoKem1344Aes,
	FRODOKEM1344AES_PROVISIONAL_ID,
	"FrodoKEM-1344-AES",
	0xFF13,
	FrodoKem1344Aes,
	FrodoKem1344AesPublicKey,
	FrodoKem1344AesPrivateKey,
	FrodoKem1344AesEncappedKey,
);
frodo_variant!(
	FrodoKem1344ShakeWithId,
	FrodoKem1344Shake,
	FRODOKEM1344SHAKE_PROVISIONAL_ID,
	"FrodoKEM-1344-SHAKE",
	0xFF14,
	FrodoKem1344Shake,
	FrodoKem1344ShakePublicKey,
	FrodoKem1344ShakePrivateKey,
	FrodoKem1344ShakeEncappedKey,
);

#[cfg(test)]
mod tests {
	use super::*;
	use crate::{Aes256Gcm, HkdfSha512, Hpke, Psk};
	use rand::rngs::SysRng;
	use rand_core::UnwrapErr;

	#[test]
	fn sizes_match_iso() {
		// (Npk, Nenc, Nsk, Nsecret) from ISO/IEC 18033-2 Amd 2, standard FrodoKEM.
		assert_eq!(
			(
				FrodoKem976Aes::PUBLIC_KEY_LEN,
				FrodoKem976Aes::ENCAPPED_KEY_LEN,
				FrodoKem976Aes::PRIVATE_KEY_LEN,
				FrodoKem976Aes::SHARED_SECRET_LEN
			),
			(15632, 15792, 31296, 24)
		);
		assert_eq!(
			(
				FrodoKem1344Shake::PUBLIC_KEY_LEN,
				FrodoKem1344Shake::ENCAPPED_KEY_LEN,
				FrodoKem1344Shake::PRIVATE_KEY_LEN,
				FrodoKem1344Shake::SHARED_SECRET_LEN
			),
			(21520, 21696, 43088, 32)
		);
		for a in [
			Algorithm::FrodoKem976Aes,
			Algorithm::FrodoKem976Shake,
			Algorithm::FrodoKem1344Aes,
			Algorithm::FrodoKem1344Shake,
		] {
			let p = a.params();
			assert!(p.key_seed_length <= MAX_KEY_SEED_LEN);
			assert!(p.message_length + p.salt_length <= MAX_ENCAP_RANDOMNESS_LEN);
			assert!(p.shared_secret_length <= 32);
		}
	}

	macro_rules! t {
		($name:ident, $kem:ty) => {
			#[test]
			fn $name() {
				type S = Hpke<$kem, HkdfSha512, Aes256Gcm>;
				let mut os = SysRng;
				let mut rng = UnwrapErr(&mut os);
				let (sk, pk) = <$kem>::generate(&mut rng).unwrap();
				let skb = <$kem>::sk_to_bytes(&sk);
				assert_eq!(skb.len(), <$kem>::PRIVATE_KEY_LEN);
				let sk2 = <$kem>::sk_from_bytes(&skb).unwrap();
				let pk2 = <$kem>::pk_from_bytes(pk.as_ref()).unwrap();
				let (enc, ct) = S::seal_base(&mut rng, &pk2, b"i", b"a", b"hello").unwrap();
				assert_eq!(enc.as_ref().len(), <$kem>::ENCAPPED_KEY_LEN);
				assert_eq!(S::open_base(&enc, &sk2, b"i", b"a", &ct).unwrap(), b"hello");
				let psk = Psk::new(&[7u8; 32], b"id").unwrap();
				let (enc, ct) = S::seal_psk(&mut rng, &pk, b"i", b"a", b"hi", psk).unwrap();
				assert_eq!(S::open_psk(&enc, &sk, b"i", b"a", &ct, psk).unwrap(), b"hi");
				// Tampered enc: implicit rejection -> AEAD failure, not a KEM error.
				let mut bad = enc.as_ref().to_vec();
				bad[0] ^= 1;
				let bad = <$kem>::enc_from_bytes(&bad).unwrap();
				assert!(matches!(
					S::open_psk(&bad, &sk, b"i", b"a", &ct, psk),
					Err(HpkeError::OpenError)
				));
				// A private key whose pkh does not match its public key is refused.
				let mut corrupt = skb.to_vec();
				let s_len = <$kem>::SHARED_SECRET_LEN;
				corrupt[s_len] ^= 1;
				assert_eq!(
					<$kem>::sk_from_bytes(&corrupt).err(),
					Some(HpkeError::InvalidPrivateKey)
				);
				let (d1, p1) = <$kem>::derive_key_pair(b"ikm").unwrap();
				let (d2, p2) = <$kem>::derive_key_pair(b"ikm").unwrap();
				assert_eq!(p1.as_ref(), p2.as_ref());
				assert_eq!(&<$kem>::sk_to_bytes(&d1)[..], &<$kem>::sk_to_bytes(&d2)[..]);
			}
		};
	}
	t!(frodo976aes, FrodoKem976Aes);
	t!(frodo976shake, FrodoKem976Shake);
	t!(frodo1344aes, FrodoKem1344Aes);
	t!(frodo1344shake, FrodoKem1344Shake);
}
