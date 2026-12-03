//! Official FrodoKEM known-answer vectors (ISO/IEC 18033-2:2006/Amd 2:2026,
//! standard FrodoKEM), driven through hpke-ng's public `Kem` API.
//!
//! The reference KATs seed an AES-256 CTR_DRBG per vector. Reproducing it here
//! makes `Kem::generate` and `Kem::encap` consume exactly the reference
//! randomness, so this pins, byte for byte:
//!
//! * `Frodo.KeyGen`: public key and full ISO secret key, via `generate`;
//! * `Frodo.Encaps`: `enc` is the complete ciphertext `c1 || c2 || salt` and
//!   the shared secret is the raw FrodoKEM secret;
//! * `Frodo.Decaps`: recovers the vector's shared secret, and `sk_from_bytes`
//!   accepts the vector's secret key.
//!
//! None of this depends on the HPKE KEM ID. The vectors are committed in
//! condensed form (`tests/vectors/frodokem/*.kat`): keys and ciphertexts as
//! SHA-256 digests, everything else verbatim; `condense.py` there regenerates
//! them from the official `.rsp` files and records each source file's hash.

use aes::cipher::{BlockCipherEncrypt, KeyInit};
use hpke_ng::*;
use sha2::{Digest, Sha256};

/// The NIST PQC KAT generator `randombytes`: AES-256 CTR_DRBG without
/// derivation function or personalization (rng.c of the reference code).
struct KatDrbg {
	key: [u8; 32],
	v: [u8; 16],
}

impl KatDrbg {
	fn new(seed: &[u8]) -> Self {
		let mut d = Self {
			key: [0; 32],
			v: [0; 16],
		};
		d.update(Some(seed.try_into().expect("48-byte seed")));
		d
	}

	fn next_block(&mut self, cipher: &aes::Aes256) -> [u8; 16] {
		for b in self.v.iter_mut().rev() {
			*b = b.wrapping_add(1);
			if *b != 0 {
				break;
			}
		}
		let mut block = self.v.into();
		cipher.encrypt_block(&mut block);
		block.into()
	}

	fn update(&mut self, provided: Option<&[u8; 48]>) {
		let cipher = aes::Aes256::new(&self.key.into());
		let mut t = [0u8; 48];
		for chunk in t.chunks_mut(16) {
			chunk.copy_from_slice(&self.next_block(&cipher));
		}
		if let Some(p) = provided {
			t.iter_mut().zip(p).for_each(|(a, b)| *a ^= b);
		}
		self.key.copy_from_slice(&t[..32]);
		self.v.copy_from_slice(&t[32..]);
	}
}

impl rand_core::TryRng for KatDrbg {
	type Error = core::convert::Infallible;
	fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
		unimplemented!("FrodoKEM draws randomness with fill_bytes only")
	}
	fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
		unimplemented!("FrodoKEM draws randomness with fill_bytes only")
	}
	/// One `randombytes(dest, len)` call: CTR output, then a state update.
	fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
		let cipher = aes::Aes256::new(&self.key.into());
		for chunk in dest.chunks_mut(16) {
			chunk.copy_from_slice(&self.next_block(&cipher)[..chunk.len()]);
		}
		self.update(None);
		Ok(())
	}
}
impl rand_core::TryCryptoRng for KatDrbg {}

struct Vector {
	seed: Vec<u8>,
	pk_sha256: Vec<u8>,
	sk_sha256: Vec<u8>,
	ct_sha256: Vec<u8>,
	ss: Vec<u8>,
}

fn load(name: &str) -> Vec<Vector> {
	let path = format!(
		"{}/tests/vectors/frodokem/{name}",
		env!("CARGO_MANIFEST_DIR")
	);
	let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
	let mut out: Vec<Vector> = Vec::new();
	for line in text.lines() {
		let line = line.trim();
		if line.starts_with('#') {
			continue;
		}
		if line.starts_with("count = ") {
			out.push(Vector {
				seed: vec![],
				pk_sha256: vec![],
				sk_sha256: vec![],
				ct_sha256: vec![],
				ss: vec![],
			});
		} else if let Some((k, v)) = line.split_once(" = ") {
			let v = hex::decode(v).expect("hex");
			let cur = out.last_mut().expect("count first");
			match k {
				"seed" => cur.seed = v,
				"pk_sha256" => cur.pk_sha256 = v,
				"sk_sha256" => cur.sk_sha256 = v,
				"ct_sha256" => cur.ct_sha256 = v,
				"ss" => cur.ss = v,
				_ => panic!("unknown field {k} in {path}"),
			}
		}
	}
	out
}

fn sha256(b: &[u8]) -> Vec<u8> {
	Sha256::digest(b).to_vec()
}

macro_rules! kat {
	($name:ident, $kem:ty, $file:literal) => {
		#[test]
		fn $name() {
			let vectors = load($file);
			assert_eq!(vectors.len(), 100, "expected the full official vector set");
			for (i, v) in vectors.iter().enumerate() {
				let mut rng = KatDrbg::new(&v.seed);
				let (sk, pk) = <$kem as Kem>::generate(&mut rng).unwrap();
				assert_eq!(sha256(pk.as_ref()), v.pk_sha256, "pk mismatch at {i}");
				let skb = <$kem as Kem>::sk_to_bytes(&sk);
				assert_eq!(sha256(&skb), v.sk_sha256, "sk mismatch at {i}");

				let (ss, enc) = <$kem as Kem>::encap(&mut rng, &pk).unwrap();
				assert_eq!(sha256(enc.as_ref()), v.ct_sha256, "enc mismatch at {i}");
				assert_eq!(ss.as_ref(), &v.ss[..], "shared secret mismatch at {i}");

				// Wire path: the official secret key and ciphertext loaded from
				// bytes (both matched their digests above).
				let sk2 = <$kem as Kem>::sk_from_bytes(&skb).unwrap();
				let enc2 = <$kem as Kem>::enc_from_bytes(enc.as_ref()).unwrap();
				let ss2 = <$kem as Kem>::decap(&enc2, &sk2).unwrap();
				assert_eq!(ss2.as_ref(), &v.ss[..], "decap mismatch at {i}");
			}
		}
	};
}

kat!(
	frodokem976aes_official_kat,
	FrodoKem976Aes,
	"frodokem-976-aes.kat"
);
kat!(
	frodokem976shake_official_kat,
	FrodoKem976Shake,
	"frodokem-976-shake.kat"
);
kat!(
	frodokem1344aes_official_kat,
	FrodoKem1344Aes,
	"frodokem-1344-aes.kat"
);
kat!(
	frodokem1344shake_official_kat,
	FrodoKem1344Shake,
	"frodokem-1344-shake.kat"
);
