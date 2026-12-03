//! Official HQC known-answer vectors, driven through hpke-ng's public `Kem` API.
//!
//! This pins everything draft-reddy-hpke-hqc fixes at the KEM layer, byte for
//! byte, against the HQC reference implementation's vectors:
//!
//! * `ExpandSeed`: the 32-byte private key (`seedKEM`) expands to the vector's
//!   public key, both via `generate` and via `sk_from_bytes`;
//! * `Encap`: `enc` is the complete HQC ciphertext and the shared secret is the
//!   raw HQC secret;
//! * `Decap`: recovers the vector's shared secret from the vector's ciphertext.
//!
//! None of this depends on the HPKE KEM ID.
//!
//! The vectors are committed in condensed form (`tests/vectors/hqc/hqc-N.kat`):
//! public keys and ciphertexts as SHA-256 digests, everything else verbatim.
//! `tests/vectors/hqc/condense.py` regenerates them from the official `.rsp`
//! files and records each source file's hash.

use hpke_ng::*;
use sha2::{Digest, Sha256};
use shake::digest::{ExtendableOutput, Update, XofReader};

/// The reference KAT PRNG: SHAKE256(seed || 0x00) read as a stream.
struct KatRng(shake::Shake256Reader);

impl KatRng {
	fn new(seed: &[u8]) -> Self {
		let mut h = shake::Shake256::default();
		h.update(seed);
		h.update(&[0x00]);
		Self(h.finalize_xof())
	}
}

impl rand_core::TryRng for KatRng {
	type Error = core::convert::Infallible;
	fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
		let mut b = [0u8; 4];
		self.0.read(&mut b);
		Ok(u32::from_le_bytes(b))
	}
	fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
		let mut b = [0u8; 8];
		self.0.read(&mut b);
		Ok(u64::from_le_bytes(b))
	}
	fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
		self.0.read(dest);
		Ok(())
	}
}
impl rand_core::TryCryptoRng for KatRng {}

struct Vector {
	seed: Vec<u8>,
	pk_sha256: Vec<u8>,
	seed_kem: Vec<u8>,
	ct_sha256: Vec<u8>,
	ss: Vec<u8>,
}

fn load(name: &str) -> Vec<Vector> {
	let path = format!("{}/tests/vectors/hqc/{name}", env!("CARGO_MANIFEST_DIR"));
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
				seed_kem: vec![],
				ct_sha256: vec![],
				ss: vec![],
			});
		} else if let Some((k, v)) = line.split_once(" = ") {
			let v = hex::decode(v).expect("hex");
			let cur = out.last_mut().expect("count first");
			match k {
				"seed" => cur.seed = v,
				"pk_sha256" => cur.pk_sha256 = v,
				"seed_kem" => cur.seed_kem = v,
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
				let mut rng = KatRng::new(&v.seed);
				let (sk, pk) = <$kem as Kem>::generate(&mut rng).unwrap();
				assert_eq!(sha256(pk.as_ref()), v.pk_sha256, "pk mismatch at {i}");
				// The reference serializes sk as ek || dk_pke || sigma || seedKEM;
				// the draft's private key is that trailing 32-byte seedKEM.
				assert_eq!(
					&<$kem as Kem>::sk_to_bytes(&sk)[..],
					&v.seed_kem[..],
					"seed mismatch at {i}"
				);

				let (ss, enc) = <$kem as Kem>::encap(&mut rng, &pk).unwrap();
				assert_eq!(sha256(enc.as_ref()), v.ct_sha256, "enc mismatch at {i}");
				assert_eq!(ss.as_ref(), &v.ss[..], "shared secret mismatch at {i}");

				// Wire path: seed and ciphertext loaded from bytes. `enc` is the
				// official ciphertext: its digest matched above.
				let sk2 = <$kem as Kem>::sk_from_bytes(&v.seed_kem).unwrap();
				let enc2 = <$kem as Kem>::enc_from_bytes(enc.as_ref()).unwrap();
				let ss2 = <$kem as Kem>::decap(&enc2, &sk2).unwrap();
				assert_eq!(ss2.as_ref(), &v.ss[..], "decap mismatch at {i}");
			}
		}
	};
}

kat!(hqc1_official_kat, Hqc1Draft01, "hqc-1.kat");
kat!(hqc3_official_kat, Hqc3Draft01, "hqc-3.kat");
kat!(hqc5_official_kat, Hqc5Draft01, "hqc-5.kat");
