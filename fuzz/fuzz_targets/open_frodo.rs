//! Fuzz `Hpke::open_base` for every FrodoKEM set against a fixed receiver key
//! pair per set. The first input byte selects the KEM (976/1344 × AES/SHAKE);
//! of the rest, the first `Nenc` bytes are the encapsulated key (a full
//! FrodoKEM ciphertext `c1 || c2 || salt`) and the remainder the AEAD
//! ciphertext. Shorter inputs exercise the `enc_from_bytes` length check.
//! FrodoKEM decapsulation uses implicit rejection, so arbitrary ciphertexts
//! must flow through decryption and re-encryption into an AEAD failure;
//! panics are bugs.
//!
//! Needs `-max_len` above libFuzzer's 4096-byte default to reach full-length
//! ciphertexts (15,792 bytes for 976, 21,696 for 1344).

#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;

use hpke_ng::{
	Aes256Gcm, FrodoKem976Aes, FrodoKem976Shake, FrodoKem1344Aes, FrodoKem1344Shake, HkdfSha512,
	Hpke, Kem,
};

/// Decapsulate-and-open `data` with a fixed recipient of KEM `$kem`.
macro_rules! open_with {
	($kem:ty, $data:expr) => {{
		type K = $kem;
		static SK: OnceLock<<K as Kem>::PrivateKey> = OnceLock::new();
		let sk = SK.get_or_init(|| {
			K::derive_key_pair(b"hpke-ng-fuzz-recipient")
				.expect("derive_key_pair never fails for FrodoKEM")
				.0
		});
		let data: &[u8] = $data;
		let split = data.len().min(K::ENCAPPED_KEY_LEN);
		let (enc_bytes, ct) = data.split_at(split);
		if let Ok(enc) = K::enc_from_bytes(enc_bytes) {
			let _ = Hpke::<K, HkdfSha512, Aes256Gcm>::open_base(&enc, sk, b"info", b"aad", ct);
		}
	}};
}

fuzz_target!(|data: &[u8]| {
	let Some((&selector, rest)) = data.split_first() else {
		return;
	};
	match selector % 4 {
		0 => open_with!(FrodoKem976Aes, rest),
		1 => open_with!(FrodoKem976Shake, rest),
		2 => open_with!(FrodoKem1344Aes, rest),
		_ => open_with!(FrodoKem1344Shake, rest),
	}
});
