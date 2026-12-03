//! Fuzz `Hpke::open_base` for FrodoKEM-976-AES against a fixed receiver key
//! pair. The first `Nenc` bytes of input are the encapsulated key (a full
//! FrodoKEM ciphertext `c1 || c2 || salt`) and the rest the AEAD ciphertext;
//! shorter inputs exercise the `enc_from_bytes` length check. FrodoKEM
//! decapsulation uses implicit rejection, so arbitrary ciphertexts must flow
//! through decryption and re-encryption into an AEAD failure; panics are bugs.
//!
//! Needs `-max_len` above libFuzzer's 4096-byte default to reach full-length
//! ciphertexts (15,792 bytes).

#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;

use hpke_ng::{Aes256Gcm, FrodoKem976Aes, HkdfSha384, Hpke, Kem};

type SuiteSk = <FrodoKem976Aes as Kem>::PrivateKey;
type Suite = Hpke<FrodoKem976Aes, HkdfSha384, Aes256Gcm>;

fn recipient() -> &'static SuiteSk {
	static SK: OnceLock<SuiteSk> = OnceLock::new();
	SK.get_or_init(|| {
		let (sk, _pk) = FrodoKem976Aes::derive_key_pair(b"hpke-ng-fuzz-recipient")
			.expect("derive_key_pair never fails for FrodoKEM");
		sk
	})
}

fuzz_target!(|data: &[u8]| {
	let split = data.len().min(FrodoKem976Aes::ENCAPPED_KEY_LEN);
	let (enc_bytes, ct) = data.split_at(split);
	if let Ok(enc) = FrodoKem976Aes::enc_from_bytes(enc_bytes) {
		let _ = Suite::open_base(&enc, recipient(), b"info", b"aad", ct);
	}
});
