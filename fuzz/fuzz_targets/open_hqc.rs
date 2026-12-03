//! Fuzz `Hpke::open_base` for HQC-3 against a fixed receiver key pair. The
//! first `Nenc` bytes of input are the encapsulated key (a full HQC
//! ciphertext) and the rest the AEAD ciphertext; shorter inputs exercise the
//! `enc_from_bytes` length check. HQC decapsulation uses implicit rejection,
//! so arbitrary ciphertexts must flow through decoding and re-encryption into
//! an AEAD failure; panics are bugs.

#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;

use hpke_ng::{Aes256Gcm, HkdfSha384, Hpke, Hqc3Draft01, Kem};

type SuiteSk = <Hqc3Draft01 as Kem>::PrivateKey;
type Suite = Hpke<Hqc3Draft01, HkdfSha384, Aes256Gcm>;

fn recipient() -> &'static SuiteSk {
	static SK: OnceLock<SuiteSk> = OnceLock::new();
	SK.get_or_init(|| {
		let (sk, _pk) = Hqc3Draft01::derive_key_pair(b"hpke-ng-fuzz-recipient")
			.expect("derive_key_pair never fails for HQC");
		sk
	})
}

fuzz_target!(|data: &[u8]| {
	let split = data.len().min(Hqc3Draft01::ENCAPPED_KEY_LEN);
	let (enc_bytes, ct) = data.split_at(split);
	if let Ok(enc) = Hqc3Draft01::enc_from_bytes(enc_bytes) {
		let _ = Suite::open_base(&enc, recipient(), b"info", b"aad", ct);
	}
});
