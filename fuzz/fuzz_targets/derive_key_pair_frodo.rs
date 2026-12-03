//! Fuzz `Kem::derive_key_pair` for the FrodoKEM KEMs. It must never panic on
//! arbitrary input: the SHAKE-256 `LabeledDerive` accepts any IKM length and
//! feeds an 88- or 112-byte `s || seedSE || z` seed to FrodoKEM key
//! generation.
//!
//! Kept apart from `derive_key_pair` because FrodoKEM key generation is slow
//! enough to starve the other KEMs of iterations in a shared target.

#![no_main]

use libfuzzer_sys::fuzz_target;

use hpke_ng::{FrodoKem976Aes, FrodoKem976Shake, FrodoKem1344Aes, FrodoKem1344Shake, Kem};

fuzz_target!(|data: &[u8]| {
	let _ = <FrodoKem976Aes as Kem>::derive_key_pair(data);
	let _ = <FrodoKem976Shake as Kem>::derive_key_pair(data);
	let _ = <FrodoKem1344Aes as Kem>::derive_key_pair(data);
	let _ = <FrodoKem1344Shake as Kem>::derive_key_pair(data);
});
