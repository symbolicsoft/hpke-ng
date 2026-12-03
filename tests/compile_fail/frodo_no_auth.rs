use hpke_ng::*;
use rand::rngs::SysRng as OsRng;
use rand_core::UnwrapErr;

// Tries to call `seal_auth` with `FrodoKem976Aes` as the KEM
fn main() {
	let mut os = OsRng;
	let mut rng = UnwrapErr(&mut os);
	let (sk_s, _) = FrodoKem976Aes::generate(&mut rng).unwrap();
	let (_, pk_r) = FrodoKem976Aes::derive_key_pair(&[0u8; 64]).unwrap();

	let (_enc, _ct) = Hpke::<FrodoKem976Aes, HkdfSha384, Aes256Gcm>::seal_auth(
		&mut rng,
		&pk_r,
		b"info",
		b"aad",
		b"hello",
		&sk_s,
	)
	.unwrap();
}
