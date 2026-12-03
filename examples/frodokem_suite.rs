//! End-to-end HPKE with the experimental FrodoKEM KEMs:
//! `Hpke<FrodoKem1344Shake, HkdfSha512, Aes256Gcm>`.
//!
//! FrodoKEM defines no `AuthKem`, so Auth and AuthPSK modes are compile
//! errors and do not appear here.
//!
//!  1. Recipient key generation and serialization (full ISO secret key)
//!  2. Single-shot Base mode
//!  3. Multi-message contexts
//!  4. The secret exporter
//!  5. PSK mode
//!  6. Implicit rejection: a tampered `enc` fails at the AEAD, not the KEM
//!  7. Deterministic `DeriveKeyPair`, and matching a peer's KEM ID
//!
//! Run with:
//!
//! ```text
//! cargo run --release --example frodokem_suite --features frodokem
//! ```
//!
//! `frodokem` is unstable and exempt from semver: no HPKE binding for FrodoKEM
//! is specified yet, and the KEM IDs used here are provisional. See the
//! README's "FrodoKEM (experimental)" section.

use hpke_ng::*;
use rand::rngs::SysRng;
use rand_core::UnwrapErr;

type Frodo = FrodoKem1344Shake;
type Suite = Hpke<Frodo, HkdfSha512, Aes256Gcm>;

const INFO: &[u8] = b"hpke-ng frodokem_suite example v1";

fn main() -> Result<(), HpkeError> {
	let mut os = SysRng;
	let mut rng = UnwrapErr(&mut os);

	println!("Suite: Hpke<FrodoKem1344Shake, HkdfSha512, Aes256Gcm>");
	println!(
		"  KEM ID 0x{:04X} (provisional)  Npk={}  Nenc={}  Nsk={}  Nsecret={}\n",
		Frodo::ID,
		Frodo::PUBLIC_KEY_LEN,
		Frodo::ENCAPPED_KEY_LEN,
		Frodo::PRIVATE_KEY_LEN,
		Frodo::SHARED_SECRET_LEN,
	);

	// 1. Recipient key pair, moved through bytes as an application would.
	let (sk_r, pk_r) = Frodo::generate(&mut rng)?;
	let pk_bytes = Frodo::pk_to_bytes(&pk_r);
	let sk_bytes = Frodo::sk_to_bytes(&sk_r); // Zeroizing<Vec<u8>>
	println!("1. Key generation");
	println!(
		"   public key {} bytes ({}), private key {} bytes (ISO encoding)",
		pk_bytes.len(),
		short_hex(&pk_bytes),
		sk_bytes.len()
	);
	let pk_r = Frodo::pk_from_bytes(&pk_bytes)?;
	let sk_r = Frodo::sk_from_bytes(&sk_bytes)?; // checks the embedded pk hash
	println!("   reloaded both from bytes\n");

	// 2. Single-shot Base mode.
	let msg = b"attack at dawn";
	let (enc, ct) = Suite::seal_base(&mut rng, &pk_r, INFO, b"hdr", msg)?;
	let enc_wire = enc.as_ref().to_vec(); // c1 || c2 || salt
	let enc = Frodo::enc_from_bytes(&enc_wire)?;
	assert_eq!(Suite::open_base(&enc, &sk_r, INFO, b"hdr", &ct)?, msg);
	let err = Suite::open_base(&enc, &sk_r, INFO, b"other", &ct).unwrap_err();
	println!(
		"2. Base mode: enc {} bytes, opened; wrong AAD -> {err}\n",
		enc_wire.len()
	);

	// 3. One encapsulation, many messages, in order.
	let (enc, mut sender) = Suite::setup_sender_base(&mut rng, &pk_r, INFO)?;
	let mut receiver = Suite::setup_receiver_base(&enc, &sk_r, INFO)?;
	for m in [&b"first"[..], b"second", b"third"] {
		let c = sender.seal(b"", m)?;
		assert_eq!(receiver.open(b"", &c)?, m);
	}
	println!("3. Context: three messages sealed and opened in sequence\n");

	// 4. Secret export.
	let s_exp = sender.export(b"session key", 32)?;
	assert_eq!(s_exp, receiver.export(b"session key", 32)?);
	let (enc, k_s) = Suite::send_export_base(&mut rng, &pk_r, INFO, b"file key", 32)?;
	let k_r = Suite::receiver_export_base(&enc, &sk_r, INFO, b"file key", 32)?;
	assert_eq!(k_s, k_r);
	println!(
		"4. Exporter: context {} / export-only {}\n",
		short_hex(&s_exp),
		short_hex(&k_s)
	);

	// 5. PSK mode.
	let psk_secret = [0x42u8; 32]; // in practice: a high-entropy pre-shared key
	let psk = Psk::new(&psk_secret, b"psk-id")?;
	let (enc, ct) = Suite::seal_psk(&mut rng, &pk_r, INFO, b"", b"psk-protected", psk)?;
	assert_eq!(
		Suite::open_psk(&enc, &sk_r, INFO, b"", &ct, psk)?,
		b"psk-protected"
	);
	let wrong_secret = [0x43u8; 32];
	let wrong = Psk::new(&wrong_secret, b"psk-id")?;
	let err = Suite::open_psk(&enc, &sk_r, INFO, b"", &ct, wrong).unwrap_err();
	println!("5. PSK mode: opened; wrong PSK -> {err}\n");

	// 6. Implicit rejection: decapsulation never fails; the AEAD does.
	let (enc, ct) = Suite::seal_base(&mut rng, &pk_r, INFO, b"", b"integrity")?;
	let mut bad = enc.as_ref().to_vec();
	bad[100] ^= 0x01;
	let bad_enc = Frodo::enc_from_bytes(&bad)?;
	let err = Suite::open_base(&bad_enc, &sk_r, INFO, b"", &ct).unwrap_err();
	let short = Frodo::enc_from_bytes(&bad[..bad.len() - 1]).unwrap_err();
	println!("6. Flipped one bit of enc -> {err}; truncated enc -> {short}\n");

	// 7. DeriveKeyPair is deterministic and bound to the KEM ID.
	let ikm = b"input keying material with plenty of entropy...";
	let (_, a) = Frodo::derive_key_pair(ikm)?;
	let (_, b) = Frodo::derive_key_pair(ikm)?;
	assert_eq!(a.as_ref(), b.as_ref());
	type Peer = FrodoKem1344ShakeWithId<0x1234>;
	let (_, p) = Peer::derive_key_pair(ikm)?;
	assert_ne!(a.as_ref(), p.as_ref());
	println!(
		"7. DeriveKeyPair: {} (same IKM, KEM ID 0x1234: {})\n",
		short_hex(a.as_ref()),
		short_hex(p.as_ref())
	);

	println!("All checks passed.");
	Ok(())
}

/// First and last 4 bytes as hex, for readable output.
fn short_hex(b: &[u8]) -> String {
	format!(
		"{}..{}",
		hex::encode(&b[..4]),
		hex::encode(&b[b.len() - 4..])
	)
}
