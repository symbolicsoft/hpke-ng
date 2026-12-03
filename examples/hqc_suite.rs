//! End-to-end HPKE with the experimental HQC KEM:
//! `Hpke<Hqc3Draft01, HkdfSha256, Aes256Gcm>`.
//!
//! Walks through everything the suite supports. HQC defines no `AuthKem`, so
//! Auth and AuthPSK modes are compile errors and do not appear here.
//!
//!  1. Recipient key generation and serialization (32-byte seed private key)
//!  2. Single-shot Base mode: `seal_base` / `open_base`
//!  3. Multi-message contexts: `setup_sender_base` / `setup_receiver_base`
//!  4. The secret exporter, with and without an AEAD message
//!  5. PSK mode, and rejection of a wrong PSK
//!  6. Implicit rejection: a tampered `enc` fails at the AEAD, not the KEM
//!  7. Deterministic `DeriveKeyPair`, and matching a peer's KEM ID
//!
//! Run with:
//!
//! ```text
//! cargo run --release --example hqc_suite --features hqc-draft
//! ```
//!
//! `hqc-draft` is unstable and exempt from semver. The KEM ID used here is a
//! provisional value, not an IANA assignment; see the README's "HQC
//! (experimental)" section for the interoperability profile.

use hpke_ng::*;
use rand::rngs::SysRng;
use rand_core::UnwrapErr;

/// The suite this example demonstrates: HQC-3 KEM, HKDF-SHA256 KDF, AES-256-GCM AEAD.
type Kem3 = Hqc3Draft01;
type Suite = Hpke<Kem3, HkdfSha256, Aes256Gcm>;

const INFO: &[u8] = b"hpke-ng hqc_suite example v1";

fn main() -> Result<(), HpkeError> {
	let mut os = SysRng;
	let mut rng = UnwrapErr(&mut os);

	println!("Suite: Hpke<Hqc3Draft01, HkdfSha256, Aes256Gcm>");
	println!(
		"  KEM ID 0x{:04X} (provisional)  Npk={}  Nenc={}  Nsk={}  Nsecret={}\n",
		Kem3::ID,
		Kem3::PUBLIC_KEY_LEN,
		Kem3::ENCAPPED_KEY_LEN,
		Kem3::PRIVATE_KEY_LEN,
		Kem3::SHARED_SECRET_LEN,
	);

	// -----------------------------------------------------------------------
	// 1. Recipient key pair, and moving it through bytes as an application would.
	// -----------------------------------------------------------------------
	let (sk_r, pk_r) = Kem3::generate(&mut rng)?;

	let pk_bytes = Kem3::pk_to_bytes(&pk_r); // published to senders
	let sk_bytes = Kem3::sk_to_bytes(&sk_r); // stored by the recipient; Zeroizing<Vec<u8>>
	println!("1. Key generation");
	println!(
		"   public key  {} bytes, fingerprint {}",
		pk_bytes.len(),
		short_hex(&pk_bytes)
	);
	println!(
		"   private key {} bytes (the HQC seed; the expanded key is never serialized)",
		sk_bytes.len()
	);

	// Reloading the private key re-runs HQC keygen from the seed, so load once
	// and reuse the value rather than parsing per message.
	let pk_r = Kem3::pk_from_bytes(&pk_bytes)?;
	let sk_r_reloaded = Kem3::sk_from_bytes(&sk_bytes)?;
	drop(sk_r);
	let sk_r = sk_r_reloaded;
	println!("   reloaded both from bytes\n");

	// -----------------------------------------------------------------------
	// 2. Single-shot Base mode.
	// -----------------------------------------------------------------------
	let msg = b"attack at dawn";
	let aad = b"header: message 1";
	let (enc, ct) = Suite::seal_base(&mut rng, &pk_r, INFO, aad, msg)?;

	// `enc` is the full HQC ciphertext; it travels next to `ct`.
	let enc_wire = enc.as_ref().to_vec();
	println!("2. Base mode, single shot");
	println!(
		"   enc {} bytes, ciphertext {} bytes ({} plaintext + 16 tag)",
		enc_wire.len(),
		ct.len(),
		msg.len()
	);

	let enc = Kem3::enc_from_bytes(&enc_wire)?;
	let pt = Suite::open_base(&enc, &sk_r, INFO, aad, &ct)?;
	assert_eq!(pt, msg);
	println!("   opened: {:?}", String::from_utf8_lossy(&pt));

	// Changing the AAD (or info) breaks authentication.
	let err = Suite::open_base(&enc, &sk_r, INFO, b"header: tampered", &ct).unwrap_err();
	assert_eq!(err, HpkeError::OpenError);
	println!("   wrong AAD rejected: {err}\n");

	// -----------------------------------------------------------------------
	// 3. Multi-message context: one encapsulation, many messages.
	// -----------------------------------------------------------------------
	println!("3. Base mode, multi-message context");
	let (enc, mut sender) = Suite::setup_sender_base(&mut rng, &pk_r, INFO)?;
	let mut receiver = Suite::setup_receiver_base(&enc, &sk_r, INFO)?;

	let messages: [&[u8]; 3] = [b"first", b"second", b"third"];
	let sealed: Vec<Vec<u8>> = messages
		.iter()
		.map(|m| sender.seal(b"", m))
		.collect::<Result<_, _>>()?;
	// Each seal uses the next nonce, so identical plaintexts never repeat on the wire.
	for (i, c) in sealed.iter().enumerate() {
		let p = receiver.open(b"", c)?;
		assert_eq!(p, messages[i]);
		println!("   seq {i}: {:?}", String::from_utf8_lossy(&p));
	}

	// Messages must be opened in order: replaying an old ciphertext fails, and
	// the failure does not advance the receiver, so the next real message
	// still opens.
	let replay = receiver.open(b"", &sealed[0]).unwrap_err();
	assert_eq!(replay, HpkeError::OpenError);
	println!("   replay of seq 0 rejected: {replay}");
	let fourth = sender.seal(b"", b"fourth")?;
	assert_eq!(receiver.open(b"", &fourth)?, b"fourth");
	println!("   seq 3 still opens after the failed replay\n");

	// -----------------------------------------------------------------------
	// 4. Secret export.
	// -----------------------------------------------------------------------
	println!("4. Secret exporter");
	// From an existing context (both sides agree without sending anything else).
	let s_exp = sender.export(b"session key", 32)?;
	let r_exp = receiver.export(b"session key", 32)?;
	assert_eq!(s_exp, r_exp);
	println!("   context export     {}", short_hex(&s_exp));

	// Export-only: encapsulate purely to agree on a key, no AEAD message.
	let (enc, sender_key) = Suite::send_export_base(&mut rng, &pk_r, INFO, b"file key", 32)?;
	let receiver_key = Suite::receiver_export_base(&enc, &sk_r, INFO, b"file key", 32)?;
	assert_eq!(sender_key, receiver_key);
	println!("   export-only        {}", short_hex(&sender_key));

	// Different exporter contexts give independent keys.
	assert_ne!(sender.export(b"other label", 32)?, s_exp);
	println!("   distinct labels give distinct secrets\n");

	// -----------------------------------------------------------------------
	// 5. PSK mode.
	// -----------------------------------------------------------------------
	println!("5. PSK mode");
	let psk_secret = [0x42u8; 32]; // in practice: a high-entropy pre-shared key
	let psk = Psk::new(&psk_secret, b"psk-id-2026")?;
	let (enc, ct) = Suite::seal_psk(&mut rng, &pk_r, INFO, b"", b"psk-protected", psk)?;
	let pt = Suite::open_psk(&enc, &sk_r, INFO, b"", &ct, psk)?;
	assert_eq!(pt, b"psk-protected");
	println!("   opened: {:?}", String::from_utf8_lossy(&pt));

	let wrong_secret = [0x43u8; 32];
	let wrong = Psk::new(&wrong_secret, b"psk-id-2026")?;
	let err = Suite::open_psk(&enc, &sk_r, INFO, b"", &ct, wrong).unwrap_err();
	assert_eq!(err, HpkeError::OpenError);
	println!("   wrong PSK rejected: {err}");

	// Too-short PSKs are refused up front.
	let err = Psk::new(&[0u8; 8], b"id").unwrap_err();
	println!("   8-byte PSK refused at construction: {err}\n");

	// -----------------------------------------------------------------------
	// 6. Implicit rejection.
	// -----------------------------------------------------------------------
	println!("6. Implicit rejection");
	let (enc, ct) = Suite::seal_base(&mut rng, &pk_r, INFO, b"", b"integrity")?;
	let mut bad = enc.as_ref().to_vec();
	bad[100] ^= 0x01;
	let bad_enc = Kem3::enc_from_bytes(&bad)?; // length is valid, so parsing succeeds
	// HQC decapsulation never reports failure: it yields an unrelated secret,
	// and the mismatch surfaces only when the AEAD tag fails to verify.
	let err = Suite::open_base(&bad_enc, &sk_r, INFO, b"", &ct).unwrap_err();
	assert_eq!(err, HpkeError::OpenError);
	println!("   flipped one bit of enc -> {err} (from the AEAD, not the KEM)");

	// Wrong-length inputs, by contrast, are rejected at parse time.
	let err = Kem3::enc_from_bytes(&bad[..bad.len() - 1]).unwrap_err();
	println!("   truncated enc -> {err}\n");

	// -----------------------------------------------------------------------
	// 7. Deterministic key derivation and KEM-ID agility.
	// -----------------------------------------------------------------------
	println!("7. DeriveKeyPair and KEM IDs");
	let ikm = b"input keying material, at least Nsk bytes of entropy!";
	let (_, pk_a) = Kem3::derive_key_pair(ikm)?;
	let (_, pk_b) = Kem3::derive_key_pair(ikm)?;
	assert_eq!(pk_a.as_ref(), pk_b.as_ref());
	println!("   same IKM, same key pair:   {}", short_hex(pk_a.as_ref()));

	// No KEM ID is assigned yet. To match a peer that uses another value, name
	// the KEM with that ID; it is still a compile-time type, nothing negotiated.
	type PeerKem = Hqc3Draft01WithId<0x1234>;
	type PeerSuite = Hpke<PeerKem, HkdfSha256, Aes256Gcm>;
	let (_, pk_peer) = PeerKem::derive_key_pair(ikm)?;
	assert_ne!(pk_a.as_ref(), pk_peer.as_ref());
	println!(
		"   KEM ID 0x1234, same IKM:   {}  (suite_id differs)",
		short_hex(pk_peer.as_ref())
	);

	// Key bytes carry no ID, so the same key pair works under either suite,
	// but both peers must use the same one.
	let sk_peer = PeerKem::sk_from_bytes(&sk_bytes)?;
	let pk_peer = PeerKem::pk_from_bytes(&pk_bytes)?;
	let (enc, ct) = PeerSuite::seal_base(&mut rng, &pk_peer, INFO, b"", b"agreed id")?;
	assert_eq!(
		PeerSuite::open_base(&enc, &sk_peer, INFO, b"", &ct)?,
		b"agreed id"
	);
	let enc_other = Kem3::enc_from_bytes(enc.as_ref())?;
	let err = Suite::open_base(&enc_other, &sk_r, INFO, b"", &ct).unwrap_err();
	println!(
		"   sealed under 0x1234, opened under 0x{:04X} -> {err}\n",
		Kem3::ID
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
