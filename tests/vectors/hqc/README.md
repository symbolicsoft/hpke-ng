Official HQC known-answer vectors, 100 per parameter set, condensed from the
`.rsp` files in the `kat/` directory of the `hqc-kem` crate (HQC reference
commit `161cd4f`). Public keys and ciphertexts are stored as SHA-256 digests;
seeds, private-key seeds and shared secrets are verbatim. Each file's header
records the SHA-256 of its source `.rsp`.

To regenerate after a backend change:

    python3 condense.py ~/.cargo/registry/src/*/hqc-kem-<version>/kat

`derive_key_pair.in` holds `DeriveKeyPair` outputs computed independently with
Python's `hashlib.shake_256` (used by `tests/hqc_draft.rs`).
