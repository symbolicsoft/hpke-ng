#!/usr/bin/env python3
"""Condense the official FrodoKEM KAT files into the committed *.kat digests.

Usage: python3 condense.py <dir containing PQCkemKAT_31296.rsp, ...>

The .rsp files (about 60 MB for the four sets used here) are the standard
(salted) FrodoKEM vectors of ISO/IEC 18033-2:2006/Amd 2:2026, from the
FrodoKEM team's reference implementation, microsoft/PQCrypto-LWEKE, at commit
7a4e7219d06305e16aef734213001cd8fefbcc14, directory FrodoKEM/KAT. For each
vector the digest keeps what tests/kat_frodokem.rs needs to reproduce every
byte of it:

  seed       the 48-byte seed of the reference AES-256 CTR_DRBG
  pk_sha256  SHA-256 of the public key
  sk_sha256  SHA-256 of the secret key
  ct_sha256  SHA-256 of the ciphertext
  ss         the shared secret

The SHA-256 of each source file is recorded in the header for provenance.
"""

import hashlib
import pathlib
import sys

SETS = {
    "frodokem-976-aes": ("PQCkemKAT_31296.rsp", "FrodoKEM-976-AES"),
    "frodokem-976-shake": ("PQCkemKAT_31296_shake.rsp", "FrodoKEM-976-SHAKE"),
    "frodokem-1344-aes": ("PQCkemKAT_43088.rsp", "FrodoKEM-1344-AES"),
    "frodokem-1344-shake": ("PQCkemKAT_43088_shake.rsp", "FrodoKEM-1344-SHAKE"),
}

src = pathlib.Path(sys.argv[1])
out = pathlib.Path(__file__).resolve().parent

for name, (rsp_name, title) in SETS.items():
    raw = (src / rsp_name).read_bytes()
    vectors, cur = [], None
    for line in raw.decode().splitlines():
        line = line.strip()
        if line.startswith("count = "):
            cur = {}
            vectors.append(cur)
        elif " = " in line and cur is not None:
            k, v = line.split(" = ", 1)
            cur[k] = bytes.fromhex(v)
    assert len(vectors) == 100, rsp_name
    lines = [
        f"# {title} known-answer vectors, condensed by condense.py from {rsp_name}",
        "# (microsoft/PQCrypto-LWEKE 7a4e7219, FrodoKEM/KAT)",
        f"# source sha256 = {hashlib.sha256(raw).hexdigest()}",
        "",
    ]
    for i, v in enumerate(vectors):
        lines += [
            f"count = {i}",
            f"seed = {v['seed'].hex()}",
            f"pk_sha256 = {hashlib.sha256(v['pk']).hexdigest()}",
            f"sk_sha256 = {hashlib.sha256(v['sk']).hexdigest()}",
            f"ct_sha256 = {hashlib.sha256(v['ct']).hexdigest()}",
            f"ss = {v['ss'].hex()}",
            "",
        ]
    (out / f"{name}.kat").write_text("\n".join(lines))
