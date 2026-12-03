#!/usr/bin/env python3
"""Condense the official HQC KAT files into the committed hqc-N.kat digests.

Usage: python3 condense.py <dir containing hqc-1.rsp, hqc-3.rsp, hqc-5.rsp>

The .rsp files (about 11 MB) ship in the `kat/` directory of the `hqc-kem`
crate and in the HQC reference implementation. For each vector the digest
keeps what tests/kat_hqc.rs needs to reproduce every byte of it:

  seed       the KAT PRNG seed (48 bytes)
  pk_sha256  SHA-256 of the public key
  seed_kem   the trailing 32 bytes of sk, which is the HPKE private key
  ct_sha256  SHA-256 of the ciphertext
  ss         the shared secret

The SHA-256 of each source file is recorded in the header for provenance.
"""

import hashlib
import pathlib
import sys

src = pathlib.Path(sys.argv[1])
out = pathlib.Path(__file__).resolve().parent

for level in (1, 3, 5):
    rsp = src / f"hqc-{level}.rsp"
    raw = rsp.read_bytes()
    vectors, cur = [], None
    for line in raw.decode().splitlines():
        line = line.strip()
        if line.startswith("count = "):
            cur = {}
            vectors.append(cur)
        elif " = " in line and cur is not None:
            k, v = line.split(" = ", 1)
            cur[k] = bytes.fromhex(v)
    assert len(vectors) == 100, rsp
    lines = [
        f"# HQC-{level} known-answer vectors, condensed by condense.py from",
        f"# hqc-{level}.rsp (hqc-kem 0.1.0-rc.0 kat/, HQC reference commit 161cd4f)",
        f"# source sha256 = {hashlib.sha256(raw).hexdigest()}",
        "",
    ]
    for i, v in enumerate(vectors):
        lines += [
            f"count = {i}",
            f"seed = {v['seed'].hex()}",
            f"pk_sha256 = {hashlib.sha256(v['pk']).hexdigest()}",
            f"seed_kem = {v['sk'][-32:].hex()}",
            f"ct_sha256 = {hashlib.sha256(v['ct']).hexdigest()}",
            f"ss = {v['ss'].hex()}",
            "",
        ]
    (out / f"hqc-{level}.kat").write_text("\n".join(lines))
