Official HQC known-answer vectors (`hqc-1.rsp`, `hqc-3.rsp`, `hqc-5.rsp`, 100
vectors each, about 11 MB in total) are not committed. Copy them here from the
HQC reference implementation (https://gitlab.com/pqc-hqc/hqc) or from the
`kat/` directory of the `hqc-kem` crate (CI does the latter), then run:

    cargo test --features hqc-draft --test kat_hqc
