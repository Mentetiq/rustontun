# Vendored `mlkem-tls` 0.2.0

Source: <https://crates.io/crates/mlkem-tls> 0.2.0 (`src/lib.rs`, README and
licenses are unmodified; dual-licensed MIT OR Apache-2.0).

Only `Cargo.toml` differs from upstream:

- `x25519-dalek` is raised from `2` to `3` (the subset of its API used in
  `src/lib.rs` — `StaticSecret::from`, `diffie_hellman`, `PublicKey::from` — is
  unchanged). This moves the curve backend to `curve25519-dalek` 5.1+, fixing
  RUSTSEC-2026-0620, which upstream 0.2.0 still pulled in through
  `x25519-dalek` 2.
- The `std` feature no longer lists `x25519-dalek/alloc`, which 3.x dropped.
- Dev-dependencies/profiles of the standalone crate were removed.

Remove this directory and point the dependency back at crates.io once
`mlkem-tls` publishes a release that depends on `x25519-dalek` 3+.
