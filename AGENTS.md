# Working on COSE.RS

These instructions apply to the whole repository. Read the
[security notes](README.md#security-notes) before you touch cryptography. Use
English for code, comments, documentation and commit messages.

## Find the right module

| Area | Modules in `src/` |
| --- | --- |
| Signed messages | `sign1.rs` (one signer), `sign.rs` (several signers), `signature.rs` |
| MAC and encryption | `mac0.rs`, `mac.rs`, `encrypt.rs`, `recipient.rs`, `aead.rs`, `ecdh.rs` |
| Keys, headers and algorithms | `key.rs`, `headers.rs`, `labels.rs`, `algorithm.rs`, `curve.rs` |
| Signature algorithms | `ecdsa.rs`, `rust_crypto.rs`, `eddsa.rs`, `rsa.rs`, `mldsa.rs`, `composite.rs` |
| CBOR and parsing limits | `cbor_bridge.rs` |
| Certificates | `asn1.rs` (strict DER), `x509.rs`, `x5chain.rs` (path validation) |
| Errors and results | `errors.rs` |

CBOR comes from the crate `metrological-cbor`, which Cargo takes from the
`master` branch of [MetrologicalCBOR.RS](https://github.com/Vanaheimr/MetrologicalCBOR.RS).
`Cargo.lock` is not committed, so run `cargo update` if a build does not match CI.

## Rules to keep

- Use `rust_crypto.rs` for private keys on the six EC2 curves it covers. The
  arithmetic with `num-bigint` in `ecdsa.rs` and `rsa.rs` takes longer or
  shorter depending on the key. It remains for `brainpoolP320r1`,
  `brainpoolP512r1` and RSA signatures, and the README says so. Do not use it
  for more than that.
- Compare MAC tags and other secrets in constant time. See `hash.rs`.
- Keep the protected header bytes exactly as received. `h''` and `h'A0'` are
  different on the wire, and header maps are not re-sorted. Use
  `encode_deterministic` only for thumbprints and payload canonicalization.
- Malformed input returns `CoseError`. No input may cause a panic, so avoid
  `unwrap`, unchecked indexing and overflowing arithmetic on parsed values. A
  signature that does not verify is `Verification::NotVerified` and not an
  error. A failed decryption returns no plaintext.
- Check key type, curve, `alg`, `key_ops` and `crit` at every entry point.
- Keep the limits of `CoseParseLimits` and test them at the boundary and one
  beyond it.
- `Debug` must not print private values. See `tests/key_debug.rs`.
- Do not loosen or tighten what is accepted without a test on both sides of the
  boundary. COSE.NET, COSE.TS and COSE.PY follow the same rules, and
  [MCBORConformanceTests](https://github.com/Vanaheimr/MCBORConformanceTests)
  compares all four.

## Build and test

You need Rust 1.89 or newer. CI also builds with exactly that version.

```sh
cargo check --all-targets
cargo test --release
cargo doc --no-deps
cargo clippy --all-targets
```

- CI treats warnings of `cargo check` and `cargo doc` as errors. Set
  `RUSTFLAGS` and `RUSTDOCFLAGS` to `-D warnings` to get the same result.
- Use `--release` for tests. RSA and ML-DSA are slow in debug builds.
- Run one test file with `cargo test --release --test ecdsa`.
- The Rust examples in `README.md` are compiled as doc tests.
- Run the benchmark with `cargo run --release --example benchmark`.

## Prepare the change

- Add a test that fails without the change. A new refusal also needs a case
  that is still accepted. Published vectors are in `tests/golden_vectors.rs`.
- New files start with the SPDX header of the existing ones.
- Describe visible changes under `[Unreleased]` in [CHANGELOG.md](CHANGELOG.md)
  and update [README.md](README.md) and [docs/api.md](docs/api.md) if they are
  affected.
- Vulnerabilities are reported privately. See [SECURITY.md](SECURITY.md).
- State which checks you ran and which you left out.
