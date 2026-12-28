# Changelog

## [Unreleased]

- A certificate whose `keyUsage` named BIT STRING contains trailing zero bits
  (such as `03 02 06 80` or `03 03 00 80 00`) is refused, as X.690 section
  11.2.2 requires.
- Ed448 verification now enforces RFC 8032 §5.2.3 canonical point encoding
  (`y < 2^448 - 2^224 - 1`, rejecting non-zero unused bits 448..454 in byte 56
  of `R` and the public key). Previously `ed448-goldilocks-plus` ignored the
  seven unused bits in `R`.
- **Security.** ECDSA and ECDH on `P-256`, `P-384`, `P-521`, `secp256k1`,
  `brainpoolP256r1` and `brainpoolP384r1` now use the RustCrypto crates. The
  previous arithmetic took longer or shorter depending on the private key and
  the nonce, which could reveal the key to someone who measures many
  signatures. Signatures are the same bytes as before.
- **Known limitation.** This still applies to `brainpoolP320r1`,
  `brainpoolP512r1` and RSA. The README now says so.
- **Security.** `Debug` for `CoseKey`, `RsaPrivateKey` and `RsaOtherPrime`
  printed the private key, so `{:?}` could put it into a log. Secret values now
  appear as `<redacted>` or are left out. Of an unknown key parameter only the
  label is shown.
- Added `require_protected_certificate` to the chain validation options.
  It refuses a signer whose protected header holds neither `x5chain` nor `x5t`,
  as RFC 9360 section 2 asks for. The default still accepts such a message.
- Added `CoseSign::verify_with_certificate_chain`, which checks one signature
  against the `x5chain` of its signer. `sign_with_certificate_chain` and
  `add_signature_with_certificate_chain` write a chain. `CoseSignature` offers
  `certificate_chain()` and `certificate_thumbprint()`.
- Added `max_certificates` to the chain validation options. It limits the certificates
  in an `x5chain` and defaults to 16. Raise it explicitly for longer chains.
- **Source compatibility.** Complete struct literals for
  `ChainValidationOptions` need the new fields or `..Default::default()`.
- **Security.** An untrusted `x5chain` could hold thousands of certificates, and
  validation checked every signature before looking for a trust anchor. One
  1 MiB message blocked `verify_with_certificate_chain` for seconds.
  Chains above `max_certificates` now fail before any signature check, and
  signatures are checked from the trust anchor down. When a chain has several
  defects, the reported reason can differ. Apart from chains above the limit,
  the verdict is the same.

- Added `CoseSign::verify_signatures`, `verify_signatures_with_aad`,
  `SignatureVerification` and `KeyVerification` for ordered per-key
  results. The pair budget is checked before invoking the AAD callback.

- Added `max_string_bytes` (16 MiB by default) for byte strings, UTF-8 text
  and map keys in wire and decoded input. Indefinite strings count their
  chunks together and require definite chunks of the same type.
- Enforced message size, depth and item budgets on decoded messages and keys.
  The maximum configurable CBOR depth is 64.
- Added `VerifyOptions.max_verification_pairs` (4,096 by default) to
  `verify_all` and `verify_threshold`. The budget counts all supplied keys
  and signatures before filtering duplicates.
- **Source compatibility.** Complete struct literals for `CoseParseLimits`
  and `VerifyOptions` need the new fields or `..Default::default()`.
