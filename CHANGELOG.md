# Changelog

## [Unreleased]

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
