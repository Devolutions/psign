# picky-asn1-x509 (vendored, patched)

Temporary copy of [`picky-asn1-x509` 0.15.4](https://crates.io/crates/picky-asn1-x509/0.15.4)
(Devolutions/picky-rs commit `04738f9cf91d47c5778225894920a59ebc811f89`, MIT OR Apache-2.0), wired in
through `[patch.crates-io]` in the workspace `Cargo.toml`.

The only change: certificate parsing accepts the composite ML-DSA algorithm OIDs of RFC 10073
(`1.3.6.1.5.5.7.6.37` to `.54`, parameters absent). Lines marked `psign patch` in `src/oids.rs`,
`src/algorithm_identifier.rs`, and `src/subject_public_key_info.rs`:

- `oids::is_composite_mldsa` recognizes the OIDs;
- `AlgorithmIdentifier` deserializes them with `AlgorithmIdentifierParameters::None`;
- `SubjectPublicKeyInfo` carries the composite key bytes in `PublicKey::Mldsa`, with the composite OID in
  `algorithm`.

psign verifies composite signatures itself (`psign_core::composite_ml_dsa`); picky only needs to parse the
certificates. Remove this directory and the `[patch.crates-io]` entry once a picky-asn1-x509 release
parses composite ML-DSA certificates. Without the patch, psign-core still builds; certificates with
composite keys or signatures then fail to parse in the picky-based chain code.
