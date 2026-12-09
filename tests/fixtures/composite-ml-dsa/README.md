# Composite ML-DSA test vectors

`rfc10073-test-vectors.json` holds the official composite ML-DSA test vectors from
[RFC 10073](https://www.rfc-editor.org/rfc/rfc10073) Appendix E. It is the composite subset of `src/testvectors.json` in the
[lamps-wg/draft-composite-sigs](https://github.com/lamps-wg/draft-composite-sigs) repository. The vectors are an IETF
Trust code component, available under the Revised BSD License.

The file contains:

- `m` and `ctx`: the base64 message and application context that every vector signs.
- `tests`: one entry for each of the 18 composite algorithms, keyed by `tcId` (the algorithm name). Each entry has:
  - `pk`: the raw composite public key;
  - `x5c`: a self-signed certificate for the key;
  - `sk` and `sk_pkcs8`: the raw private key and its PKCS#8 encoding;
  - `s` and `sWithContext`: signatures of `m` with an empty context and with `ctx`.

[`tests/composite_ml_dsa_vectors.rs`](../../composite_ml_dsa_vectors.rs) and
`dotnet/src/Devolutions.Psign.Tests/Core/CompositeMlDsaTests.cs` verify the signatures and certificates. They also check
that the supported private keys re-encode byte for byte. psign rejects the Ed25519, Ed448 and Brainpool entries as
unsupported, and the tests check that too.
