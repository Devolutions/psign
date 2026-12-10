# WebSign

psign signs and verifies **WebSign** signatures on PE files. WebSign was designed by Sherief Farouk
([announcement](https://sherief.fyi/post/websign/), reference implementation and `spec.md` under the MIT License). It
ties a binary to a **domain** instead of a certificate authority. The publisher signs the PE with an Ed25519 key and
publishes the public key at a well-known HTTPS path on that domain. A verifier then knows that whoever controls the
domain signed the file, without buying or managing a code-signing certificate.

WebSign does not replace Authenticode and Windows does not check it. A PE can carry both: psign adds WebSign alongside
an existing Authenticode signature and leaves that signature valid.

The implementation is portable and lives in its own packages: the Rust crate
[`psign-websign`](../crates/psign-websign) and the C# NuGet package `Devolutions.Psign.WebSign`
([`dotnet/src/Devolutions.Psign.WebSign`](../dotnet/src/Devolutions.Psign.WebSign)). Neither depends on the Authenticode
signing libraries (the C# package uses `Devolutions.Psign.Core` for its error type and JSON writer). It runs on Linux,
macOS and Windows.

## Quick start

```text
# 1. Generate a key pair (private JWK to a file, public JWK on stdout)
psign-tool portable websign-keygen -o websign-key.jwk -p websign-key.pub.jwk

# 2. Build the key record and publish it at the URL that websign-sign prints
psign-tool portable websign-webkey --jwk websign-key.pub.jwk --description "release key" -o record.json

# 3. Sign (after any Authenticode signing; see "Ordering with Authenticode")
psign-tool portable websign-sign app.exe -o app.websigned.exe --key-jwk websign-key.jwk --key-domain example.com

# 4. Verify, offline against a key file or online against the published record
psign-tool portable websign-verify app.websigned.exe --key-jwk record.json
psign-tool portable websign-verify app.websigned.exe --online
```

`websign-sign` prints the kid, the key domain and the key record URL:

```text
kid: kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k
key_domain: example.com
webkey_url: https://example.com/.well-known/webkeys/v1/kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k
Signed PE written to app.websigned.exe
```

## Commands

| Command | Purpose |
|---------|---------|
| `websign-keygen -o PRIVATE [-p PUBLIC]` | New Ed25519 key. Writes the private JWK (`kty`, `crv`, `x`, `kid`, `d`) and prints or writes the public JWK. |
| `websign-webkey --jwk JWK [-o OUT] [--description TEXT] [--state active\|revoked] [--revoked-at RFC3339] [--revocation-reason rotation\|compromised\|policy]` | Key record JSON for the well-known URL. A private JWK is accepted (its `x`/`d` pair is checked) but `d` is never written. |
| `websign-sign PE (-o OUT \| --in-place) (--key-jwk JWK \| --key-raw FILE \| --ephemeral --public-output JWK) --key-domain HOST` | Add or replace the WebSign signature. `--key-raw` takes a 32-byte seed or a 64-byte `seed \|\| public key`. `--ephemeral` signs with a one-time key that never touches the disk. |
| `websign-inspect PE [--json]` | Print the payload: format version, carrier, signature, kid, key domain and key record URL. |
| `websign-verify PE (--key-jwk FILE \| --online)` | `--key-jwk` takes a public JWK, a private JWK or a key record (which must be active). `--online` fetches the key record. |
| `websign-remove PE (-o OUT \| --in-place)` | Remove the WebSign carriers. An Authenticode signature, if any, is kept. |

The managed `psign-tool` (`dotnet/src/Devolutions.Psign.Cli`) has the same commands with the same output and error text.

## Format

psign implements format version 1 of the reference `spec.md`.

### Keys and kid

Keys are Ed25519 ([RFC 8032](https://www.rfc-editor.org/rfc/rfc8032)) in JWK form
([RFC 8037](https://www.rfc-editor.org/rfc/rfc8037)): `{"kty":"OKP","crv":"Ed25519","x":"<base64url>","kid":"<kid>"}`.
The **kid** is the base64url [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638) SHA-256 thumbprint of
`{"crv":"Ed25519","kty":"OKP","x":"..."}`. JWKs must contain exactly these members (plus `d` for a private key), and
`kid` must equal the computed thumbprint. Base64url is unpadded and canonical. `x` must be a canonical
[RFC 8032 §5.1.3](https://www.rfc-editor.org/rfc/rfc8032#section-5.1.3) point encoding (`y < p`, no `x = 0` with the
sign bit set) of a point on the curve, so one key has exactly one kid.

### Key domain

The key domain is a lowercase, canonical ASCII hostname: 1 to 253 bytes, labels of 1 to 63 characters from `a-z`, `0-9`
and `-` that neither begin nor end with `-`, no trailing dot, and not an IPv4 literal. Internationalized names must be
given in A-label (`xn--`) form. `websign-sign` lowercases `--key-domain` first; verifiers never normalize, so an
embedded domain that is not canonical is rejected.

### Digest and signed message

The digest is a linear SHA-256 over the whole file except three ranges: the optional-header `CheckSum`, the security
data-directory entry, and the attribute certificate table. Unlike the Authenticode digest it does not sort or pad
sections. Before signing, psign pads an unsigned image to a multiple of 8 bytes so the certificate table stays
aligned. The security entry must lie inside the optional header (`NumberOfRvaAndSizes` > 4 and within
`SizeOfOptionalHeader`); otherwise the file is rejected rather than treating section-table bytes as the entry.

The Ed25519 signature covers 288 bytes:

```text
digest[32] || key_domain[256]      (key domain, NUL-padded to 256 bytes)
```

Because the domain is signed, moving a signature to another domain invalidates it.

### Payload

The 352-byte payload is `signature[64] || kid[32] || key_domain[256]` (the kid as the raw 32-byte thumbprint).

### Carriers

| PE state | Carrier |
|----------|---------|
| No Authenticode signature | A `WIN_CERTIFICATE` entry with `wRevision` 0x0300 and `wCertificateType` 0x0010. Its body is `"WEBSIGN\0"`, a little-endian `u16` format version (1), a `u16` payload length (352) and the payload. The entry is padded to 8 bytes. |
| Authenticode-signed | An unauthenticated attribute of the first `SignerInfo` of the first Authenticode `PKCS#7`, OID `1.3.6.1.4.1.66218.1.1`, value `SET { OCTET STRING payload }`. |

Unauthenticated attributes are outside the Authenticode signature, so `WinVerifyTrust` and `signtool verify /pa` keep
accepting the file. `tests/websign.rs` checks this with both when the Windows SDK is installed.

The attribute is DER: minimal lengths, and psign inserts it at its DER `SET OF` position among the existing
unauthenticated attributes (such as a timestamp) without reordering them, so removal restores the original bytes.
Verifiers also accept the value wrapped in one constructed element around exactly that `OCTET STRING`.

The first Authenticode `PKCS#7` is the first certificate entry that parses as `signedData`. A WebSign attribute in any
later `PKCS#7` entry is not a carrier: verifiers reject the file, and signing or removal strips it.

Verifiers ignore carriers with an unknown format version and reject a file with more than one version 1 payload.
Signing again replaces the previous payload. When an Authenticode signature is present, any version 1 entry carrier is
moved into the attribute.

## Verification

1. Extract the payload (exactly one version 1 payload; the key domain must be canonical).
2. Recompute the digest and check the Ed25519 signature over `digest || key_domain` with strict rules (canonical `S`
   and public key encoding, no small-order public key or `R`, as `ed25519-dalek` `verify_strict`).
3. Check that the kid equals the thumbprint of the public key.

Errors: `file has no WebSign signature`, `signature verification failed` (also returned for a key that did not sign the
file, since the signature is checked first) and `embedded key identifier does not match supplied public key`.

## Key records

The public key is published at:

```text
https://<key_domain>/.well-known/webkeys/v1/<kid>
```

```json
{
  "jwk": {"kty": "OKP", "crv": "Ed25519", "x": "...", "kid": "..."},
  "status": {"state": "active"},
  "description": "optional, informational"
}
```

A revoked key has `"status": {"state": "revoked", "revoked_at": "2026-01-02T03:04:05Z", "revocation_reason":
"rotation"}`. `revoked_at` is an RFC 3339 UTC timestamp and `revocation_reason` is `rotation`, `compromised` or `policy`.
Unknown members are rejected.

`websign-verify --online`:

- requests the URL over HTTPS with no redirects, a 30-second timeout and a 64 KiB response limit, and no caching;
- accepts HTTP 200 only (404 means no such key and 503 means temporarily unavailable; both are errors);
- requires `Content-Type: application/json` (parameters ignored);
- requires the record's kid to match the URL and the key to be active.

Revocation is all or nothing. A revoked key fails verification whatever `revoked_at` says, because WebSign signatures
carry no trusted time.

Online verification needs the `http` feature of `psign-websign` (the `websign-http` feature of `psign`); both are on by
default.
`--key-jwk record.json` verifies offline against a saved record and applies the same active-state check.

## Ordering with Authenticode

Apply WebSign **after** every Authenticode operation (signing, appending signatures and timestamping). Authenticode
signing rewrites the certificate table and drops an existing WebSign carrier. Re-run `websign-sign` afterwards, or keep
WebSign as the last step of the pipeline.

## Interoperability

`tests/fixtures/websign` holds a PE signed by the reference `websign-pe` tool and the live key record of its key (see
its `README.md`). psign extracts the same payload, computes the same digest and kid, and re-embeds the entry byte for
byte. That file was signed by an earlier reference revision that signed only the 32-byte digest, so current-spec
verification rejects it (`signature verification failed`). The Ed25519 check over the bare digest succeeds, which
confirms the digest computation.

Rust and C# produce byte-identical signed files for the same key (Ed25519 signatures are deterministic);
`dotnet/src/Devolutions.Psign.Tests/Cli/WebSignRustDifferentialTests.cs` checks this over unsigned and
Authenticode-signed PE files.

## Limitations

- PE files only. The reference specification covers no other formats.
- There is no signing time and no timestamp, so revocation cannot be scoped to signatures made before `revoked_at`.
- Keys are local (JWK or raw files). Remote signers (Azure Key Vault, Artifact Signing) are not supported.
