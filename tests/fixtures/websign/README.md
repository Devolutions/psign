# WebSign interop fixtures

These files come from the WebSign reference implementation by Sherief Farouk, released under the MIT License
(Copyright 2026 Sherief Farouk). They are used unchanged as interoperability vectors.

- `reference-hello-signed.exe`: `harness/testdata/signed/hello-signed.exe` from
  [websign-shell-integration](https://code.sherief.fyi/sherief/websign-shell-integration) at commit
  `f0e50fbad0b6836edc8792d98b00772db8abdc05`. It is an unsigned (no Authenticode) x64 PE that the reference
  `websign-pe` tool signed. The payload sits in a `WIN_CERTIFICATE` entry (`wRevision` 0x0300,
  `wCertificateType` 0x0010) with key domain `sherief.fyi` and kid `Dv79_-A3-grnUj2SaMuyaPPoFi0jfNSP-L5mypBL59k`.
- `reference-webkey.json`: the key record served at
  `https://sherief.fyi/.well-known/webkeys/v1/Dv79_-A3-grnUj2SaMuyaPPoFi0jfNSP-L5mypBL59k`, captured on 2026-12-09.

[`tests/websign.rs`](../../websign.rs) and `dotnet/src/Devolutions.Psign.Tests/WebSign/WebSignTests.cs` extract the same
payload, recompute the same digest and kid, and re-embed the entry byte for byte. The fixture predates the current
specification: an earlier reference revision signed only the 32-byte digest, without the key domain. The Ed25519 check
over the bare digest therefore succeeds (proving digest parity), and full WebSign verification rejects the file with
`signature verification failed`, as the current specification requires. The live HTTPS fetch of the record runs only
when `PSIGN_WEBSIGN_ONLINE_TESTS=1`.
