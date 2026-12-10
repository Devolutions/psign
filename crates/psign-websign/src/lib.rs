//! WebSign: Ed25519 PE signatures bound to a DNS domain.
//!
//! WebSign (<https://sherief.fyi/post/websign/>, reference implementation at
//! <https://code.sherief.fyi/sherief/websign>) signs a linear SHA-256 digest of a PE file and a key
//! domain with an Ed25519 key whose public half is published as a JWK key record at
//! `https://<domain>/.well-known/webkeys/v1/<kid>`. The fixed 352-byte payload travels either in a
//! dedicated `WIN_CERTIFICATE` entry (unsigned PE files) or as an unauthenticated attribute of the
//! first Authenticode `SignerInfo` (signed PE files), so existing Authenticode signatures stay valid.
//!
//! The crate is portable and has no dependency on the rest of psign. Offline verification, signing
//! and key handling are always available; HTTPS retrieval of key records
//! ([`fetch_webkey_record`], [`verify_pe_websign_online`]) needs the default `http` feature.
//! `psign-tool portable websign-*` is built on this crate; the C# port is the
//! `Devolutions.Psign.WebSign` NuGet package. See `docs/websign.md` in the repository.

mod format;
mod signing;

pub use format::*;
pub use signing::*;
