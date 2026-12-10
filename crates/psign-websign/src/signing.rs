//! WebSign signing: Ed25519 key handling, PE signing and HTTPS key-record retrieval (feature `http`).

use crate::format::{
    self as websign, PAYLOAD_LEN, PUBLIC_KEY_LEN, WebSignPayload, WebSignPublicJwk,
    base64url_decode, base64url_encode,
};
use anyhow::{Context, Result, anyhow, bail};
use ed25519_dalek::{Signer, SigningKey};
use rand::RngCore;
use serde_json::Value;
use zeroize::{Zeroize, Zeroizing};

/// An Ed25519 WebSign signing key. The secret is zeroized on drop.
pub struct WebSignSigningKey {
    inner: SigningKey,
}

impl std::fmt::Debug for WebSignSigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebSignSigningKey")
            .field("kid", &self.public_jwk().kid)
            .finish_non_exhaustive()
    }
}

impl WebSignSigningKey {
    /// Generates a fresh key from the OS CSPRNG.
    pub fn generate() -> Self {
        let mut seed = Zeroizing::new([0u8; 32]);
        rand::rngs::OsRng.fill_bytes(seed.as_mut());
        Self::from_seed(&seed)
    }

    /// Builds a key from its 32-byte RFC 8032 seed.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self {
            inner: SigningKey::from_bytes(seed),
        }
    }

    /// Loads raw key bytes: a 32-byte seed, or the 64-byte libsodium form `seed || public key`
    /// (the public half must match the seed).
    pub fn from_raw_bytes(bytes: &[u8]) -> Result<Self> {
        match bytes.len() {
            32 => Ok(Self::from_seed(bytes.try_into().expect("len"))),
            64 => {
                let key = Self::from_seed(bytes[..32].try_into().expect("len"));
                if key.public_key() != bytes[32..] {
                    bail!(
                        "raw key public half does not match the public key derived from its seed"
                    );
                }
                Ok(key)
            }
            n => bail!(
                "raw key must be a 32-byte seed or a 64-byte seed||public key (got {n} bytes)"
            ),
        }
    }

    /// Loads a private JWK (exactly `kty`, `crv`, `x`, `kid`, `d`); `x` must match `d` and `kid`
    /// must be the RFC 7638 thumbprint.
    pub fn from_private_jwk_json(json: &str) -> Result<Self> {
        let obj = match serde_json::from_str::<Value>(json) {
            Ok(Value::Object(obj)) => obj,
            Ok(_) => bail!("JWK must be a JSON object"),
            Err(_) => bail!("invalid JWK JSON"),
        };
        if !obj.contains_key("d") {
            bail!("private JWK must contain d");
        }
        let public = websign::parse_jwk_object(&obj, &["d"])?;
        let d = match obj.get("d") {
            Some(Value::String(d)) => {
                Zeroizing::new(base64url_decode(d).map_err(|_| anyhow!("JWK d must be base64url"))?)
            }
            _ => bail!("JWK member \"d\" must be a string"),
        };
        let seed: &[u8; 32] = d
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("JWK d must decode to a 32-byte seed"))?;
        let key = Self::from_seed(seed);
        if key.public_key() != public.public_key {
            bail!("JWK x does not match the public key derived from d");
        }
        Ok(key)
    }

    /// Raw Ed25519 public key.
    pub fn public_key(&self) -> [u8; PUBLIC_KEY_LEN] {
        self.inner.verifying_key().to_bytes()
    }

    /// Public JWK (with `kid`).
    pub fn public_jwk(&self) -> WebSignPublicJwk {
        WebSignPublicJwk::from_public_key(self.public_key())
    }

    /// Private JWK JSON in the reference member order `kty, crv, x, kid, d`.
    pub fn private_jwk_json(&self) -> Zeroizing<String> {
        let jwk = self.public_jwk();
        let mut seed = self.inner.to_bytes();
        let d = Zeroizing::new(base64url_encode(&seed));
        seed.zeroize();
        Zeroizing::new(format!(
            "{{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"{}\",\"kid\":\"{}\",\"d\":\"{}\"}}",
            base64url_encode(&jwk.public_key),
            jwk.kid,
            d.as_str()
        ))
    }

    /// Deterministic RFC 8032 Ed25519 signature.
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.inner.sign(message).to_bytes()
    }
}

/// Result of [`sign_pe_websign`].
#[derive(Clone, Debug)]
pub struct WebSignSignedPe {
    /// The signed image.
    pub image: Vec<u8>,
    /// The embedded payload.
    pub payload: WebSignPayload,
    /// The signed image digest.
    pub digest: [u8; 32],
}

/// Builds the payload for an already-final image digest.
pub fn websign_payload_for_digest(
    digest: &[u8; 32],
    key: &WebSignSigningKey,
    key_domain: &str,
) -> Result<WebSignPayload> {
    let key_domain = websign::canonicalize_key_domain(key_domain)?;
    let message = websign::signed_message(digest, &key_domain)?;
    Ok(WebSignPayload {
        signature: key.sign(&message),
        kid: websign::jwk_thumbprint(&key.public_key()),
        key_domain,
    })
}

/// WebSign-signs a PE image (signed or unsigned). `key_domain` is lowercased and must be a
/// canonical hostname. Any existing version-1 WebSign payload is replaced. The result is
/// re-verified before it is returned.
pub fn sign_pe_websign(
    pe: Vec<u8>,
    key: &WebSignSigningKey,
    key_domain: &str,
) -> Result<WebSignSignedPe> {
    let prepared = websign::prepare_pe_for_websign(pe)?;
    let digest = websign::websign_pe_digest(&prepared)?;
    let payload = websign_payload_for_digest(&digest, key, key_domain)?;
    let bytes: [u8; PAYLOAD_LEN] = payload.to_bytes()?;
    let image = websign::embed_pe_websign(&prepared, &bytes)?;
    websign::verify_pe_websign(&image, &key.public_key())
        .context("internal error: freshly WebSign-signed image does not verify")?;
    Ok(WebSignSignedPe {
        image,
        payload,
        digest,
    })
}

/// Largest key-record body accepted from the network.
#[cfg(feature = "http")]
pub const WEBKEY_MAX_BYTES: u64 = 64 * 1024;

/// Fetches and validates the key record for `kid` from
/// `https://<domain>/.well-known/webkeys/v1/<kid>`. Redirects are not followed (they could move
/// the request off the signing domain), and no cached copies are used.
#[cfg(feature = "http")]
pub fn fetch_webkey_record(domain: &str, kid: &str) -> Result<websign::WebKeyRecord> {
    let url = websign::webkey_url(domain, kid)?;
    fetch_webkey_record_from_url(&url, kid)
}

/// Fetches a key record from an explicit URL (no scheme restriction; callers wanting the spec's
/// HTTPS rule use [`fetch_webkey_record`]). Exposed for tests against local servers.
#[cfg(feature = "http")]
#[doc(hidden)]
pub fn fetch_webkey_record_from_url(url: &str, kid: &str) -> Result<websign::WebKeyRecord> {
    use std::io::Read;
    let client = reqwest::blocking::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(concat!("psign/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| anyhow!("HTTP client: {e}"))?;
    let response = client
        .get(url)
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .map_err(|e| anyhow!("fetch key record {url}: {e}"))?;
    let status = response.status().as_u16();
    let content_type = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let mut body = Vec::new();
    response
        .take(WEBKEY_MAX_BYTES + 1)
        .read_to_end(&mut body)
        .map_err(|e| anyhow!("read key record {url}: {e}"))?;
    if body.len() as u64 > WEBKEY_MAX_BYTES {
        bail!("key record {url} exceeds {WEBKEY_MAX_BYTES} bytes");
    }
    websign::interpret_webkey_response(status, content_type.as_deref(), &body, kid)
        .with_context(|| format!("key record {url}"))
}

/// Online verification result.
#[cfg(feature = "http")]
#[derive(Clone, Debug)]
pub struct WebSignOnlineVerification {
    /// Offline verification details.
    pub verification: websign::WebSignVerification,
    /// The fetched (active) record.
    pub record: websign::WebKeyRecord,
    /// The URL it came from.
    pub url: String,
}

/// Full WebSign verification: extract the payload, fetch the key record for the embedded domain
/// and kid over HTTPS, require it to be `active`, then verify the signature and key binding.
#[cfg(feature = "http")]
pub fn verify_pe_websign_online(pe: &[u8]) -> Result<WebSignOnlineVerification> {
    let extracted =
        websign::extract_pe_websign(pe)?.ok_or(websign::WebSignVerifyError::NotSigned)?;
    let kid = extracted.payload.kid_b64();
    let url = websign::webkey_url(&extracted.payload.key_domain, &kid)?;
    let record = fetch_webkey_record_from_url(&url, &kid)?;
    record.ensure_active()?;
    let verification = websign::verify_pe_websign(pe, &record.jwk.public_key)?;
    Ok(WebSignOnlineVerification {
        verification,
        record,
        url,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 8032 §7.1 TEST 1 (empty message).
    const SEED: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
    const PUBLIC: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    const SIGNATURE: &str = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn rfc8032_test1() {
        let key = WebSignSigningKey::from_seed(hex(SEED).as_slice().try_into().unwrap());
        assert_eq!(key.public_key().to_vec(), hex(PUBLIC));
        assert_eq!(key.sign(b"").to_vec(), hex(SIGNATURE));
        assert!(websign::verify_ed25519(
            &key.public_key(),
            b"",
            &key.sign(b"")
        ));
    }

    #[test]
    fn private_jwk_round_trip_and_validation() {
        let key = WebSignSigningKey::from_seed(hex(SEED).as_slice().try_into().unwrap());
        let json = key.private_jwk_json();
        assert!(json.starts_with("{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\",\"kid\":\"kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k\",\"d\":\""));
        let back = WebSignSigningKey::from_private_jwk_json(&json).unwrap();
        assert_eq!(back.public_key(), key.public_key());

        let other = WebSignSigningKey::from_seed(&[1u8; 32]);
        let mismatched = json.replace(&key.public_jwk().kid, &other.public_jwk().kid);
        assert!(WebSignSigningKey::from_private_jwk_json(&mismatched).is_err());
        let wrong_x = format!(
            "{{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"{}\",\"kid\":\"{}\",\"d\":\"{}\"}}",
            base64url_encode(&other.public_key()),
            other.public_jwk().kid,
            base64url_encode(&hex(SEED))
        );
        assert!(
            WebSignSigningKey::from_private_jwk_json(&wrong_x)
                .unwrap_err()
                .to_string()
                .contains("does not match the public key derived from d")
        );
        assert!(WebSignSigningKey::from_private_jwk_json(&key.public_jwk().to_json()).is_err());
        let extra = json.replace("\"kty\"", "\"use\":\"sig\",\"kty\"");
        assert!(WebSignSigningKey::from_private_jwk_json(&extra).is_err());
    }

    #[test]
    fn raw_key_forms() {
        let seed = hex(SEED);
        let mut full = seed.clone();
        full.extend_from_slice(&hex(PUBLIC));
        assert_eq!(
            WebSignSigningKey::from_raw_bytes(&full)
                .unwrap()
                .public_key(),
            WebSignSigningKey::from_raw_bytes(&seed)
                .unwrap()
                .public_key()
        );
        full[40] ^= 1;
        assert!(WebSignSigningKey::from_raw_bytes(&full).is_err());
        assert!(WebSignSigningKey::from_raw_bytes(&seed[..31]).is_err());
    }

    #[test]
    fn generated_keys_differ() {
        assert_ne!(
            WebSignSigningKey::generate().public_key(),
            WebSignSigningKey::generate().public_key()
        );
    }

    #[cfg(feature = "http")]
    #[test]
    fn fetch_from_local_server() {
        let key = WebSignSigningKey::from_seed(&[3u8; 32]);
        let jwk = key.public_jwk();
        let record = format!(
            "{{\"jwk\":{},\"status\":{{\"state\":\"active\"}}}}",
            jwk.to_json()
        );
        let mut server = mockito::Server::new();
        let path = format!("{}{}", websign::WEBKEY_PATH_PREFIX, jwk.kid);
        let ok = server
            .mock("GET", path.as_str())
            .with_status(200)
            .with_header("content-type", "application/json; charset=utf-8")
            .with_body(&record)
            .create();
        let url = format!("{}{}", server.url(), path);
        let fetched = fetch_webkey_record_from_url(&url, &jwk.kid).unwrap();
        assert_eq!(fetched.jwk, jwk);
        ok.assert();

        let missing = server
            .mock("GET", "/.well-known/webkeys/v1/missing")
            .with_status(404)
            .create();
        let err = fetch_webkey_record_from_url(
            &format!("{}/.well-known/webkeys/v1/missing", server.url()),
            &jwk.kid,
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("HTTP 404"));
        missing.assert();

        let redirect = server
            .mock("GET", "/.well-known/webkeys/v1/redirect")
            .with_status(302)
            .with_header("location", &url)
            .create();
        let err = fetch_webkey_record_from_url(
            &format!("{}/.well-known/webkeys/v1/redirect", server.url()),
            &jwk.kid,
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("HTTP 302"));
        redirect.assert();

        let huge = server
            .mock("GET", "/.well-known/webkeys/v1/huge")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(vec![b' '; (WEBKEY_MAX_BYTES + 10) as usize])
            .create();
        let err = fetch_webkey_record_from_url(
            &format!("{}/.well-known/webkeys/v1/huge", server.url()),
            &jwk.kid,
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("exceeds"));
        huge.assert();
    }
}
