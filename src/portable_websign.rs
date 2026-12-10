//! `psign-tool portable websign-*` commands (WebSign: Ed25519 PE signatures bound to a domain).
//!
//! Mirrored by `dotnet/src/Devolutions.Psign.Cli/Portable/WebSignCommands.cs`; keep output and
//! error text identical.

use anyhow::{Context, Result, anyhow, bail};
use clap::{Args, ValueEnum};
use psign_websign::{
    self as websign, ExtractedWebSign, WebKeyRecord, WebKeyState, WebSignPublicJwk, json_string,
};
use psign_websign::{WebSignSigningKey, sign_pe_websign};
use std::path::{Path, PathBuf};

/// `websign-keygen`
#[derive(Args, Debug)]
pub struct WebsignKeygenArgs {
    /// Write the private JWK (`kty`, `crv`, `x`, `kid`, `d`) here.
    #[arg(long, short = 'o', value_name = "PATH")]
    pub output: PathBuf,
    /// Write the public JWK here (default: print it on stdout).
    #[arg(long, short = 'p', value_name = "PATH")]
    pub public_output: Option<PathBuf>,
}

/// Key state for `websign-webkey`.
#[derive(Clone, Copy, Debug, ValueEnum, PartialEq, Eq)]
pub enum WebsignKeyStateArg {
    Active,
    Revoked,
}

/// Revocation reason for `websign-webkey`.
#[derive(Clone, Copy, Debug, ValueEnum, PartialEq, Eq)]
pub enum WebsignRevocationReasonArg {
    Rotation,
    Compromised,
    Policy,
}

impl WebsignRevocationReasonArg {
    fn as_str(self) -> &'static str {
        match self {
            Self::Rotation => "rotation",
            Self::Compromised => "compromised",
            Self::Policy => "policy",
        }
    }
}

/// `websign-webkey`
#[derive(Args, Debug)]
pub struct WebsignWebkeyArgs {
    /// Public or private JWK file (a private JWK's `d` is never copied into the record).
    #[arg(long, value_name = "PATH")]
    pub jwk: PathBuf,
    /// Write the key record here (default: stdout).
    #[arg(long, short = 'o', value_name = "PATH")]
    pub output: Option<PathBuf>,
    /// Optional informational top-level `description`.
    #[arg(long)]
    pub description: Option<String>,
    #[arg(long, value_enum, default_value_t = WebsignKeyStateArg::Active)]
    pub state: WebsignKeyStateArg,
    /// RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`); required with `--state revoked`.
    #[arg(long, value_name = "RFC3339")]
    pub revoked_at: Option<String>,
    /// Required with `--state revoked`.
    #[arg(long, value_enum)]
    pub revocation_reason: Option<WebsignRevocationReasonArg>,
}

/// `websign-sign`
#[derive(Args, Debug)]
pub struct WebsignSignArgs {
    /// PE file to sign (Authenticode-signed or unsigned).
    pub path: PathBuf,
    /// Write the signed file here.
    #[arg(long, short = 'o', value_name = "PATH")]
    pub output: Option<PathBuf>,
    /// Replace the input file.
    #[arg(long)]
    pub in_place: bool,
    /// Private JWK file.
    #[arg(long, value_name = "PATH")]
    pub key_jwk: Option<PathBuf>,
    /// Raw key file: 32-byte seed or 64-byte `seed || public key`.
    #[arg(long, value_name = "PATH")]
    pub key_raw: Option<PathBuf>,
    /// Sign with a one-time key that is never written to disk; requires `--public-output`.
    #[arg(long)]
    pub ephemeral: bool,
    /// With `--ephemeral`: write the one-time public JWK here.
    #[arg(long, value_name = "PATH")]
    pub public_output: Option<PathBuf>,
    /// Domain that hosts the key record (lowercased; must be a canonical ASCII hostname).
    #[arg(long, value_name = "HOST")]
    pub key_domain: String,
}

/// `websign-inspect`
#[derive(Args, Debug)]
pub struct WebsignInspectArgs {
    pub path: PathBuf,
    /// Print one JSON object instead of `name: value` lines.
    #[arg(long)]
    pub json: bool,
}

/// `websign-verify`
#[derive(Args, Debug)]
pub struct WebsignVerifyArgs {
    pub path: PathBuf,
    /// Verify against this key: a public JWK, a private JWK or a key record (which must be active).
    #[arg(long, value_name = "PATH")]
    pub key_jwk: Option<PathBuf>,
    /// Fetch the key record from `https://<key_domain>/.well-known/webkeys/v1/<kid>`.
    #[arg(long)]
    pub online: bool,
}

/// `websign-remove`
#[derive(Args, Debug)]
pub struct WebsignRemoveArgs {
    pub path: PathBuf,
    /// Write the result here.
    #[arg(long, short = 'o', value_name = "PATH")]
    pub output: Option<PathBuf>,
    /// Replace the input file.
    #[arg(long)]
    pub in_place: bool,
}

fn read(path: &Path) -> Result<Vec<u8>> {
    std::fs::read(path).with_context(|| format!("read {}", path.display()))
}

fn read_text(path: &Path) -> Result<String> {
    std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))
}

fn write(path: &Path, bytes: &[u8]) -> Result<()> {
    std::fs::write(path, bytes).with_context(|| format!("write {}", path.display()))
}

fn output_target<'a>(
    command: &str,
    input: &'a Path,
    output: Option<&'a Path>,
    in_place: bool,
) -> Result<&'a Path> {
    match (output, in_place) {
        (Some(_), true) => bail!("{command}: use either --output or --in-place, not both"),
        (Some(out), false) => Ok(out),
        (None, true) => Ok(input),
        (None, false) => bail!("{command}: --output is required unless --in-place is set"),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn webkey_url(extracted: &ExtractedWebSign) -> Result<String> {
    websign::webkey_url(&extracted.payload.key_domain, &extracted.payload.kid_b64())
}

/// `websign-keygen`
pub fn run_keygen(args: WebsignKeygenArgs) -> Result<()> {
    let key = WebSignSigningKey::generate();
    write(&args.output, key.private_jwk_json().as_bytes())?;
    let public = key.public_jwk().to_json();
    match &args.public_output {
        Some(path) => write(path, public.as_bytes())?,
        None => println!("{public}"),
    }
    Ok(())
}

/// `websign-webkey`
pub fn run_webkey(args: WebsignWebkeyArgs) -> Result<()> {
    // May be a private JWK (`d`): wipe the text when done.
    let text = zeroize::Zeroizing::new(read_text(&args.jwk)?);
    let obj = match serde_json::from_str::<serde_json::Value>(&text) {
        Ok(serde_json::Value::Object(obj)) => obj,
        _ => bail!("websign-webkey: invalid JWK JSON"),
    };
    let jwk = websign::parse_jwk_object(&obj, &["d"]).context("websign-webkey")?;
    if obj.contains_key("d") {
        // Validate the private half too, so a mismatched x/d pair is never published.
        WebSignSigningKey::from_private_jwk_json(&text).context("websign-webkey")?;
    }
    let state = match args.state {
        WebsignKeyStateArg::Active => {
            if args.revoked_at.is_some() || args.revocation_reason.is_some() {
                bail!("websign-webkey: revocation fields are only valid with --state revoked");
            }
            WebKeyState::Active
        }
        WebsignKeyStateArg::Revoked => {
            let (Some(revoked_at), Some(reason)) = (&args.revoked_at, args.revocation_reason)
            else {
                bail!(
                    "websign-webkey: --state revoked requires --revoked-at and --revocation-reason"
                );
            };
            websign::validate_rfc3339_utc(revoked_at).context("websign-webkey")?;
            WebKeyState::Revoked {
                revoked_at: revoked_at.clone(),
                reason: reason.as_str().to_string(),
            }
        }
    };
    let record = WebKeyRecord {
        jwk,
        state,
        description: args.description,
    };
    let json = record.to_json();
    match &args.output {
        Some(path) => write(path, json.as_bytes())?,
        None => println!("{json}"),
    }
    Ok(())
}

/// `websign-sign`
pub fn run_sign(args: WebsignSignArgs) -> Result<()> {
    let target = output_target(
        "websign-sign",
        &args.path,
        args.output.as_deref(),
        args.in_place,
    )?
    .to_path_buf();
    let sources = usize::from(args.key_jwk.is_some())
        + usize::from(args.key_raw.is_some())
        + usize::from(args.ephemeral);
    if sources != 1 {
        bail!("websign-sign: specify exactly one of --key-jwk, --key-raw or --ephemeral");
    }
    if args.ephemeral != args.public_output.is_some() {
        bail!("websign-sign: --ephemeral and --public-output must be used together");
    }
    if args.public_output.as_deref() == Some(target.as_path()) {
        bail!("websign-sign: --public-output must differ from the signed PE path");
    }
    let key_domain = websign::canonicalize_key_domain(&args.key_domain)
        .map_err(|e| anyhow!("websign-sign: --key-domain: {e}"))?;
    let key = if let Some(path) = &args.key_jwk {
        let text = zeroize::Zeroizing::new(read_text(path)?);
        WebSignSigningKey::from_private_jwk_json(&text).context("websign-sign --key-jwk")?
    } else if let Some(path) = &args.key_raw {
        let bytes = zeroize::Zeroizing::new(read(path)?);
        WebSignSigningKey::from_raw_bytes(&bytes).context("websign-sign --key-raw")?
    } else {
        WebSignSigningKey::generate()
    };
    let pe = read(&args.path)?;
    let signed = sign_pe_websign(pe, &key, &key_domain).context("websign-sign")?;
    let public_jwk = key.public_jwk();
    drop(key);
    // Signed PE first: a failed write must not leave a published-looking key for no file.
    write(&target, &signed.image)?;
    if let Some(public_output) = &args.public_output {
        write(public_output, public_jwk.to_json().as_bytes())?;
    }
    println!("kid: {}", signed.payload.kid_b64());
    println!("key_domain: {}", signed.payload.key_domain);
    println!(
        "webkey_url: {}",
        websign::webkey_url(&signed.payload.key_domain, &signed.payload.kid_b64())?
    );
    println!("Signed PE written to {}", target.display());
    Ok(())
}

fn extract_or_fail(command: &str, path: &Path, pe: &[u8]) -> Result<ExtractedWebSign> {
    websign::extract_pe_websign(pe)
        .with_context(|| format!("{command} {}", path.display()))?
        .ok_or_else(|| {
            anyhow!(websign::WebSignVerifyError::NotSigned)
                .context(format!("{command} {}", path.display()))
        })
}

/// `websign-inspect`
pub fn run_inspect(args: WebsignInspectArgs) -> Result<()> {
    let pe = read(&args.path)?;
    let extracted = extract_or_fail("websign-inspect", &args.path, &pe)?;
    let p = &extracted.payload;
    let url = webkey_url(&extracted)?;
    if args.json {
        println!(
            "{{\"format_version\":{},\"carrier\":{},\"signature\":{},\"kid\":{},\"key_domain\":{},\"webkey_url\":{}}}",
            extracted.format_version,
            json_string(extracted.carrier.as_str()),
            json_string(&hex(&p.signature)),
            json_string(&p.kid_b64()),
            json_string(&p.key_domain),
            json_string(&url)
        );
    } else {
        println!("format_version: {}", extracted.format_version);
        println!("carrier: {}", extracted.carrier.as_str());
        println!("signature: {}", hex(&p.signature));
        println!("kid: {}", p.kid_b64());
        println!("key_domain: {}", p.key_domain);
        println!("webkey_url: {url}");
    }
    Ok(())
}

/// `websign-verify`
pub fn run_verify(args: WebsignVerifyArgs) -> Result<()> {
    let context = format!("websign-verify {}", args.path.display());
    if usize::from(args.key_jwk.is_some()) + usize::from(args.online) != 1 {
        bail!("websign-verify: specify exactly one of --key-jwk or --online");
    }
    let pe = read(&args.path)?;
    let (verification, key_source, url) = if let Some(path) = &args.key_jwk {
        let (jwk, record): (WebSignPublicJwk, Option<WebKeyRecord>) =
            websign::parse_verification_key_json(&read_text(path)?)
                .with_context(|| format!("websign-verify --key-jwk {}", path.display()))?;
        let v = websign::verify_pe_websign(&pe, &jwk.public_key).context(context.clone())?;
        let source = if record.is_some() {
            "webkey-record"
        } else {
            "jwk"
        };
        (v, source, None)
    } else {
        online_verify(&pe, &context)?
    };
    let p = &verification.extracted.payload;
    println!("signature: valid");
    println!("kid: {}", p.kid_b64());
    println!("key_domain: {}", p.key_domain);
    println!("carrier: {}", verification.extracted.carrier.as_str());
    println!("key_source: {key_source}");
    if let Some(url) = url {
        println!("webkey_url: {url}");
    }
    Ok(())
}

#[cfg(feature = "websign-http")]
fn online_verify(
    pe: &[u8],
    context: &str,
) -> Result<(websign::WebSignVerification, &'static str, Option<String>)> {
    let online =
        psign_websign::verify_pe_websign_online(pe).with_context(|| context.to_string())?;
    Ok((online.verification, "online", Some(online.url)))
}

#[cfg(not(feature = "websign-http"))]
fn online_verify(
    _pe: &[u8],
    _context: &str,
) -> Result<(websign::WebSignVerification, &'static str, Option<String>)> {
    bail!("websign-verify --online requires the websign-http feature")
}

/// `websign-remove`
pub fn run_remove(args: WebsignRemoveArgs) -> Result<()> {
    let target = output_target(
        "websign-remove",
        &args.path,
        args.output.as_deref(),
        args.in_place,
    )?
    .to_path_buf();
    let pe = read(&args.path)?;
    let (out, removed) = websign::remove_pe_websign(&pe)
        .with_context(|| format!("websign-remove {}", args.path.display()))?;
    if !removed {
        return Err(anyhow!(websign::WebSignVerifyError::NotSigned)
            .context(format!("websign-remove {}", args.path.display())));
    }
    write(&target, &out)?;
    println!("WebSign removed; written to {}", target.display());
    Ok(())
}
