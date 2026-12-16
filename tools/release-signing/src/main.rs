//! PassBundle's offline signing tool (DESIGN.md, "Quantum-safe encryption",
//! "Signatures"; docs/cli.md, "Making the signing keys"): composite ML-DSA-87
//! and ECDSA P-384 keys and signatures (RFC 10073,
//! `id-MLDSA87-ECDSA-P384-SHA512`), for whoever keeps a key: the owner, on a
//! computer of their own, or one that's never online.
//!
//!   release-signing new-key <key file>
//!       a new key from the OS's random source, written to a new file that
//!       only you can read; prints its public key (standard base64) and that
//!       key's SHA-256, never the private key
//!   release-signing public-key <key file>
//!       prints the key's public key
//!   release-signing sign --use <desktop|agent|cli|site-rules> --key <key file>
//!                        [--public-key <base64>] <file>
//!       writes <file>.csig: the base64 of the composite signature of the
//!       file's exact bytes for that use, checked with the public key alone
//!       first; with --public-key, only if the key file holds that key
//!   release-signing certify --root <key file> --key <public key> --start <time>
//!                           --end <time>
//!       prints the root's certificate for a signing key, as a site rules
//!       feed's manifest carries it (`passbundle.signingKey`): JSON with the
//!       key, its start and end (RFC 3339 in UTC, as 2026-12-06T00:00:00Z),
//!       and the root's signature over the key, a zero byte, the start, a zero
//!       byte, and the end
//!   release-signing verify --use <use> --public-key <base64> <file>
//!       checks <file>.csig, as the apps check it
//!
//! A key file is RFC 10073's composite private key in standard base64, on one
//! line: ML-DSA-87's 32-byte seed, then P-384's ECPrivateKey (RFC 5915, the
//! curve named, no public key). The release workflows read the same, as a
//! secret. Signing is deterministic (ML-DSA's deterministic variant, RFC
//! 6979's nonces for ECDSA), so the same input signs the same; verifiers don't
//! depend on it.

use std::{fs, path::Path, process::ExitCode};

use base64::{engine::general_purpose::STANDARD, Engine};
use ml_dsa::{EncodedVerifyingKey, ExpandedSigningKey, MlDsa87, Seed, VerifyingKey};
use p384::ecdsa::signature::{Signer, Verifier};
use sha2::{Digest, Sha256, Sha512};
use zeroize::Zeroizing;

const PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
const LABEL: &[u8] = b"COMPSIG-MLDSA87-ECDSA-P384-SHA512";
const MLDSA_PUBLIC: usize = 2592;
const PUBLIC_KEY: usize = MLDSA_PUBLIC + 97;
const MLDSA_SIGNATURE: usize = 4627;
const SIGNING_KEY_CTX: &[u8] = b"PassBundle signing key v1";
/// An ECPrivateKey for P-384 without its public key: these bytes, the
/// 48-byte scalar, then these.
const EC_HEAD: [u8; 7] = [0x30, 0x3e, 0x02, 0x01, 0x01, 0x04, 0x30];
const EC_TAIL: [u8; 9] = [0xa0, 0x07, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];

/// Each use's ctx (DESIGN.md, "Signatures", "What's signed").
fn ctx_of(name: &str) -> Option<&'static [u8]> {
    match name {
        "desktop" => Some(b"PassBundle desktop release v2"),
        "agent" => Some(b"PassBundle agent release v2"),
        "cli" => Some(b"PassBundle CLI release v2"),
        "site-rules" => Some(b"PassBundle site rules v2"),
        _ => None,
    }
}

/// A composite private key.
struct Key {
    seed: Zeroizing<[u8; 32]>,
    scalar: Zeroizing<[u8; 48]>,
    ml: ExpandedSigningKey<MlDsa87>,
    ec: p384::ecdsa::SigningKey,
}

impl Key {
    fn from_parts(seed: &[u8; 32], scalar: &[u8; 48]) -> Option<Key> {
        let mut bytes = p384::FieldBytes::default();
        bytes.copy_from_slice(scalar);
        let ec = p384::ecdsa::SigningKey::from_bytes(&bytes).ok();
        zeroize::Zeroize::zeroize(&mut bytes[..]);
        let ec = ec?;
        Some(Key {
            seed: Zeroizing::new(*seed),
            scalar: Zeroizing::new(*scalar),
            ml: ExpandedSigningKey::<MlDsa87>::from_seed(&Seed::from(*seed)),
            ec,
        })
    }

    /// A new key from the OS's random source.
    fn generate() -> Key {
        use rand_core::{OsRng, RngCore};
        loop {
            let mut seed = Zeroizing::new([0u8; 32]);
            let mut scalar = Zeroizing::new([0u8; 48]);
            OsRng.fill_bytes(&mut seed[..]);
            OsRng.fill_bytes(&mut scalar[..]);
            if let Some(key) = Key::from_parts(&seed, &scalar) {
                return key;
            }
        }
    }

    /// The key from a key file's text.
    fn from_file_text(text: &str) -> Result<Key, String> {
        let bad =
            || "the key file isn't a composite private key (RFC 10073's, in base64)".to_owned();
        let raw = Zeroizing::new(STANDARD.decode(text.trim()).map_err(|_| bad())?);
        if raw.len() != 32 + EC_HEAD.len() + 48 + EC_TAIL.len()
            || raw[32..39] != EC_HEAD
            || raw[87..] != EC_TAIL
        {
            return Err(bad());
        }
        let mut seed = Zeroizing::new([0u8; 32]);
        let mut scalar = Zeroizing::new([0u8; 48]);
        seed.copy_from_slice(&raw[..32]);
        scalar.copy_from_slice(&raw[39..87]);
        Key::from_parts(&seed, &scalar).ok_or_else(bad)
    }

    /// The key file's text.
    fn to_file_text(&self) -> Zeroizing<String> {
        let mut raw = Zeroizing::new(Vec::with_capacity(32 + 64));
        raw.extend_from_slice(&self.seed[..]);
        raw.extend_from_slice(&EC_HEAD);
        raw.extend_from_slice(&self.scalar[..]);
        raw.extend_from_slice(&EC_TAIL);
        Zeroizing::new(format!("{}\n", STANDARD.encode(raw.as_slice())))
    }

    /// The public key's 2,689 bytes: ML-DSA-87's, then the P-384 point, uncompressed.
    fn public(&self) -> Vec<u8> {
        let mut public = self.ml.verifying_key().encode().to_vec();
        public.extend_from_slice(self.ec.verifying_key().to_encoded_point(false).as_bytes());
        public
    }

    fn sign(&self, ctx: &[u8], message: &[u8]) -> Vec<u8> {
        let m = m_prime(ctx, message);
        let ml = self
            .ml
            .sign_deterministic(&m, LABEL)
            .expect("the label is shorter than 256 bytes")
            .encode();
        let ec: p384::ecdsa::Signature = self.ec.sign(&m);
        let (r, s) = ec.split_bytes();
        let mut signature = ml.to_vec();
        signature.extend(der(&r, &s));
        signature
    }
}

/// RFC 10073's message representative.
fn m_prime(ctx: &[u8], message: &[u8]) -> Vec<u8> {
    let mut m = PREFIX.to_vec();
    m.extend_from_slice(LABEL);
    m.push(u8::try_from(ctx.len()).expect("every ctx is shorter than 256 bytes"));
    m.extend_from_slice(ctx);
    m.extend_from_slice(&Sha512::digest(message));
    m
}

/// ECDSA-Sig-Value in DER.
fn der(r: &[u8], s: &[u8]) -> Vec<u8> {
    fn integer(value: &[u8]) -> Vec<u8> {
        let start = value
            .iter()
            .position(|&b| b != 0)
            .unwrap_or(value.len() - 1);
        let value = &value[start..];
        let pad = value[0] & 0x80 != 0;
        let mut out = vec![0x02, (value.len() + usize::from(pad)) as u8];
        if pad {
            out.push(0);
        }
        out.extend_from_slice(value);
        out
    }
    let body = [integer(r), integer(s)].concat();
    let mut out = vec![0x30];
    if body.len() >= 0x80 {
        out.push(0x81);
    }
    out.push(body.len() as u8);
    out.extend(body);
    out
}

/// (r, s) from a DER ECDSA-Sig-Value, only if it's exactly DER.
fn from_der(der: &[u8]) -> Option<p384::ecdsa::Signature> {
    fn take(input: &[u8]) -> Option<(&[u8], &[u8])> {
        let (&first, rest) = input.split_first()?;
        let (length, rest) = match first {
            0..=0x7f => (usize::from(first), rest),
            0x81 => {
                let (&length, rest) = rest.split_first()?;
                (length >= 0x80).then_some((usize::from(length), rest))?
            }
            _ => return None,
        };
        (rest.len() >= length).then(|| rest.split_at(length))
    }
    fn integer(input: &[u8]) -> Option<(p384::FieldBytes, &[u8])> {
        let (&tag, rest) = input.split_first()?;
        let (value, rest) = take(rest).filter(|_| tag == 0x02)?;
        let (&first, tail) = value.split_first()?;
        if first & 0x80 != 0 || (first == 0 && tail.first().is_some_and(|b| b & 0x80 == 0)) {
            return None;
        }
        let value = value.strip_prefix(&[0u8]).unwrap_or(value);
        if value.len() > 48 {
            return None;
        }
        let mut out = p384::FieldBytes::default();
        out[48 - value.len()..].copy_from_slice(value);
        Some((out, rest))
    }
    let (&tag, rest) = der.split_first()?;
    let (body, rest) = take(rest).filter(|_| tag == 0x30)?;
    let (r, body) = integer(body)?;
    let (s, body) = integer(body)?;
    if !rest.is_empty() || !body.is_empty() {
        return None;
    }
    p384::ecdsa::Signature::from_scalars(r, s).ok()
}

/// Whether `signature` is `public`'s over `message` for `ctx`, both halves.
fn verify(public: &[u8], ctx: &[u8], message: &[u8], signature: &[u8]) -> bool {
    if public.len() != PUBLIC_KEY
        || public[MLDSA_PUBLIC] != 0x04
        || signature.len() <= MLDSA_SIGNATURE
        || signature.len() > MLDSA_SIGNATURE + 104
    {
        return false;
    }
    let Ok(encoded) = EncodedVerifyingKey::<MlDsa87>::try_from(&public[..MLDSA_PUBLIC]) else {
        return false;
    };
    let Ok(ec) = p384::ecdsa::VerifyingKey::from_sec1_bytes(&public[MLDSA_PUBLIC..]) else {
        return false;
    };
    let m = m_prime(ctx, message);
    let ml_checks = ml_dsa::Signature::<MlDsa87>::try_from(&signature[..MLDSA_SIGNATURE])
        .is_ok_and(|sig| {
            VerifyingKey::<MlDsa87>::decode(&encoded).verify_with_context(&m, LABEL, &sig)
        });
    let ec_checks =
        from_der(&signature[MLDSA_SIGNATURE..]).is_some_and(|sig| ec.verify(&m, &sig).is_ok());
    ml_checks && ec_checks
}

/// A time as a signing key's dates are written: RFC 3339, UTC, whole
/// seconds. The tool checks only the form; the apps check the calendar too.
fn is_time(text: &str) -> bool {
    let b = text.as_bytes();
    b.len() == 20
        && b.iter().enumerate().all(|(i, &c)| match i {
            4 | 7 => c == b'-',
            10 => c == b'T',
            13 | 16 => c == b':',
            19 => c == b'Z',
            _ => c.is_ascii_digit(),
        })
}

fn read_key(path: &str) -> Result<Key, String> {
    let text = Zeroizing::new(
        fs::read_to_string(path).map_err(|e| format!("can't read the key file {path}: {e}"))?,
    );
    Key::from_file_text(&text)
}

fn public_key_arg(text: &str) -> Result<Vec<u8>, String> {
    let bytes = STANDARD
        .decode(text)
        .map_err(|_| "--public-key isn't base64".to_owned())?;
    if bytes.len() != PUBLIC_KEY || bytes[MLDSA_PUBLIC] != 0x04 {
        return Err("--public-key isn't a composite public key".into());
    }
    Ok(bytes)
}

/// Writes `contents` to a new file at `path` that only its owner can read.
fn write_new_private(path: &Path, contents: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(|e| {
        format!(
            "can't make {} (this tool never replaces a file): {e}",
            path.display()
        )
    })?;
    file.write_all(contents)
        .and_then(|()| file.sync_all())
        .map_err(|e| format!("can't write {}: {e}", path.display()))
}

/// The value after each `--name` in `args`, and what's left.
fn options<'a>(
    args: &'a [String],
    names: &[&str],
) -> Result<(Vec<Option<&'a str>>, Vec<&'a str>), String> {
    let mut values = vec![None; names.len()];
    let mut rest = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if let Some(name) = args[i].strip_prefix("--") {
            let at = names
                .iter()
                .position(|n| *n == name)
                .ok_or_else(|| format!("no option --{name}"))?;
            let value = args
                .get(i + 1)
                .ok_or_else(|| format!("--{name} needs a value"))?;
            values[at] = Some(value.as_str());
            i += 2;
        } else {
            rest.push(args[i].as_str());
            i += 1;
        }
    }
    Ok((values, rest))
}

fn run(args: &[String]) -> Result<(), String> {
    let usage = "release-signing new-key <key file> | public-key <key file> | sign --use <desktop|agent|cli|site-rules> --key <key file> [--public-key <base64>] <file> | certify --root <key file> --key <public key> --start <time> --end <time> | verify --use <use> --public-key <base64> <file>";
    let (command, args) = args.split_first().ok_or(usage)?;
    match command.as_str() {
        "new-key" => {
            let [path] = args else {
                return Err(usage.into());
            };
            let key = Key::generate();
            write_new_private(Path::new(path), key.to_file_text().as_bytes())?;
            let public = key.public();
            println!("{}", STANDARD.encode(&public));
            eprintln!(
                "The private key is in {path}, readable only by you. Its public key is above; its SHA-256 is {}.",
                hex(&Sha256::digest(&public))
            );
            Ok(())
        }
        "public-key" => {
            let [path] = args else {
                return Err(usage.into());
            };
            println!("{}", STANDARD.encode(read_key(path)?.public()));
            Ok(())
        }
        "sign" => {
            let (values, rest) = options(args, &["use", "key", "public-key"])?;
            let (Some(purpose), Some(key), [file]) = (values[0], values[1], rest.as_slice()) else {
                return Err(usage.into());
            };
            let ctx = ctx_of(purpose).ok_or_else(|| format!("no use {purpose}"))?;
            let key = read_key(key)?;
            let public = key.public();
            if let Some(expected) = values[2] {
                if public_key_arg(expected)? != public {
                    return Err("the key file doesn't hold the key --public-key names".into());
                }
            }
            let message = fs::read(file).map_err(|e| format!("can't read {file}: {e}"))?;
            let signature = key.sign(ctx, &message);
            if !verify(&public, ctx, &message, &signature) {
                return Err("the signature doesn't check with the key's public half".into());
            }
            let out = format!("{file}.csig");
            fs::write(&out, STANDARD.encode(&signature))
                .map_err(|e| format!("can't write {out}: {e}"))?;
            eprintln!("Signed {file} for {purpose}: {out}.");
            Ok(())
        }
        "certify" => {
            let (values, rest) = options(args, &["root", "key", "start", "end"])?;
            let (Some(root), Some(key), Some(start), Some(end), []) =
                (values[0], values[1], values[2], values[3], rest.as_slice())
            else {
                return Err(usage.into());
            };
            if !is_time(start) || !is_time(end) || start > end {
                return Err(
                    "--start and --end are times as 2026-12-06T00:00:00Z, the start first".into(),
                );
            }
            let root = read_key(root)?;
            let certified = public_key_arg(key)?;
            if certified == root.public() {
                return Err("a root certifies signing keys, never itself".into());
            }
            let mut message = certified.clone();
            message.push(0);
            message.extend_from_slice(start.as_bytes());
            message.push(0);
            message.extend_from_slice(end.as_bytes());
            let signature = root.sign(SIGNING_KEY_CTX, &message);
            if !verify(&root.public(), SIGNING_KEY_CTX, &message, &signature) {
                return Err("the signature doesn't check with the root's public half".into());
            }
            println!(
                "{}",
                serde_json::json!({
                    "key": key,
                    "start": start,
                    "end": end,
                    "signature": STANDARD.encode(&signature),
                })
            );
            Ok(())
        }
        "verify" => {
            let (values, rest) = options(args, &["use", "public-key"])?;
            let (Some(purpose), Some(public), [file]) = (values[0], values[1], rest.as_slice())
            else {
                return Err(usage.into());
            };
            let ctx = ctx_of(purpose).ok_or_else(|| format!("no use {purpose}"))?;
            let public = public_key_arg(public)?;
            let message = fs::read(file).map_err(|e| format!("can't read {file}: {e}"))?;
            let signature = fs::read_to_string(format!("{file}.csig"))
                .map_err(|e| format!("can't read {file}.csig: {e}"))?;
            let signature = STANDARD
                .decode(signature.trim())
                .map_err(|_| format!("{file}.csig isn't base64"))?;
            if verify(&public, ctx, &message, &signature) {
                eprintln!("{file} is signed with that key, for {purpose}.");
                Ok(())
            } else {
                Err(format!("{file} isn't signed with that key for {purpose}"))
            }
        }
        _ => Err(usage.into()),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("release-signing: {why}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests;
