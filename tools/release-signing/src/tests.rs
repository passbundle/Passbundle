//! The tool against docs/vectors/signed-releases-v2.json: with the vectors'
//! fixed test keys (test only, from published seeds), it signs every vector
//! exactly as Go did, certifies as the root did, and checks and refuses as the
//! apps do. Every key here is the vectors' or a new throwaway one.

use super::*;

fn vectors() -> serde_json::Value {
    serde_json::from_str(include_str!(
        "../../../docs/vectors/signed-releases-v2.json"
    ))
    .unwrap()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn vectors_key(v: &serde_json::Value, name: &str) -> Key {
    let k = &v["keys"][name];
    let seed: [u8; 32] = unhex(k["mldsaSeed"].as_str().unwrap()).try_into().unwrap();
    let scalar: [u8; 48] = unhex(k["ecdsaPrivate"].as_str().unwrap())
        .try_into()
        .unwrap();
    Key::from_parts(&seed, &scalar).unwrap()
}

fn public(v: &serde_json::Value, name: &str) -> Vec<u8> {
    STANDARD
        .decode(v["keys"][name]["publicKey"].as_str().unwrap())
        .unwrap()
}

fn ctx_for(use_name: &str) -> &'static [u8] {
    match use_name {
        "siteRules" => ctx_of("site-rules").unwrap(),
        "signingKey" => SIGNING_KEY_CTX,
        other => ctx_of(other).unwrap(),
    }
}

#[test]
fn the_vectors_keys_come_from_their_seeds() {
    let v = vectors();
    for name in ["test", "root", "other"] {
        assert_eq!(vectors_key(&v, name).public(), public(&v, name), "{name}");
    }
}

#[test]
fn it_signs_every_vector_exactly_as_go_did() {
    let v = vectors();
    let test = vectors_key(&v, "test");
    let mut signed = 0;
    for s in v["signed"].as_array().unwrap() {
        let name = s["name"].as_str().unwrap();
        if !name.ends_with(", as signed") {
            continue;
        }
        let signature = test.sign(
            ctx_for(s["use"].as_str().unwrap()),
            s["manifest"].as_str().unwrap().as_bytes(),
        );
        assert_eq!(
            STANDARD.encode(&signature),
            s["signature"].as_str().unwrap(),
            "{name}"
        );
        signed += 1;
    }
    assert_eq!(signed, 5);
}

#[test]
fn it_certifies_a_signing_key_exactly_as_the_vectors_root_did() {
    let v = vectors();
    let root = vectors_key(&v, "root");
    for c in v["certificates"].as_array().unwrap() {
        let message = unhex(c["signed"].as_str().unwrap());
        assert_eq!(
            STANDARD.encode(root.sign(SIGNING_KEY_CTX, &message)),
            c["signature"].as_str().unwrap()
        );
    }
}

#[test]
fn it_takes_every_signed_vector() {
    let v = vectors();
    for s in v["signed"].as_array().unwrap() {
        let signature = STANDARD
            .decode(s["signature"].as_str().unwrap().trim())
            .unwrap();
        assert!(
            verify(
                &public(&v, s["key"].as_str().unwrap()),
                ctx_for(s["use"].as_str().unwrap()),
                s["manifest"].as_str().unwrap().as_bytes(),
                &signature
            ),
            "{}",
            s["name"]
        );
    }
}

/// The vectors' refusals for `why`, each refused as the apps refuse it.
fn refuses(why: &str) {
    let v = vectors();
    let mut count = 0;
    for r in v["refused"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["why"] == why)
    {
        let name = r["name"].as_str().unwrap();
        let Ok(signature) = STANDARD.decode(r["signature"].as_str().unwrap().trim()) else {
            continue; // Not base64: refused before any check.
        };
        assert!(
            !verify(
                &public(&v, r["key"].as_str().unwrap()),
                ctx_for(r["use"].as_str().unwrap()),
                r["manifest"].as_str().unwrap().as_bytes(),
                &signature
            ),
            "{name}"
        );
        count += 1;
    }
    assert!(count >= 8, "{why}");
}

#[test]
fn it_refuses_a_signature_that_isnt_a_composite_one() {
    refuses("form");
}

#[test]
fn it_refuses_a_signature_whose_ml_dsa_half_fails() {
    refuses("mldsa");
}

#[test]
fn it_refuses_a_signature_whose_ecdsa_half_fails() {
    refuses("ecdsa");
}

#[test]
fn it_refuses_a_signature_neither_half_of_which_checks() {
    refuses("both");
}

#[test]
fn a_key_file_reads_back_as_the_same_key_and_nothing_else_reads_as_one() {
    let v = vectors();
    let test = vectors_key(&v, "test");
    let text = test.to_file_text();
    let again = Key::from_file_text(&text).unwrap();
    assert_eq!(again.public(), test.public());
    // RFC 10073's form: the seed, then the ECPrivateKey without a public key.
    // For P-384 that's 64 bytes (RFC 5915): the SEQUENCE's 2-byte header,
    // then 62 bytes of version (3), the 48-byte scalar (50), and the named
    // curve (9). The same bytes Tier 1 and the e2e site rules test write.
    let raw = STANDARD.decode(text.trim()).unwrap();
    assert_eq!(raw.len(), 32 + 64);
    assert_eq!(
        &raw[..32],
        &unhex(v["keys"]["test"]["mldsaSeed"].as_str().unwrap())[..]
    );
    assert_eq!(
        &raw[32..],
        &[
            unhex("303e0201010430"),
            unhex(v["keys"]["test"]["ecdsaPrivate"].as_str().unwrap()),
            unhex("a00706052b81040022"),
        ]
        .concat()[..]
    );
    for bad in [
        String::new(),
        "not base64".to_owned(),
        STANDARD.encode(&raw[..93]),
        // One byte short.
        STANDARD.encode(&raw[..95]),
        STANDARD.encode([&raw[..32], &[0x31], &raw[33..]].concat()),
        STANDARD.encode([&raw[..90], &[0x23], &raw[91..]].concat()),
        // The same scalar on another curve (P-521's name, secp521r1).
        STANDARD.encode([&raw[..95], &[0x23]].concat()),
    ] {
        assert!(Key::from_file_text(&bad).is_err(), "{bad}");
    }
    let fresh = Key::generate();
    assert_ne!(fresh.public(), test.public());
    assert_eq!(
        Key::from_file_text(&fresh.to_file_text()).unwrap().public(),
        fresh.public()
    );
}

#[test]
fn a_signature_is_for_one_use_and_one_key() {
    let key = Key::generate();
    let signature = key.sign(ctx_of("agent").unwrap(), b"manifest");
    assert!(verify(
        &key.public(),
        ctx_of("agent").unwrap(),
        b"manifest",
        &signature
    ));
    for other in ["desktop", "cli", "site-rules"] {
        assert!(!verify(
            &key.public(),
            ctx_of(other).unwrap(),
            b"manifest",
            &signature
        ));
    }
    assert!(!verify(
        &Key::generate().public(),
        ctx_of("agent").unwrap(),
        b"manifest",
        &signature
    ));
    assert!(!verify(
        &key.public(),
        ctx_of("agent").unwrap(),
        b"manifesto",
        &signature
    ));
    assert_eq!(ctx_of("signing-key"), None);
}

#[test]
fn times_are_checked_for_their_form() {
    assert!(is_time("2026-12-06T00:00:00Z"));
    for bad in [
        "2026-12-06T00:00:00.000Z",
        "2026-12-06T00:00:00+00:00",
        "2026-12-6T00:00:00Z",
        "",
    ] {
        assert!(!is_time(bad), "{bad}");
    }
}

#[test]
fn the_commands_sign_and_certify_files_and_never_replace_a_key() {
    let dir = std::env::temp_dir().join(format!("release-signing-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let path = |name: &str| dir.join(name).to_string_lossy().into_owned();
    let args = |list: &[&str]| list.iter().map(|s| s.to_string()).collect::<Vec<_>>();

    run(&args(&["new-key", &path("a.key")])).unwrap();
    assert!(run(&args(&["new-key", &path("a.key")])).is_err());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(path("a.key")).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    let key = read_key(&path("a.key")).unwrap();
    let public = STANDARD.encode(key.public());

    fs::write(path("manifest.json"), b"{\"product\":\"passbundle-agent\"}").unwrap();
    run(&args(&[
        "sign",
        "--use",
        "agent",
        "--key",
        &path("a.key"),
        "--public-key",
        &public,
        &path("manifest.json"),
    ]))
    .unwrap();
    run(&args(&[
        "verify",
        "--use",
        "agent",
        "--public-key",
        &public,
        &path("manifest.json"),
    ]))
    .unwrap();
    assert!(run(&args(&[
        "verify",
        "--use",
        "desktop",
        "--public-key",
        &public,
        &path("manifest.json")
    ]))
    .is_err());
    let other = STANDARD.encode(Key::generate().public());
    assert!(run(&args(&[
        "sign",
        "--use",
        "agent",
        "--key",
        &path("a.key"),
        "--public-key",
        &other,
        &path("manifest.json")
    ]))
    .is_err());
    assert!(run(&args(&[
        "sign",
        "--use",
        "signing-key",
        "--key",
        &path("a.key"),
        &path("manifest.json")
    ]))
    .is_err());

    run(&args(&["new-key", &path("root.key")])).unwrap();
    let root_public = STANDARD.encode(read_key(&path("root.key")).unwrap().public());
    let start = "2026-12-01T00:00:00Z";
    let end = "2027-03-01T00:00:00Z";
    run(&args(&[
        "certify",
        "--root",
        &path("root.key"),
        "--key",
        &public,
        "--start",
        start,
        "--end",
        end,
    ]))
    .unwrap();
    // A root never certifies itself, and the dates come in order.
    assert!(run(&args(&[
        "certify",
        "--root",
        &path("root.key"),
        "--key",
        &root_public,
        "--start",
        start,
        "--end",
        end
    ]))
    .is_err());
    assert!(run(&args(&[
        "certify",
        "--root",
        &path("root.key"),
        "--key",
        &public,
        "--start",
        end,
        "--end",
        start
    ]))
    .is_err());
    fs::remove_dir_all(&dir).unwrap();
}
