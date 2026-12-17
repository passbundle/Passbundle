// Signs a site rules feed (DESIGN.md, "Fill rules for everyone", "Shipping: a
// signed feed", and "Quantum-safe encryption", "Signatures"): from a rules
// source (upstream's forms map, unsigned JSON, as rules.json here), it writes
// the feed's three files into a folder:
//
//   forms-<first 16 hex digits of its SHA-256>.json  the rules, compact JSON
//   manifest.json      names that file and its SHA-256, and adds
//                      passbundle: { sequence, issued, expires }, and for
//                      PassBundle's feed signingKey (--signing-key)
//   manifest.json.csig base64 of a composite ML-DSA-87 and ECDSA P-384
//                      signature (RFC 10073) of manifest.json's exact bytes,
//                      with the ctx "PassBundle site rules v2"
//
//   node tools/site-rules/sign.mjs --key <key file> --rules <source.json> --out <folder> \
//     --sequence <n> [--issued <2026-11-18T00:00:00Z>] [--days <1 to 14>] [--public-key <base64>] \
//     [--signing-key <certificate.json>]
//
// The key is the caller's: a composite private key file as tools/release-signing
// writes one (RFC 10073's private key in base64). This script never makes,
// stores, copies, or prints a key; it reads the file, signs, checks the
// signature with the key's public half, and forgets it. With --public-key it
// first checks the file holds that key, as the release jobs check theirs.
// PassBundle's own feed also needs --signing-key: the JSON
// `release-signing certify` printed, the root's certificate for this key,
// which the extension checks against the roots built into it; an operator's
// feed needs none (its server names its key). The signature is Node's own
// crypto (ML-DSA-87 hedged, ECDSA with random nonces), which the extension's
// check doesn't depend on. Tests sign only with the test vectors' keys
// (docs/vectors/signed-releases-v2.json), which nothing outside tests trusts.
import { createHash, createPrivateKey, createPublicKey, sign, verify } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

/** The feed's ctx (RFC 10073's application context). */
export const CTX = "PassBundle site rules v2";
const LABEL = Buffer.from("COMPSIG-MLDSA87-ECDSA-P384-SHA512");
const MLDSA_SPKI = Buffer.from("30820a32300b060960864801650304031303820a2100", "hex");
const P384_SPKI = Buffer.from("3076301006072a8648ce3d020106052b81040022036200", "hex");
const TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;
const DAY = 24 * 60 * 60 * 1000;
const RULE_ID = /^[A-Za-z0-9._-]{1,64}$/;
const DATE = /^\d{4}-\d{2}-\d{2}$/;

const iso = (ms) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");

function fail(message) {
  console.error(`sign.mjs: ${message}`);
  process.exit(1);
}

/** The source's own checks: the shape the extension takes, and every form with an id and a verified date. */
export function checkSource(source) {
  if (typeof source !== "object" || source == null || typeof source.hosts !== "object" || source.hosts == null) {
    return "the rules source has no hosts";
  }
  for (const [host, entry] of Object.entries(source.hosts)) {
    if (entry == null) continue;
    const forms = [
      ...(entry.forms ?? []),
      ...Object.values(entry.pathnames ?? {}).flatMap((page) => page?.forms ?? []),
    ];
    if (forms.length > 20) return `${host} has more than 20 forms`;
    for (const form of forms) {
      const { id, verified } = form?.passbundle ?? {};
      if (!RULE_ID.test(id ?? "")) return `a form for ${host} has no id (passbundle.id)`;
      if (!DATE.test(verified ?? "")) return `${id} has no verified date (passbundle.verified, 2026-11-18)`;
      for (const alternatives of Object.values(form.fields ?? {})) {
        for (const selector of [alternatives].flat(2)) {
          if (typeof selector !== "string" || selector.length > 500) {
            return `${id} has a selector that isn't text of at most 500 characters`;
          }
        }
      }
    }
  }
  return null;
}

/** A composite private key from its file's text (RFC 10073's: the seed, then the ECPrivateKey), with its public key in base64. */
export function readKey(text) {
  const trimmed = String(text).trim();
  const raw = Buffer.from(trimmed, "base64");
  if (raw.toString("base64") !== trimmed || raw.length <= 32) {
    throw new Error("not a composite private key");
  }
  const mlDsa = createPrivateKey({ key: raw.subarray(0, 32), format: "raw-seed", asymmetricKeyType: "ml-dsa-87" });
  const ecdsa = createPrivateKey({ key: raw.subarray(32), format: "der", type: "sec1" });
  if (ecdsa.asymmetricKeyDetails.namedCurve !== "secp384r1") {
    throw new Error("not a composite private key");
  }
  const tail = (key, length) => createPublicKey(key).export({ format: "der", type: "spki" }).subarray(-length);
  return { mlDsa, ecdsa, publicKey: Buffer.concat([tail(mlDsa, 2592), tail(ecdsa, 97)]).toString("base64") };
}

/** RFC 10073's message representative. */
function mPrime(ctx, message) {
  const ctxBytes = Buffer.from(ctx, "utf8");
  return Buffer.concat([
    Buffer.from("CompositeAlgorithmSignatures2025"),
    LABEL,
    Buffer.from([ctxBytes.length]),
    ctxBytes,
    createHash("sha512").update(message).digest(),
  ]);
}

/** The composite signature of `message` for `ctx`. */
export function compositeSign(key, ctx, message) {
  const m = mPrime(ctx, message);
  return Buffer.concat([
    sign(null, m, { key: key.mlDsa, context: LABEL }),
    sign("sha384", m, { key: key.ecdsa, dsaEncoding: "der" }),
  ]);
}

/** Whether `signature` is `publicKey`'s (base64) over `message` for `ctx`, both halves. */
export function compositeVerify(publicKey, ctx, message, signature) {
  const pub = Buffer.from(publicKey, "base64");
  if (pub.length !== 2689 || signature.length <= 4627 || signature.length > 4627 + 104) {
    return false;
  }
  const m = mPrime(ctx, message);
  const spki = (head, raw) => createPublicKey({ key: Buffer.concat([head, raw]), format: "der", type: "spki" });
  return (
    verify(null, m, { key: spki(MLDSA_SPKI, pub.subarray(0, 2592)), context: LABEL }, signature.subarray(0, 4627)) &&
    verify("sha384", m, { key: spki(P384_SPKI, pub.subarray(2592)), dsaEncoding: "der" }, signature.subarray(4627))
  );
}

/**
 * The feed's files for a rules source, signed with `key` (readKey's, from the
 * caller's own file): their names and exact contents. `signingKey` is the
 * root's certificate for the key, for PassBundle's feed.
 */
export function feedFiles(source, key, { sequence, issued, days = 14, signingKey }) {
  const rules = JSON.stringify(source);
  const sha256 = createHash("sha256").update(rules).digest("hex");
  const filename = `forms-${sha256.slice(0, 16)}.json`;
  const passbundle = { sequence, issued: iso(issued), expires: iso(issued + days * DAY) };
  if (signingKey != null) {
    passbundle.signingKey = signingKey;
  }
  const manifest = JSON.stringify({ maps: { forms: { v1: { filename, cid: sha256, sha256 } } }, passbundle });
  const signature = compositeSign(key, CTX, Buffer.from(manifest, "utf8"));
  if (!compositeVerify(key.publicKey, CTX, Buffer.from(manifest, "utf8"), signature)) {
    throw new Error("the signature doesn't check with the key's own public half");
  }
  return {
    [filename]: rules,
    "manifest.json": manifest,
    "manifest.json.csig": `${signature.toString("base64")}\n`,
  };
}

function main(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i += 2) {
    const name = argv[i];
    if (!name?.startsWith("--") || argv[i + 1] == null) fail(`expected --name value, got ${name}`);
    args[name.slice(2)] = argv[i + 1];
  }
  for (const needed of ["key", "rules", "out", "sequence"]) {
    if (args[needed] == null) fail(`--${needed} is needed`);
  }
  const sequence = Number(args.sequence);
  if (!Number.isSafeInteger(sequence) || sequence < 0) fail("--sequence must be a whole number, one more than the last feed's");
  const issued = args.issued == null ? Date.now() : Date.parse(args.issued);
  if (Number.isNaN(issued)) fail("--issued must be a time, such as 2026-11-18T00:00:00Z");
  const days = args.days == null ? 14 : Number(args.days);
  if (!Number.isInteger(days) || days < 1 || days > 14) fail("--days must be 1 to 14: the extension refuses a feed that lives longer");

  const source = JSON.parse(fs.readFileSync(args.rules, "utf8"));
  const problem = checkSource(source);
  if (problem) fail(problem);

  let key;
  try {
    key = readKey(fs.readFileSync(args.key, "utf8"));
  } catch {
    fail("the key file isn't a composite private key (RFC 10073's, in base64, as tools/release-signing writes one)");
  }
  if (args["public-key"] != null && key.publicKey !== args["public-key"]) {
    fail("the key file doesn't hold the public key --public-key names");
  }
  let signingKey;
  if (args["signing-key"] != null) {
    try {
      signingKey = JSON.parse(fs.readFileSync(args["signing-key"], "utf8"));
    } catch {
      fail("--signing-key isn't the JSON release-signing certify prints");
    }
    const { start, end, signature } = signingKey ?? {};
    if (signingKey?.key !== key.publicKey || !TIME.test(start ?? "") || !TIME.test(end ?? "") || typeof signature !== "string") {
      fail("--signing-key is a certificate for another key, or isn't one");
    }
    if (issued < Date.parse(start) || issued > Date.parse(end)) {
      fail(`the signing key counts from ${start} to ${end}: the extension refuses a feed issued outside them`);
    }
  }

  const files = feedFiles(source, key, { sequence, issued, days, signingKey });
  key = null;
  fs.mkdirSync(args.out, { recursive: true });
  for (const [name, contents] of Object.entries(files)) {
    fs.writeFileSync(path.join(args.out, name), contents);
  }
  const rulesFile = Object.keys(files).find((name) => name.startsWith("forms-"));
  console.log(`Signed feed ${sequence}: ${rulesFile}, expires ${JSON.parse(files["manifest.json"]).passbundle.expires}.`);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2));
}
