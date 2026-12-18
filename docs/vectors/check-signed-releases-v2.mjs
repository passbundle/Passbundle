// Checks docs/vectors/signed-releases-v2.json (DESIGN.md, "Quantum-safe
// encryption", "Signatures") with Node's own crypto (OpenSSL's ML-DSA-87 and
// ECDSA), independently of the Go program that made it
// (make-signed-releases-v2/) and of every verifier that reads a copy:
//
//   node docs/vectors/check-signed-releases-v2.mjs docs/vectors/signed-releases-v2.json
//
// Each key's public key comes from its seeds; each signed manifest's M' is
// RFC 10073's and both halves check; each refusal is refused for the reason
// it gives (an ML-DSA half that doesn't check while the ECDSA half does, and
// so on, so a verifier that skips either half fails a vector); and each
// root's signature over a signing key is taken exactly at the times it gives.
import { createECDH, createHash, createPrivateKey, createPublicKey, verify } from "node:crypto";
import fs from "node:fs";

const PREFIX = "CompositeAlgorithmSignatures2025";
const LABEL = "COMPSIG-MLDSA87-ECDSA-P384-SHA512";
const CONTEXTS = {
  desktop: "PassBundle desktop release v2",
  agent: "PassBundle agent release v2",
  cli: "PassBundle CLI release v2",
  siteRules: "PassBundle site rules v2",
  signingKey: "PassBundle signing key v1",
};
const MLDSA_PUBLIC = 2592;
const PUBLIC_KEY = 2689;
const MLDSA_SIG = 4627;
const MAX_ECDSA = 104;
// SubjectPublicKeyInfo headers for a raw ML-DSA-87 key (OID 2.16.840.1.101.3.4.3.19)
// and a raw P-384 point.
const MLDSA_SPKI = Buffer.from("30820a32300b060960864801650304031303820a2100", "hex");
const P384_SPKI = Buffer.from("3076301006072a8648ce3d020106052b81040022036200", "hex");

const v = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
let failures = 0;
let checks = 0;
const expect = (ok, what) => {
  checks++;
  if (!ok) {
    failures++;
    console.log(`FAIL ${what}`);
  }
};
const join = (...parts) => Buffer.concat(parts.map((p) => Buffer.from(p)));

function mPrime(ctx, message) {
  const ctxBytes = Buffer.from(ctx, "utf8");
  if (ctxBytes.length > 255) throw new Error("ctx too long");
  return join(Buffer.from(PREFIX + LABEL), [ctxBytes.length], ctxBytes, createHash("sha512").update(message).digest());
}

/** The two integers of a DER ECDSA-Sig-Value, only if it's exactly DER with nothing after it. */
function ecdsaIntegers(der) {
  let at = 0;
  const length = () => {
    const first = der[at++];
    if (first < 0x80) return first;
    if (first !== 0x81) return -1;
    const l = der[at++];
    return l >= 0x80 ? l : -1;
  };
  if (der[at++] !== 0x30) return null;
  const total = length();
  if (total < 0 || at + total !== der.length) return null;
  const ints = [];
  for (let i = 0; i < 2; i++) {
    if (der[at++] !== 0x02) return null;
    const l = length();
    if (l <= 0 || at + l > der.length) return null;
    const body = der.subarray(at, at + l);
    // Minimal and positive.
    if (body[0] & 0x80 || (l > 1 && body[0] === 0 && !(body[1] & 0x80))) return null;
    ints.push(BigInt(`0x${body.toString("hex")}`));
    at += l;
  }
  return at === der.length ? ints : null;
}

/** What a verifier finds in a .csig file over `message` (bytes): its form, and each half. */
function check(publicKey, ctx, message, file) {
  const text = file.replace(/^[ \t\n\f\r]+|[ \t\n\f\r]+$/g, "");
  if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(text)) return { form: false };
  const raw = Buffer.from(text, "base64");
  if (raw.toString("base64") !== text) return { form: false };
  if (publicKey.length !== PUBLIC_KEY || raw.length <= MLDSA_SIG || raw.length > MLDSA_SIG + MAX_ECDSA) return { form: false };
  const der = raw.subarray(MLDSA_SIG);
  if (ecdsaIntegers(der) == null) return { form: false };
  const m = mPrime(ctx, message);
  const mlKey = createPublicKey({ key: join(MLDSA_SPKI, publicKey.subarray(0, MLDSA_PUBLIC)), format: "der", type: "spki" });
  const ecKey = createPublicKey({ key: join(P384_SPKI, publicKey.subarray(MLDSA_PUBLIC)), format: "der", type: "spki" });
  return {
    form: true,
    ml: verify(null, m, { key: mlKey, context: Buffer.from(LABEL) }, raw.subarray(0, MLDSA_SIG)),
    ec: verify("sha384", m, { key: ecKey, dsaEncoding: "der" }, der),
  };
}

function reason(r) {
  if (!r.form) return "form";
  if (!r.ml && !r.ec) return "both";
  if (!r.ml) return "mldsa";
  if (!r.ec) return "ecdsa";
  return "";
}

/** RFC 3339 in UTC, whole seconds, as 2026-12-06T00:00:00Z: milliseconds since 1970, or null. */
function date(text) {
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(text)) return null;
  const ms = Date.parse(text);
  return Number.isNaN(ms) || new Date(ms).toISOString() !== text.replace("Z", ".000Z") ? null : ms;
}

const certMessage = (publicKey, start, end) => join(publicKey, [0], Buffer.from(start), [0], Buffer.from(end));

function certReason(root, publicKey, start, end, signature, at) {
  const why = reason(check(root, CONTEXTS.signingKey, certMessage(publicKey, start, end), signature));
  if (why) return why;
  const s = date(start);
  const e = date(end);
  if (s == null || e == null || s > e) return "dates";
  const t = date(at);
  if (t == null) throw new Error(`not a time: ${at}`);
  return t < s || t > e ? "outside" : "";
}

// The constants.
expect(v.version === 2, "version 2");
expect(v.prefix === PREFIX, "RFC 10073's prefix");
expect(v.label === LABEL, "RFC 10073's label for id-MLDSA87-ECDSA-P384-SHA512");
expect(JSON.stringify(v.contexts) === JSON.stringify(CONTEXTS), "each use's ctx, as DESIGN.md names them");

// The keys, from their seeds.
const keys = {};
for (const [name, k] of Object.entries(v.keys)) {
  const ml = createPublicKey(createPrivateKey({ key: Buffer.from(k.mldsaSeed, "hex"), format: "raw-seed", asymmetricKeyType: "ml-dsa-87" }))
    .export({ format: "der", type: "spki" });
  expect(ml.subarray(0, MLDSA_SPKI.length).equals(MLDSA_SPKI), `${name}: an ML-DSA-87 key`);
  const ecdh = createECDH("secp384r1");
  ecdh.setPrivateKey(Buffer.from(k.ecdsaPrivate, "hex"));
  const publicKey = join(ml.subarray(MLDSA_SPKI.length), ecdh.getPublicKey(null, "uncompressed"));
  expect(publicKey.equals(Buffer.from(k.publicKey, "base64")), `${name}: its public key is its seeds'`);
  expect(publicKey.length === PUBLIC_KEY, `${name}: 2,689 bytes`);
  keys[name] = publicKey;
}

// Signed manifests: both halves check, over RFC 10073's M'.
const certainUses = ["desktop", "agent", "cli", "siteRules"];
for (const s of v.signed) {
  const ctx = CONTEXTS[s.use];
  expect(certainUses.includes(s.use), `${s.name}: a use that signs manifests`);
  expect(mPrime(ctx, Buffer.from(s.manifest, "utf8")).toString("hex") === s.mPrime, `${s.name}: M'`);
  const r = check(keys[s.key], ctx, Buffer.from(s.manifest, "utf8"), s.signature);
  expect(r.form && r.ml && r.ec, `${s.name}: taken (${JSON.stringify(r)})`);
  if (s.rules) {
    const sha = createHash("sha256").update(s.rules.text).digest("hex");
    const named = JSON.parse(s.manifest).maps.forms.v1;
    expect(named.sha256 === sha && named.cid === sha && named.filename === s.rules.name, `${s.name}: names its rules file`);
    expect(s.rules.name === `forms-${sha.slice(0, 16)}.json`, `${s.name}: the rules file's name`);
  }
}

// Refusals, each for the reason it gives.
for (const r of v.refused) {
  expect(reason(check(keys[r.key], CONTEXTS[r.use], Buffer.from(r.manifest, "utf8"), r.signature)) === r.why, `${r.name}: refused (${r.why})`);
}
for (const use of certainUses) {
  const whys = new Set(v.refused.filter((r) => r.use === use).map((r) => r.why));
  for (const why of ["form", "mldsa", "ecdsa", "both"]) expect(whys.has(why), `${use}: a refusal for ${why}`);
  expect(v.signed.some((s) => s.use === use), `${use}: a manifest taken`);
  for (const [other, ctx] of Object.entries(CONTEXTS)) {
    if (other === use) continue;
    expect(v.refused.some((r) => r.use === use && r.name.includes(`(${ctx})`)), `${use}: refuses a signature for ${other}`);
  }
}

// A root's signature over a signing key.
for (const c of v.certificates) {
  const message = certMessage(keys[c.key], c.start, c.end);
  expect(message.toString("hex") === c.signed, `${c.name}: what's signed`);
  for (const at of c.takenAt) expect(certReason(keys[c.root], keys[c.key], c.start, c.end, c.signature, at) === "", `${c.name}: taken at ${at}`);
  for (const at of c.refusedAt) {
    expect(certReason(keys[c.root], keys[c.key], c.start, c.end, c.signature, at) === "outside", `${c.name}: refused at ${at}`);
  }
}
for (const c of v.refusedCertificates) {
  expect(certReason(keys[c.root], keys[c.key], c.start, c.end, c.signature, c.at) === c.why, `${c.name}: refused (${c.why})`);
}
expect(v.certificates.length > 0 && v.refusedCertificates.some((c) => c.why === "dates"), "certificates, and ones with bad dates");

console.log(`${checks - failures} of ${checks} checks passed with Node ${process.version}'s crypto (OpenSSL ${process.versions.openssl}).`);
process.exit(failures === 0 ? 0 : 1);
