// Makes docs/vectors/device-approval-v2.json:
//
//   node docs/vectors/make-device-approval-v2.mjs <eff-large.txt> > docs/vectors/device-approval-v2.json
//
// Approving a sign-in from another device, the approving side, version 2
// (DESIGN.md, "Approving a sign-in from another device", "Quantum-safe
// requests"; and "Quantum-safe encryption", piece 4): the device asking makes
// a hybrid key pair (MLKEM1024-P384) for its one request, both devices show
// the fingerprint phrase made from its public key, and the approving device
// wraps the user key to it with the hybrid wrap, purpose 4 ("sign-in
// approval"), whose context is the request's id and the account's email in
// lower case. Version 1 (device-approval-v1.json) had an RSA-2048 key and a
// type 4 wrap; it's kept as the source of the RSA values this file and
// hybrid-wrap-v1.json refuse.
//
// Plain Node only, independently of the core, the web clients, and the
// server, so each is checked against it, and Go's own HPKE checks every value
// here (check-hybrid/, device_approval.go). Node can't encapsulate to an
// ML-KEM key from fixed randomness, so the request's keys and the wrap's KEM
// output are the official vectors' (official/concrete-hybrid-kems-04-b3.json),
// each checked with Node first (hybrid-node.mjs): the request's key is vector
// 5's, as hybrid-wrap-v1.json's sign-in request key is, and "another
// request's key" is vector 6's, which device-signin-v2.json's request has.
// The word list is EFF's long list, one word per line, as passbundle-apps
// keeps it (core/src/words/eff-large.txt). Everything here is made up for
// these vectors and protects nothing.
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { hybridPublicKey, hybridWrap, officialKemPart } from "./hybrid-node.mjs";

const [wordListPath] = process.argv.slice(2);
if (!wordListPath) {
  console.error("make-device-approval-v2.mjs <eff-large.txt>");
  process.exit(2);
}
const here = path.dirname(fileURLToPath(import.meta.url));
const words = fs.readFileSync(wordListPath, "utf8").trim().split("\n");
if (words.length !== 7776) {
  throw new Error(`EFF's long list has 7,776 words, not ${words.length}`);
}
const readJson = (name) => JSON.parse(fs.readFileSync(path.join(here, name), "utf8"));

const hex = (b) => Buffer.from(b).toString("hex");
const b64 = (b) => Buffer.from(b).toString("base64");
const sha256 = (b) => crypto.createHash("sha256").update(b).digest();
const bytes = (start, length) => Buffer.from(Array.from({ length }, (_, i) => (start + i) & 0xff));
const u16 = (n) => Buffer.from([n >> 8, n & 0xff]);

// The suite (DESIGN.md, "Formats").
const KEM = 0x0051;
const KDF = 0x0002;
const AEAD = 0x0002;
const PURPOSE = 4;
const PURPOSE_NAME = "sign-in approval";
const HEADER_LEN = 40;
const ENC_LEN = 1665;
const WRAP_LEN = 1785;
const ML_KEM_PUBLIC_LEN = 1568;

// HKDF-Expand alone (RFC 5869, 2.3): Node's hkdf always extracts first.
const hkdfExpand = (prk, info, length) => {
  let t = Buffer.alloc(0);
  let out = Buffer.alloc(0);
  for (let i = 1; out.length < length; i++) {
    t = crypto.createHmac("sha256", prk).update(Buffer.concat([t, Buffer.from(info, "utf8"), Buffer.from([i])])).digest();
    out = Buffer.concat([out, t]);
  }
  return out.subarray(0, length);
};

// The fingerprint phrase, as version 1 makes it and over the hybrid public
// key's 1,668 bytes: SHA-256 of the key, expanded with HKDF-SHA256 under the
// account's email in lower case to 32 bytes, read as one big-endian number,
// then written in base 7,776 from its lowest digit up, one word per digit,
// five words joined by hyphens (about 64.6 bits): a request's phrase keeps 5
// words, since its 15 minutes are too short to search for a match (Q8).
function fingerprint(why, email, keyName, publicKey) {
  const keyHash = sha256(publicKey);
  const expanded = hkdfExpand(keyHash, email.toLowerCase(), 32);
  let n = BigInt(`0x${hex(expanded)}`);
  const indices = [];
  for (let i = 0; i < 5; i++) {
    indices.push(Number(n % 7776n));
    n /= 7776n;
  }
  const phraseWords = indices.map((i) => words[i]);
  return {
    why,
    email,
    key: keyName,
    publicKeySha256: hex(keyHash),
    expanded: hex(expanded),
    indices,
    words: phraseWords,
    phrase: phraseWords.join("-"),
  };
}

// HPKE's key schedule (RFC 9180, 5.1), base mode, for this suite: only to
// write down the AEAD key and nonce the wrap uses, for implementations that
// check their steps one by one.
const SUITE_ID = Buffer.concat([Buffer.from("HPKE"), u16(KEM), u16(KDF), u16(AEAD)]);
const hmac384 = (key, data) => crypto.createHmac("sha384", key).update(data).digest();
const labeledExtract = (salt, label, ikm) =>
  hmac384(salt.length ? salt : Buffer.alloc(48), Buffer.concat([Buffer.from("HPKE-v1"), SUITE_ID, Buffer.from(label), ikm]));
const labeledExpand = (prk, label, info, len) =>
  hmac384(prk, Buffer.concat([u16(len), Buffer.from("HPKE-v1"), SUITE_ID, Buffer.from(label), info, Buffer.from([1])])).subarray(0, len);
function keySchedule(sharedSecret, info) {
  const context = Buffer.concat([
    Buffer.from([0]),
    labeledExtract(Buffer.alloc(0), "psk_id_hash", Buffer.alloc(0)),
    labeledExtract(Buffer.alloc(0), "info_hash", info),
  ]);
  const secret = labeledExtract(sharedSecret, "secret", Buffer.alloc(0));
  return { key: labeledExpand(secret, "key", context, 32), baseNonce: labeledExpand(secret, "base_nonce", context, 12) };
}

// The official KEM parts (checked by officialKemPart), with the randomness
// each encapsulation came from, so an implementation that takes randomness
// makes the wrap exactly.
const b3 = readJson("official/concrete-hybrid-kems-04-b3.json").vectors;
const part = (n) => ({
  ...officialKemPart(n),
  from: `draft-irtf-cfrg-concrete-hybrid-kems-04 B.3, vector ${n}`,
  randomness: b3[n - 1].randomness,
});
const requestPart = part(5);
const otherPart = part(6);

// Fixed ids, as the server writes them (lowercase UUIDs with hyphens).
const REQUEST_ID = "7c1e4a9b-2d5f-4b8e-a3c6-9f0d2e5b8a14";
const OTHER_REQUEST_ID = "8d2f5b0c-3e6a-4c9f-b4d7-0a1e3f6c9b25";
const EMAIL = "dana@example.test";

const requestPublic = hybridPublicKey(requestPart.kemPublicKey);
const otherPublic = hybridPublicKey(otherPart.kemPublicKey);
const keyOf = (id, p, publicKey) => ({
  id,
  from: p.from,
  seed: hex(p.seed),
  publicKey: b64(publicKey),
  sha256: hex(sha256(publicKey)),
});

// hybrid-wrap-v1.json's sign-in request key is this one: the same seed makes
// the same public key there.
const hybridV1 = readJson("hybrid-wrap-v1.json");
if (hybridV1.keys.find((k) => k.name === "request").publicKey !== b64(requestPublic)) {
  throw new Error("the request's key isn't hybrid-wrap-v1.json's sign-in request key");
}

// The approval: the account's user key (64 bytes, version 1's), wrapped to
// the request's public key, purpose 4, context the request's id and the
// account's email, trimmed and in lower case.
const userKey = bytes(0x40, 64);
const context = [REQUEST_ID, EMAIL];
const wrap = hybridWrap(requestPart, PURPOSE, context, userKey);
const raw = Buffer.from(wrap.slice(4), "base64");
if (raw.length !== WRAP_LEN || !raw.subarray(HEADER_LEN, HEADER_LEN + ENC_LEN).equals(requestPart.enc)) {
  throw new Error("the wrap isn't 1,785 bytes with the official encapsulation");
}
if (!raw.subarray(8, HEADER_LEN).equals(sha256(requestPublic)) || raw[7] !== PURPOSE) {
  throw new Error("the wrap's header doesn't name purpose 4 and the request's key");
}
const info = Buffer.concat([Buffer.from("passbundle wrap v1"), Buffer.from([0]), Buffer.from(PURPOSE_NAME)]);
const aad = Buffer.concat([raw.subarray(0, HEADER_LEN), Buffer.from([0]), Buffer.from(context.join("\u0000"), "utf8")]);
const schedule = keySchedule(requestPart.sharedSecret, info);
// Node opens it again with that key and nonce, or this file is wrong.
const decipher = crypto.createDecipheriv("aes-256-gcm", schedule.key, schedule.baseNonce);
decipher.setAAD(aad);
decipher.setAuthTag(raw.subarray(WRAP_LEN - 16));
const opened = Buffer.concat([decipher.update(raw.subarray(HEADER_LEN + ENC_LEN, WRAP_LEN - 16)), decipher.final()]);
if (!opened.equals(userKey)) {
  throw new Error("the wrap doesn't open to the user key");
}

// Public keys the approving devices refuse to wrap the user key to, with
// nothing sent: anything but a hybrid public key whose two halves are keys.
// `server` says whether the server's own check of a request's key (its form:
// standard base64 of 1,668 bytes, format 1, MLKEM1024-P384) refuses it too;
// the rest only the devices see, as they check both halves.
const v1 = readJson("device-approval-v1.json");
const changed = (offset, value) => {
  const out = Buffer.from(requestPublic);
  out[offset] = typeof value === "function" ? value(out[offset]) : value;
  return b64(out);
};
const point = 3 + ML_KEM_PUBLIC_LEN;
const outOfRange = Buffer.from(requestPublic);
// ML-KEM's encapsulation key starts with its first two coefficients, 12
// bits each: 0xfff is 4,095, not below q = 3,329, so FIPS 203's input check
// refuses it.
outOfRange[3] = 0xff;
outOfRange[4] = 0xff;
outOfRange[5] = 0xff;
const requestB64 = b64(requestPublic);
const asBase64url = requestB64.replace(/\+/g, "-").replace(/\//g, "_");
if (asBase64url === requestB64) {
  throw new Error("the request's key has no + or / to tell base64url by");
}
const refusedPublicKeys = [
  { why: "an RSA-2048 key (SubjectPublicKeyInfo), what a request carried before", publicKey: v1.request.publicKey, server: true },
  { why: "format 2", publicKey: changed(0, 2), server: true },
  { why: "format 0", publicKey: changed(0, 0), server: true },
  { why: "KEM MLKEM768-P256 (0x0050)", publicKey: changed(2, 0x50), server: true },
  { why: "1,667 bytes", publicKey: b64(requestPublic.subarray(0, 1667)), server: true },
  { why: "1,669 bytes", publicKey: b64(Buffer.concat([requestPublic, Buffer.from([0])])), server: true },
  { why: "ML-KEM's key with coefficients out of range", publicKey: b64(outOfRange), server: false },
  { why: "the P-384 point compressed in form (0x02)", publicKey: changed(point, 0x02), server: false },
  { why: "the P-384 point off the curve", publicKey: changed(requestPublic.length - 1, (b) => b ^ 0x01), server: false },
  { why: "base64url", publicKey: asBase64url, server: true },
  { why: "a line break in the base64", publicKey: `${requestB64.slice(0, 76)}\n${requestB64.slice(76)}`, server: true },
  { why: "not base64", publicKey: "not base64!", server: true },
  { why: "empty", publicKey: "", server: true },
];
// The off-curve point really is off the curve, and the compressed one keeps
// the length.
try {
  crypto.ECDH.convertKey(Buffer.from(refusedPublicKeys[8].publicKey, "base64").subarray(point), "secp384r1");
  throw new Error("the changed point is on the curve");
} catch (e) {
  if (e.message === "the changed point is on the curve") throw e;
}

const out = {
  description:
    "Approving a sign-in from another device, the approving side, version 2: DESIGN.md, \"Approving a sign-in from another device\", \"Quantum-safe requests\". The request's hybrid key pair (MLKEM1024-P384, an official vector's seed), the fingerprint phrase both devices show (5 words), the user key wrapped to the request's public key (purpose 4, \"sign-in approval\"; context the request's id and the account's email, trimmed and in lower case), and public keys the approving devices refuse, with whether the server refuses each too. Made by docs/vectors/make-device-approval-v2.mjs with Node's crypto and EFF's long word list; checked by check-hybrid (Go).",
  email: EMAIL,
  request: keyOf(REQUEST_ID, requestPart, requestPublic),
  otherRequest: keyOf(OTHER_REQUEST_ID, otherPart, otherPublic),
  // The phrase each side shows: for the account's email (in lower case,
  // whatever case it was typed in) and the request's public key.
  fingerprints: [
    fingerprint("the account and the request", EMAIL, "request", requestPublic),
    fingerprint("the same email typed with capitals: the same phrase", "Dana@Example.TEST", "request", requestPublic),
    fingerprint("another account, the same key: another phrase", "lee@example.test", "request", requestPublic),
    fingerprint("another request's key: another phrase", EMAIL, "otherRequest", otherPublic),
  ],
  // What the approving device sends as `key`: the user key, wrapped.
  approval: {
    requestId: REQUEST_ID,
    email: EMAIL,
    purpose: PURPOSE,
    context,
    userKey: hex(userKey),
    info: hex(info),
    aad: hex(aad),
    // The encapsulation's randomness: 32 bytes for ML-KEM, then 48 for
    // P-384's ephemeral scalar (draft-irtf-cfrg-hybrid-kems-12, Appendix A).
    kem: {
      from: requestPart.from,
      randomness: requestPart.randomness,
      enc: hex(requestPart.enc),
      sharedSecret: hex(requestPart.sharedSecret),
    },
    hpke: { key: hex(schedule.key), baseNonce: hex(schedule.baseNonce) },
    key: wrap,
  },
  refusedPublicKeys,
};
process.stdout.write(`${JSON.stringify(out, null, 2)}\n`);
