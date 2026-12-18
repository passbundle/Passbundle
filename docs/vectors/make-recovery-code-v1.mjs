// Makes docs/vectors/recovery-code-v1.json:
//
//   node docs/vectors/make-recovery-code-v1.mjs <eff-large.txt> > docs/vectors/recovery-code-v1.json
//
// The account recovery code (DESIGN.md, "Getting back into a personal
// account", "The recovery code"): 12 words of EFF's long list, made from the
// OS's random bytes, typed back in a forgiving form; HKDF-SHA256 of the words
// gives a proof the server keeps only as its SHA-256 and a 64-byte key that
// wraps the user key as a type 2 string the server keeps and can't open.
// Also the user key's signing key (ECDSA P-384, derived from the user key, so
// the server keeps only its public key), the signed challenges that show a
// device holds the account's user key and bind what it changes, and the
// forms of public key the server takes; the signature a phone or Mac makes
// with a key its biometrics guard, for a reset at once (ECDSA P-256); and
// the two-step recovery code kept as a hash.
//
// Plain Node only, independently of the core and the web clients, so both
// are checked against it, and Go's standard library (check-recovery/)
// checks it again. The word list is EFF's long list, one word per line, as
// passbundle-apps keeps it (core/src/words/eff-large.txt). Every key, id,
// and code here is made up for these vectors and protects nothing.
import crypto from "node:crypto";
import fs from "node:fs";
import { sign as signP256, publicKey as publicKeyP256 } from "./rfc6979-p256.mjs";

const [wordListPath] = process.argv.slice(2);
if (!wordListPath) {
  console.error("make-recovery-code-v1.mjs <eff-large.txt>");
  process.exit(2);
}
const words = fs.readFileSync(wordListPath, "utf8").trim().split("\n");
if (words.length !== 7776) throw new Error(`EFF's long list has 7,776 words, not ${words.length}`);
const wordSet = new Set(words);

const hex = (b) => Buffer.from(b).toString("hex");
const H = (x) => Buffer.from(x, "hex");
const b64 = (b) => Buffer.from(b).toString("base64");
const sha256 = (b) => crypto.createHash("sha256").update(b).digest();
const bytes = (start, length) => Buffer.from(Array.from({ length }, (_, i) => (start + i) & 0xff));
const utf8 = (s) => Buffer.from(s, "utf8");

const COUNT = 12;
// The largest multiple of 7,776 below 65,536: a 2-byte value at or above it
// is dropped, so every word is equally likely.
const LIMIT = 7776 * 8;

// Words from random bytes: each 2 bytes, big-endian, below 62,208 picks the
// word at its remainder by 7,776; a value at or above 62,208 is dropped and
// the next 2 bytes are read.
function wordsFrom(randomness) {
  const takes = [];
  const out = [];
  for (let i = 0; i + 1 < randomness.length && out.length < COUNT; i += 2) {
    const value = randomness.readUInt16BE(i);
    if (value < LIMIT) {
      out.push(words[value % 7776]);
      takes.push({ value, accepted: true, index: value % 7776 });
    } else {
      takes.push({ value, accepted: false, index: null });
    }
  }
  if (out.length !== COUNT) throw new Error("not enough randomness for 12 words");
  return { takes, words: out };
}

// What a person typed, read back, in this order:
// 1. Any character outside ASCII (U+0000 to U+007F) is refused
//    ("character"): a non-breaking space, an accented letter, a curly quote.
// 2. A two-step recovery code is recognized ("two-step code"): with every
//    space (U+0020), tab (U+0009), line feed (U+000A), carriage return
//    (U+000D), and hyphen taken out, exactly 32 characters, each A to Z, a
//    to z, or 2 to 7.
// 3. ASCII letters A to Z are lowercased. Words are runs of a to z and
//    hyphens (four of the list's words have a hyphen of their own, such as
//    "drop-down"); every other ASCII character (U+0000 to U+002C, U+002E to
//    U+0060 but the capitals, U+007B to U+007F: spaces, tabs, line breaks,
//    digits, punctuation) separates words, so a sheet's numbers can be typed
//    too.
// 4. Each word must be on the list ("word", with its position from 1), and
//    there must be exactly 12 ("count").
// The canonical form is the 12 words joined by single spaces.
const isTwoStepCode = (typed) => /^[A-Za-z2-7]{32}$/.test(typed.replace(/[ \t\n\r-]/g, ""));
function readTyped(typed) {
  for (const ch of typed) {
    if (ch.codePointAt(0) > 0x7f) return { refusedAt: "character" };
  }
  if (isTwoStepCode(typed)) return { refusedAt: "two-step code" };
  const tokens = typed
    .toLowerCase()
    .split(/[^a-z-]+/)
    .filter((t) => t.length > 0);
  for (let i = 0; i < tokens.length; i++) {
    if (!wordSet.has(tokens[i])) return { refusedAt: "word", position: i + 1 };
  }
  if (tokens.length !== COUNT) return { refusedAt: "count", count: tokens.length };
  return { canonical: tokens.join(" ") };
}

// HKDF-SHA256 (RFC 5869) by hand, checked against Node's own.
const hmac = (key, data) => crypto.createHmac("sha256", key).update(data).digest();
const extract = (salt, ikm) => hmac(salt.length ? salt : Buffer.alloc(32), ikm);
function expand(prk, info, length) {
  let t = Buffer.alloc(0);
  let out = Buffer.alloc(0);
  for (let i = 1; out.length < length; i++) {
    t = hmac(prk, Buffer.concat([t, info, Buffer.from([i])]));
    out = Buffer.concat([out, t]);
  }
  return out.subarray(0, length);
}
function hkdf(ikm, salt, info, length) {
  const ours = expand(extract(salt, ikm), info, length);
  const node = Buffer.from(crypto.hkdfSync("sha256", ikm, salt, info, length));
  if (!ours.equals(node)) throw new Error("HKDF by hand differs from Node's");
  return ours;
}

const CODE_SALT = utf8("passbundle recovery code v1");
const PROOF_INFO = utf8("proof");
const WRAP_INFO = utf8("wrap");
const TWO_STEP_LABEL = utf8("passbundle two-step recovery code v1");

// Type 2 (AES-256-CBC, then HMAC-SHA256 over the IV and ciphertext), the
// first 32 bytes of the key to encrypt and the last 32 to authenticate, with
// a fixed IV so this file comes out the same every time.
function type2(key, iv, plaintext) {
  const c = crypto.createCipheriv("aes-256-cbc", key.subarray(0, 32), iv);
  const data = Buffer.concat([c.update(plaintext), c.final()]);
  const mac = hmac(key.subarray(32), Buffer.concat([iv, data]));
  return `2.${b64(iv)}|${b64(data)}|${b64(mac)}`;
}
function openType2(text, key) {
  const m = /^2\.([^|]*)\|([^|]*)\|([^|]*)$/.exec(text);
  if (!m) return { error: "form" };
  const [iv, data, mac] = [m[1], m[2], m[3]].map((p) => Buffer.from(p, "base64"));
  if (iv.length !== 16 || mac.length !== 32 || data.length === 0 || data.length % 16 !== 0) return { error: "form" };
  if (!crypto.timingSafeEqual(hmac(key.subarray(32), Buffer.concat([iv, data])), mac)) return { error: "mac" };
  const d = crypto.createDecipheriv("aes-256-cbc", key.subarray(0, 32), iv);
  return { plaintext: Buffer.concat([d.update(data), d.final()]) };
}

// The people: Ben's id and user key are hybrid-wrap-v1.json's; Ana's id is
// that file's too, with a user key of her own here.
const people = {
  ben: { id: "b3e6a9d2-5c8f-4e1b-a4d7-0f2c6e9b3a58", userKey: bytes(0x20, 64), email: "ben@example.test" },
  ana: { id: "4d8f5c2a-6b1e-4f3a-9c7d-2e5b8a1f0c3d", userKey: bytes(0x30, 64), email: "ana@example.test" },
};

// Fixed "random" bytes: SHA-256 of a label and a counter, so anyone can make
// them again; one stream has a value of 62,208 or more put in, to show it
// dropped.
const stream = (label, blocks) =>
  Buffer.concat(Array.from({ length: blocks }, (_, i) => sha256(utf8(`${label} ${i}`))));
const withDrop = Buffer.concat([
  stream("recovery code vectors: Ben's first code", 1).subarray(0, 4),
  Buffer.from([0xf3, 0x00]), // 62,208: the first value dropped
  Buffer.from([0xff, 0xff]), // 65,535: dropped
  stream("recovery code vectors: Ben's first code", 2).subarray(4),
]);
const generations = [
  { name: "Ben's first code, with two values dropped", randomness: withDrop },
  { name: "Ben's code after he uses the first", randomness: stream("recovery code vectors: Ben's second code", 1) },
  { name: "Ana's code", randomness: stream("recovery code vectors: Ana's code", 1) },
].map((g) => {
  const made = wordsFrom(g.randomness);
  return { name: g.name, randomness: hex(g.randomness), takes: made.takes, words: made.words, code: made.words.join(" ") };
});
if (generations[0].takes.filter((t) => !t.accepted).length !== 2) throw new Error("the first code drops two values");
const [benFirst, benSecond, anaCode] = generations.map((g) => g.code);

// What's derived from a code, and what the server keeps.
function fromCode(code, person, iv) {
  const ikm = utf8(code);
  const prk = extract(CODE_SALT, ikm);
  const proof = hkdf(ikm, CODE_SALT, PROOF_INFO, 32);
  const wrapKey = hkdf(ikm, CODE_SALT, WRAP_INFO, 64);
  if (!expand(prk, PROOF_INFO, 32).equals(proof) || !expand(prk, WRAP_INFO, 64).equals(wrapKey)) {
    throw new Error("extract then expand differs");
  }
  const wrap = type2(wrapKey, iv, person.userKey);
  const opened = openType2(wrap, wrapKey);
  if (!opened.plaintext || !opened.plaintext.equals(person.userKey)) throw new Error("the wrap doesn't open");
  return {
    code,
    canonical: code,
    userId: person.id,
    userKey: hex(person.userKey),
    ikm: hex(ikm),
    prk: hex(prk),
    proof: b64(proof),
    proofHash: b64(sha256(proof)),
    wrapKey: hex(wrapKey),
    iv: hex(iv),
    wrap,
  };
}
const codes = [
  { name: "Ben's first code", ...fromCode(benFirst, people.ben, bytes(0xc0, 16)) },
  { name: "Ben's code after he uses the first", ...fromCode(benSecond, people.ben, bytes(0xc1, 16)) },
  { name: "Ana's code", ...fromCode(anaCode, people.ana, bytes(0xc2, 16)) },
];
if (new Set(codes.map((c) => c.proofHash)).size !== codes.length) throw new Error("each code has its own proof");

// Typed forms: what's read back, or where it's refused.
const benWords = benFirst.split(" ");
const typedCases = [
  { name: "as shown", typed: benFirst },
  { name: "in capitals", typed: benFirst.toUpperCase() },
  { name: "with the sheet's numbers", typed: benWords.map((w, i) => `${i + 1}. ${w}`).join("\n") },
  { name: "two spaces, tabs, and line breaks", typed: `  ${benWords.slice(0, 6).join("  ")}\n${benWords.slice(6).join("\t")}\n` },
  { name: "commas between them", typed: benWords.join(", ") },
  { name: "eleven words", typed: benWords.slice(0, 11).join(" ") },
  { name: "thirteen words", typed: `${benFirst} ${benWords[0]}` },
  { name: "a word not on the list (a typo in the fifth)", typed: benWords.map((w, i) => (i === 4 ? `${w}x` : w)).join(" ") },
  { name: "two words run together", typed: `${benWords[0]}${benWords[1]} ${benWords.slice(2).join(" ")}` },
  { name: "an accented letter", typed: benFirst.replace(/e/, "é") },
  { name: "a non-breaking space between two words", typed: benWords.join(" ") },
  { name: "a two-step recovery code instead", typed: "JBSW Y3DP EHPK 3PXP KRSX G2LO MVZX G43U" },
  { name: "a two-step recovery code in lowercase with hyphens", typed: "jbsw-y3dp-ehpk-3pxp-krsx-g2lo-mvzx-g43u" },
  { name: "a two-step recovery code with a non-breaking space", typed: "JBSW\u00a0Y3DP EHPK 3PXP KRSX G2LO MVZX G43U" },
  { name: "31 characters of a two-step code", typed: "JBSW Y3DP EHPK 3PXP KRSX G2LO MVZX G43" },
  { name: "a tab and a carriage return between words", typed: benWords.join("\t").replace("\t", "\r\n") },
  { name: "empty", typed: "" },
  { name: "a word with a hyphen of its own", typed: ["drop-down", ...benWords.slice(1)].join(" ") },
  { name: "a hyphen alone between two words", typed: `${benWords[0]} - ${benWords.slice(1).join(" ")}` },
].map((c) => ({ name: c.name, typed: c.typed, ...readTyped(c.typed) }));
const expectCanonical = (name, canonical) => {
  const c = typedCases.find((x) => x.name === name);
  if (c.canonical !== canonical) throw new Error(`${name}: ${JSON.stringify(c)}`);
};
for (const n of ["as shown", "in capitals", "with the sheet's numbers", "two spaces, tabs, and line breaks", "commas between them", "a tab and a carriage return between words"]) {
  expectCanonical(n, benFirst);
}
const expectRefused = (name, at) => {
  const c = typedCases.find((x) => x.name === name);
  if (c.refusedAt !== at) throw new Error(`${name}: refused at ${c.refusedAt}, not ${at}`);
};
expectRefused("eleven words", "count");
expectRefused("thirteen words", "count");
expectRefused("a word not on the list (a typo in the fifth)", "word");
expectRefused("two words run together", "word");
expectRefused("an accented letter", "character");
expectRefused("a non-breaking space between two words", "character");
expectRefused("a two-step recovery code instead", "two-step code");
expectRefused("a two-step recovery code in lowercase with hyphens", "two-step code");
expectRefused("a two-step recovery code with a non-breaking space", "character");
expectRefused("31 characters of a two-step code", "word");
expectRefused("empty", "count");
expectRefused("a hyphen alone between two words", "word");
if (!typedCases.find((x) => x.name === "a word with a hyphen of its own").canonical) {
  throw new Error("drop-down is on the list");
}

// A wrap opened with the wrong key: the MAC refuses it before anything is
// decrypted.
const wrongKeys = [
  { name: "Ben's first wrap with his second code's key", wrap: codes[0].wrap, wrapKey: codes[1].wrapKey },
  { name: "Ben's first wrap with Ana's code's key", wrap: codes[0].wrap, wrapKey: codes[2].wrapKey },
  { name: "Ben's first wrap with the proof in place of the key", wrap: codes[0].wrap, wrapKey: hex(Buffer.concat([Buffer.from(codes[0].proof, "base64"), Buffer.from(codes[0].proof, "base64")])) },
].map((r) => {
  const opened = openType2(r.wrap, Buffer.from(r.wrapKey, "hex"));
  if (opened.error !== "mac") throw new Error(`${r.name} opened`);
  return { ...r, refusedAt: "mac" };
});

// The forms the server takes: a proof is standard base64 of 32 bytes (it
// keeps only its SHA-256, and compares in constant time); a wrap is a type 2
// string of a 64-byte key (an 80-byte ciphertext).
const forms = {
  proofs: [
    { name: "Ben's", value: codes[0].proof, valid: true },
    { name: "31 bytes", value: b64(Buffer.from(codes[0].proof, "base64").subarray(0, 31)), valid: false },
    { name: "33 bytes", value: b64(Buffer.concat([Buffer.from(codes[0].proof, "base64"), Buffer.from([0])])), valid: false },
    { name: "base64url", value: b64(bytes(0xfb, 32)).replace(/\+/g, "-").replace(/\//g, "_"), valid: false },
    { name: "the words themselves", value: benFirst, valid: false },
    { name: "empty", value: "", valid: false },
  ],
  wraps: [
    { name: "Ben's", value: codes[0].wrap, valid: true },
    { name: "a type 2 string of 32 bytes", value: type2(bytes(0x01, 64), bytes(0xd0, 16), bytes(0x02, 32)), valid: false },
    { name: "a type 2 string of 81 bytes (a 96-byte ciphertext)", value: type2(bytes(0x01, 64), bytes(0xd1, 16), bytes(0x02, 81)), valid: false },
    { name: "a type 4 string", value: "4.AAAA", valid: false },
    { name: "a pq1. wrap", value: "pq1.AAAA", valid: false },
    { name: "empty", value: "", valid: false },
  ],
};
// The server's form checks, as DESIGN.md says them (and as the Go checker
// writes them again): a proof is 32 bytes of standard base64; a wrap is a
// type 2 string whose ciphertext is 80 bytes (a 64-byte key and a block of
// padding, so 49 to 79 bytes of plaintext would pass too; only lengths
// that change the ciphertext's are refused).
const strictB64 = (t) => {
  const b = Buffer.from(t, "base64");
  return b.toString("base64") === t ? b : null;
};
const type2Parts = (t) => {
  const m = /^2\.([^|]*)\|([^|]*)\|([^|]*)$/.exec(t);
  if (!m) return null;
  const [iv, ct, mac] = m.slice(1).map(strictB64);
  return iv && ct && mac && iv.length === 16 && mac.length === 32 && ct.length > 0 && ct.length % 16 === 0 ? { iv, ct, mac } : null;
};
for (const f of forms.proofs) {
  const b = strictB64(f.value);
  if ((!!b && b.length === 32) !== f.valid) throw new Error(`proof form ${f.name}`);
}
for (const f of forms.wraps) {
  const parts = type2Parts(f.value);
  if ((!!parts && parts.ct.length === 80) !== f.valid) throw new Error(`wrap form ${f.name}`);
}

// The user key's signing key (DESIGN.md, "The user key's signing key"): d is
// the 56 bytes of HKDF-SHA256(the user key, salt "passbundle user key
// signing key v1", info the account's id), read big-endian, modulo (n - 1),
// plus 1, on P-384 (FIPS 186-5, A.2.1: 64 more bits than n, so the bias is
// negligible). The device sends its public key (uncompressed, 97 bytes) at
// the account's first unlock, at a key change, and whenever its own differs
// from the server's, with a signature over a server challenge by that key
// ("register"); the server keeps only the public key. To show it
// holds the user key, a device signs a fresh 32-byte challenge: ECDSA P-384
// with SHA-384 over "passbundle user key proof v1", the purpose, and the
// account's id, each followed by a zero byte, then the challenge and the
// SHA-256 of what the request changes ("The values' hash"); the signature
// is r then s, 48 bytes each. These signatures use RFC 6979's nonces so this
// file comes out the same every time; a device may use random ones, and the
// server only verifies.
const P384_N = BigInt("0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973");
const toBig = (b) => BigInt(`0x${hex(b)}`);
const toBytes = (x, len) => Buffer.from(x.toString(16).padStart(len * 2, "0"), "hex");
const modN = (x, m) => ((x % m) + m) % m;
function invMod(x, m) {
  let [r0, r1, s0, s1] = [modN(x, m), m, 1n, 0n];
  while (r1 !== 0n) {
    const q = r0 / r1;
    [r0, r1] = [r1, r0 - q * r1];
    [s0, s1] = [s1, s0 - q * s1];
  }
  return modN(s0, m);
}
const p384Public = (d) => {
  const e = crypto.createECDH("secp384r1");
  e.setPrivateKey(toBytes(d, 48));
  return e.getPublicKey(null, "uncompressed");
};
function signP384(d, message) {
  const h = crypto.createHash("sha384").update(message).digest();
  const hm = (key, ...parts) => crypto.createHmac("sha384", key).update(Buffer.concat(parts)).digest();
  const x = toBytes(d, 48);
  const h1 = toBytes(modN(toBig(h), P384_N), 48);
  let v = Buffer.alloc(48, 1);
  let key = Buffer.alloc(48, 0);
  key = hm(key, v, Buffer.from([0]), x, h1);
  v = hm(key, v);
  key = hm(key, v, Buffer.from([1]), x, h1);
  v = hm(key, v);
  let k;
  for (;;) {
    v = hm(key, v);
    k = toBig(v);
    if (k >= 1n && k < P384_N) break;
    key = hm(key, v, Buffer.from([0]));
    v = hm(key, v);
  }
  const r = modN(toBig(p384Public(k).subarray(1, 49)), P384_N);
  const sv = modN(invMod(k, P384_N) * (toBig(h) + r * d), P384_N);
  return Buffer.concat([toBytes(r, 48), toBytes(sv, 48)]);
}
const jwkOf = (crv, pub, len) => crypto.createPublicKey({ key: { kty: "EC", crv, x: pub.subarray(1, 1 + len).toString("base64url"), y: pub.subarray(1 + len).toString("base64url") }, format: "jwk" });
const verifies = (hash, crv, len, pub, message, sig) => crypto.verify(hash, message, { key: jwkOf(crv, pub, len), dsaEncoding: "ieee-p1363" }, sig);
const SIGNING_SALT = utf8("passbundle user key signing key v1");
const PROOF_LABEL = utf8("passbundle user key proof v1");
const signingKeyOf = (userKey, userId) => {
  const okm = hkdf(userKey, SIGNING_SALT, utf8(userId), 56);
  const d = modN(toBig(okm), P384_N - 1n) + 1n;
  return { okm, d, publicKey: p384Public(d) };
};
// The values' hash: SHA-256 of a label, then each of these as sent, each
// followed by a zero byte, empty where the request sends none: the
// request's id (empty for a reset from a device that still unlocks), the
// new master password's hash, the user key under the new master key, the
// KDF settings as "type:iterations:memory:parallelism" (memory and
// parallelism empty for PBKDF2), the new recovery code's proof hash and
// wrap, and for a helper's request the new halves: the helper's half's
// wrap, the server's half, the approval key, and the key wrap. For
// "register", it's the SHA-256 of the new public key instead.
const VALUES_LABEL = utf8("passbundle new master password v1");
const VALUE_FIELDS = ["requestId", "masterPasswordHash", "key", "kdf", "recoveryCodeProofHash", "recoveryCodeWrap", "helperHalfWrap", "serverHalf", "approvalKey", "keyWrap"];
const withFields = (v) => Object.fromEntries(VALUE_FIELDS.map((f) => [f, v[f] ?? ""]));
const valuesHash = (v) => sha256(Buffer.concat([VALUES_LABEL, Buffer.from([0]), ...VALUE_FIELDS.flatMap((f) => [utf8(v[f]), Buffer.from([0])])]));
const proofMessage = (purpose, userId, challenge, hash) =>
  Buffer.concat([PROOF_LABEL, Buffer.from([0]), utf8(purpose), Buffer.from([0]), utf8(userId), Buffer.from([0]), challenge, hash]);
const signingKeys = [
  { name: "Ben's", person: people.ben },
  { name: "Ana's", person: people.ana },
].map((v) => {
  const k = signingKeyOf(v.person.userKey, v.person.id);
  return { name: v.name, userId: v.person.id, userKey: hex(v.person.userKey), okm: hex(k.okm), d: hex(toBytes(k.d, 48)), publicKey: b64(k.publicKey) };
});
const benKey = signingKeyOf(people.ben.userKey, people.ben.id);
const requestId = "9c2f5b8e-1a4d-4e7c-8ab3-6d9a2c5f8eb4";
const newValues = withFields({
  requestId,
  masterPasswordHash: b64(bytes(0x70, 32)),
  key: type2(bytes(0x71, 64), bytes(0xd8, 16), bytes(0x20, 64)),
  kdf: "1:6:64:4",
  recoveryCodeProofHash: codes[1].proofHash,
  recoveryCodeWrap: codes[1].wrap,
});
const benValuesHash = valuesHash(newValues);
const resetValues = withFields({ ...newValues, requestId: "", recoveryCodeProofHash: "", recoveryCodeWrap: "" });
const resetValuesHash = valuesHash(resetValues);
const helperValues = withFields({
  ...newValues,
  requestId: "ad306c9f-2b5e-4f8a-9c1d-7e4b0a3f6c29",
  recoveryCodeProofHash: "",
  recoveryCodeWrap: "",
  helperHalfWrap: "pq1." + b64(bytes(0x73, 48)),
  serverHalf: b64(bytes(0x74, 64)),
  approvalKey: b64(bytes(0x75, 32)),
  keyWrap: type2(bytes(0x76, 64), bytes(0xd9, 16), bytes(0x20, 64)),
});
const helperValuesHash = valuesHash(helperValues);
const registerHash = sha256(benKey.publicKey);
const challengeSpecs = [
  { name: "registering the key at first unlock", purpose: "register", challenge: bytes(0x21, 32), hash: registerHash, values: null },
  { name: "finishing a recovery", purpose: "finish", challenge: bytes(0x01, 32), hash: benValuesHash, values: newValues },
  { name: "finishing a helper's request, with new halves", purpose: "finish", challenge: bytes(0x03, 32), hash: helperValuesHash, values: helperValues },
  { name: "a new master password without the old one", purpose: "without-current", challenge: bytes(0x41, 32), hash: resetValuesHash, values: resetValues },
];
const challenges = challengeSpecs.map((c) => {
  const message = proofMessage(c.purpose, people.ben.id, c.challenge, c.hash);
  const signature = signP384(benKey.d, message);
  if (!verifies("sha384", "P-384", 48, benKey.publicKey, message, signature)) throw new Error(`${c.name}: Node doesn't verify it`);
  return { name: c.name, signingKey: "Ben's", userId: people.ben.id, purpose: c.purpose, challenge: b64(c.challenge), values: c.values, hash: hex(c.hash), message: hex(message), signature: b64(signature) };
});
const anaKey = signingKeyOf(people.ana.userKey, people.ana.id);
const flipped = (() => {
  const b = Buffer.from(challenges[1].signature, "base64");
  b[95] ^= 0x01;
  return b64(b);
})();
const registerOverAnother = b64(signP384(benKey.d, proofMessage("register", people.ben.id, bytes(0x21, 32), sha256(signingKeyOf(people.ana.userKey, people.ana.id).publicKey))));
const finishFor = (d) => b64(signP384(d, proofMessage("finish", people.ben.id, bytes(0x01, 32), benValuesHash)));
const otherValuesHash = valuesHash({ ...newValues, masterPasswordHash: b64(bytes(0x72, 32)) });
const otherCodeHash = valuesHash({ ...newValues, recoveryCodeWrap: codes[2].wrap });
const signatureRefusals = [
  { name: "the finish signature replayed for a new challenge", signature: challenges[1].signature, purpose: "finish", challenge: b64(bytes(0x02, 32)), hash: hex(benValuesHash) },
  { name: "the finish signature used for the other purpose", signature: challenges[1].signature, purpose: "without-current", challenge: challenges[1].challenge, hash: hex(benValuesHash) },
  { name: "the finish signature over other new values (another master password hash)", signature: challenges[1].signature, purpose: "finish", challenge: challenges[1].challenge, hash: hex(otherValuesHash) },
  { name: "the finish signature over another new recovery code's wrap", signature: challenges[1].signature, purpose: "finish", challenge: challenges[1].challenge, hash: hex(otherCodeHash) },
  { name: "a register signature over another key's hash", signature: registerOverAnother, purpose: "register", challenge: challenges[0].challenge, hash: hex(registerHash) },
  { name: "signed with Ana's key", signature: finishFor(anaKey.d), purpose: "finish", challenge: challenges[1].challenge, hash: hex(benValuesHash) },
  { name: "signed with Ben's user key under Ana's id", signature: finishFor(signingKeyOf(people.ben.userKey, people.ana.id).d), purpose: "finish", challenge: challenges[1].challenge, hash: hex(benValuesHash) },
  { name: "signed with a user key the device made up", signature: finishFor(signingKeyOf(bytes(0x99, 64), people.ben.id).d), purpose: "finish", challenge: challenges[1].challenge, hash: hex(benValuesHash) },
  { name: "one bit of s changed", signature: flipped, purpose: "finish", challenge: challenges[1].challenge, hash: hex(benValuesHash) },
].map((r) => {
  if (verifies("sha384", "P-384", 48, benKey.publicKey, proofMessage(r.purpose, people.ben.id, Buffer.from(r.challenge, "base64"), H(r.hash)), Buffer.from(r.signature, "base64"))) {
    throw new Error(`${r.name} verifies`);
  }
  return { ...r, signingKey: "Ben's", userId: people.ben.id };
});
// The forms of a public key the server takes: uncompressed, on the curve.
const offCurve = (pub) => {
  const b = Buffer.from(pub);
  b[b.length - 1] ^= 0x01;
  return b;
};
const keyForms = (pub, len) => [
  { name: "the key", value: b64(pub), valid: true },
  { name: "a byte short", value: b64(pub.subarray(0, pub.length - 1)), valid: false },
  { name: "compressed", value: b64(Buffer.concat([Buffer.from([2 + (pub[pub.length - 1] & 1)]), pub.subarray(1, 1 + len)])), valid: false },
  { name: "off the curve", value: b64(offCurve(pub)), valid: false },
  { name: "the point at infinity", value: b64(Buffer.from([0])), valid: false },
  { name: "all zeros after 0x04", value: b64(Buffer.concat([Buffer.from([4]), Buffer.alloc(2 * len)])), valid: false },
  { name: "base64url", value: pub.toString("base64url"), valid: pub.toString("base64url") === b64(pub) },
];

// A reset at once from a device's biometrics: the device signs the server's
// challenge with a key made only for this, which its biometrics guard for
// every use (Android Keystore with strong biometrics and no device
// credential, the Secure Enclave with the current biometric set); ECDSA
// P-256 with SHA-256 over "passbundle biometric reset v1", the account's id,
// and the device's identifier, each followed by a zero byte, then the
// challenge and the values' hash; the signature is r then s, 32 bytes each.
// The public key (uncompressed, 65 bytes) is registered with the master
// password. Windows Hello isn't used for this: its key also takes the
// Windows PIN (DESIGN.md, "A device that still unlocks").
const BIOMETRIC_LABEL = utf8("passbundle biometric reset v1");
const deviceId = "7c1e4a9d-2b5f-4e8a-9c3d-6f0b2e5a8d14";
const biometricPrivate = bytes(0x07, 32);
const bp = publicKeyP256(biometricPrivate);
const biometricPublic = Buffer.concat([Buffer.from([4]), bp.x, bp.y]);
const biometricMessage = (userId, device, challenge, hash) =>
  Buffer.concat([BIOMETRIC_LABEL, Buffer.from([0]), utf8(userId), Buffer.from([0]), utf8(device), Buffer.from([0]), challenge, hash]);
const biometricSign = (message) => {
  const sig = signP256(biometricPrivate, message);
  return Buffer.concat([sig.r, sig.s]);
};
const biometricChallenge = bytes(0x61, 32);
const biometricSignature = biometricSign(biometricMessage(people.ben.id, deviceId, biometricChallenge, resetValuesHash));
if (!verifies("sha256", "P-256", 32, biometricPublic, biometricMessage(people.ben.id, deviceId, biometricChallenge, resetValuesHash), biometricSignature)) throw new Error("the biometric signature");
const biometricRefusals = [
  { name: "for another challenge", userId: people.ben.id, deviceId, challenge: b64(bytes(0x62, 32)), hash: hex(resetValuesHash), signature: b64(biometricSignature) },
  { name: "from another device", userId: people.ben.id, deviceId: "8d2f5b0e-3c6a-4f9b-8d4e-7a1c3f6b9e25", challenge: b64(biometricChallenge), hash: hex(resetValuesHash), signature: b64(biometricSignature) },
  { name: "for another account", userId: people.ana.id, deviceId, challenge: b64(biometricChallenge), hash: hex(resetValuesHash), signature: b64(biometricSignature) },
  { name: "over other new values", userId: people.ben.id, deviceId, challenge: b64(biometricChallenge), hash: hex(valuesHash({ ...resetValues, masterPasswordHash: b64(bytes(0x72, 32)) })), signature: b64(biometricSignature) },
  { name: "the user key's proof signature in its place", userId: people.ben.id, deviceId, challenge: b64(biometricChallenge), hash: hex(resetValuesHash), signature: b64(Buffer.from(challenges[3].signature, "base64").subarray(0, 64)) },
].map((r) => {
  if (verifies("sha256", "P-256", 32, biometricPublic, biometricMessage(r.userId, r.deviceId, Buffer.from(r.challenge, "base64"), H(r.hash)), Buffer.from(r.signature, "base64"))) throw new Error(`${r.name} verifies`);
  return r;
});
const biometric = {
  privateKey: hex(biometricPrivate),
  publicKey: b64(biometricPublic),
  userId: people.ben.id,
  deviceId,
  challenge: b64(biometricChallenge),
  values: resetValues,
  hash: hex(resetValuesHash),
  message: hex(biometricMessage(people.ben.id, deviceId, biometricChallenge, resetValuesHash)),
  signature: b64(biometricSignature),
  refusals: biometricRefusals,
};
const publicKeyForms = { signingKeys: keyForms(benKey.publicKey, 48), biometricKeys: keyForms(biometricPublic, 32) };
for (const f of publicKeyForms.signingKeys) {
  let ok = false;
  try {
    const b = Buffer.from(f.value, "base64");
    ok = b.length === 97 && b[0] === 4 && b.toString("base64") === f.value && !!jwkOf("P-384", b, 48);
  } catch {
    ok = false;
  }
  if (ok !== f.valid) throw new Error(`signing key form ${f.name}`);
}
for (const f of publicKeyForms.biometricKeys) {
  let ok = false;
  try {
    const b = Buffer.from(f.value, "base64");
    ok = b.length === 65 && b[0] === 4 && b.toString("base64") === f.value && !!jwkOf("P-256", b, 32);
  } catch {
    ok = false;
  }
  if (ok !== f.valid) throw new Error(`biometric key form ${f.name}`);
}

// The two-step recovery code (upstream's: 20 random bytes in RFC 4648 base32,
// 32 characters), now kept as "h1." and the base64 of SHA-256 of a label, a
// zero byte, and the code in its canonical form: every space (U+0020), tab
// (U+0009), line feed (U+000A), carriage return (U+000D), and hyphen taken
// out, letters lowercased; anything else that isn't 32 characters of a to z
// and 2 to 7 then is refused before it's sent ("form").
const twoStepCanonical = (typed) => typed.replace(/[ \t\n\r-]/g, "").toLowerCase();
const twoStepForm = (canonical) => /^[a-z2-7]{32}$/.test(canonical);
const twoStepHash = (canonical) => `h1.${b64(sha256(Buffer.concat([TWO_STEP_LABEL, Buffer.from([0]), utf8(canonical)])))}`;
const twoStepCode = "JBSWY3DPEHPK3PXPKRSXG2LOMVZXG43U";
const twoStep = [
  { name: "as the server shows it", typed: twoStepCode },
  { name: "in fours with spaces", typed: twoStepCode.replace(/(.{4})(?!$)/g, "$1 ") },
  { name: "lowercase with hyphens", typed: twoStepCode.toLowerCase().replace(/(.{4})(?!$)/g, "$1-") },
  { name: "with a line break", typed: `${twoStepCode.slice(0, 16)}\n${twoStepCode.slice(16)}` },
].map((t) => {
  const canonical = twoStepCanonical(t.typed);
  if (!twoStepForm(canonical)) throw new Error(`${t.name}: not a two-step code`);
  return { ...t, canonical, stored: twoStepHash(canonical) };
});
if (new Set(twoStep.map((t) => t.stored)).size !== 1) throw new Error("every typed form of one code is one hash");
const twoStepOther = { name: "another code", typed: "MFRGGZDFMZTWQ2LKNNWG23TPOBYXE43U", stored: twoStepHash(twoStepCanonical("MFRGGZDFMZTWQ2LKNNWG23TPOBYXE43U")) };
if (twoStepOther.stored === twoStep[0].stored) throw new Error("two codes, one hash");
const twoStepRefused = [
  { name: "a non-breaking space in it", typed: twoStepCode.slice(0, 16) + "\u00a0" + twoStepCode.slice(16) },
  { name: "31 characters", typed: twoStepCode.slice(0, 31) },
  { name: "a 1 (not base32)", typed: `1${twoStepCode.slice(1)}` },
  { name: "a form feed between the halves", typed: `${twoStepCode.slice(0, 16)}\f${twoStepCode.slice(16)}` },
].map((t) => {
  if (twoStepForm(twoStepCanonical(t.typed))) throw new Error(`${t.name} passes`);
  return { ...t, refusedAt: "form" };
});

const out = {
  description:
    "The account recovery code, version 1 (DESIGN.md, Getting back into a personal account): 12 words of EFF's long list from random bytes, typed forms read back or refused, HKDF-SHA256 of the words to a proof (kept by the server as its SHA-256) and a 64-byte key that wraps the user key as a type 2 string; the user key's signing key with signed challenges and signatures to refuse; a biometric reset's signature; and the two-step recovery code kept as a hash. Made by make-recovery-code-v1.mjs.",
  version: 1,
  wordList: { name: "EFF's long list", words: 7776, perCode: COUNT, limit: LIMIT },
  derivation: {
    salt: CODE_SALT.toString("utf8"),
    proofInfo: PROOF_INFO.toString("utf8"),
    proofBytes: 32,
    wrapInfo: WRAP_INFO.toString("utf8"),
    wrapKeyBytes: 64,
    signingSalt: SIGNING_SALT.toString("utf8"),
    proofLabel: PROOF_LABEL.toString("utf8"),
    valuesLabel: VALUES_LABEL.toString("utf8"),
    biometricLabel: BIOMETRIC_LABEL.toString("utf8"),
    twoStepLabel: TWO_STEP_LABEL.toString("utf8"),
  },
  generation: generations,
  typed: typedCases,
  codes,
  wrongKeys,
  forms,
  signingKeys,
  challenges,
  signatureRefusals,
  biometric,
  publicKeyForms,
  twoStep: { codes: twoStep, other: twoStepOther, refused: twoStepRefused },
};
process.stdout.write(`${JSON.stringify(out, null, 2)}\n`);
