// Makes docs/vectors/recovery-code-v1.json:
//
//   node docs/vectors/make-recovery-code-v1.mjs <eff-large.txt> > docs/vectors/recovery-code-v1.json
//
// The account recovery code (DESIGN.md, "Getting back into a personal
// account", "The recovery code"): 12 words of EFF's long list, made from the
// OS's random bytes, typed back in a forgiving form; HKDF-SHA256 of the words
// gives a proof the server keeps only as its SHA-256 and a 64-byte key that
// wraps the user key as a type 2 string the server keeps and can't open.
// Also the user key proof (a hash the server keeps so a device can show it
// holds the account's user key without sending it), and the two-step
// recovery code kept as a hash.
//
// Plain Node only, independently of the core and the web clients, so both
// are checked against it, and Go's standard library (check-recovery/)
// checks it again. The word list is EFF's long list, one word per line, as
// passbundle-apps keeps it (core/src/words/eff-large.txt). Every key, id,
// and code here is made up for these vectors and protects nothing.
import crypto from "node:crypto";
import fs from "node:fs";

const [wordListPath] = process.argv.slice(2);
if (!wordListPath) {
  console.error("make-recovery-code-v1.mjs <eff-large.txt>");
  process.exit(2);
}
const words = fs.readFileSync(wordListPath, "utf8").trim().split("\n");
if (words.length !== 7776) throw new Error(`EFF's long list has 7,776 words, not ${words.length}`);
const wordSet = new Set(words);

const hex = (b) => Buffer.from(b).toString("hex");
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

// What a person typed, read back: anything outside ASCII is refused
// ("character"); ASCII letters are lowercased; every run of ASCII
// characters that aren't letters or "-" separates words (spaces, line
// breaks, digits, punctuation, so a sheet's numbers can be typed too); then
// each word must be on the list ("word", with its position from 1), and
// there must be exactly 12 ("count"). The canonical form is the 12 words
// joined by single spaces.
function readTyped(typed) {
  for (const ch of typed) {
    if (ch.codePointAt(0) > 0x7f) return { refusedAt: "character" };
  }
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
const USER_KEY_PROOF_SALT = utf8("passbundle user key proof v1");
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
  { name: "empty", typed: "" },
  { name: "a word with a hyphen of its own", typed: ["drop-down", ...benWords.slice(1)].join(" ") },
  { name: "a hyphen alone between two words", typed: `${benWords[0]} - ${benWords.slice(1).join(" ")}` },
].map((c) => ({ name: c.name, typed: c.typed, ...readTyped(c.typed) }));
const expectCanonical = (name, canonical) => {
  const c = typedCases.find((x) => x.name === name);
  if (c.canonical !== canonical) throw new Error(`${name}: ${JSON.stringify(c)}`);
};
for (const n of ["as shown", "in capitals", "with the sheet's numbers", "two spaces, tabs, and line breaks", "commas between them"]) {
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
expectRefused("a two-step recovery code instead", "word");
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
    { name: "a type 2 string of 65 bytes", value: type2(bytes(0x01, 64), bytes(0xd1, 16), bytes(0x02, 65)), valid: false },
    { name: "a type 4 string", value: "4.AAAA", valid: false },
    { name: "a pq1. wrap", value: "pq1.AAAA", valid: false },
    { name: "empty", value: "", valid: false },
  ],
};

// The user key proof: HKDF-SHA256 of the user key, the salt naming it and
// the account's id as info, 32 bytes. Sent to show a device holds the user
// key; the server keeps its SHA-256.
const userKeyProofs = [people.ben, people.ana].map((p) => {
  const proof = hkdf(p.userKey, USER_KEY_PROOF_SALT, utf8(p.id), 32);
  return { name: p === people.ben ? "Ben's" : "Ana's", userId: p.id, userKey: hex(p.userKey), proof: b64(proof), proofHash: b64(sha256(proof)) };
});
const benProofOtherId = hkdf(people.ben.userKey, USER_KEY_PROOF_SALT, utf8(people.ana.id), 32);
const userKeyProofRefusals = [
  { name: "Ben's user key under Ana's id", proof: b64(benProofOtherId), against: "Ben's" },
  { name: "Ben's user key under his id in capitals", proof: b64(hkdf(people.ben.userKey, USER_KEY_PROOF_SALT, utf8(people.ben.id.toUpperCase()), 32)), against: "Ben's" },
  { name: "Ana's proof", proof: userKeyProofs[1].proof, against: "Ben's" },
  { name: "Ben's recovery code proof", proof: codes[0].proof, against: "Ben's" },
];
for (const r of userKeyProofRefusals) {
  const target = userKeyProofs.find((p) => p.name === r.against);
  if (b64(sha256(Buffer.from(r.proof, "base64"))) === target.proofHash) throw new Error(`${r.name} matched`);
}

// The two-step recovery code (upstream's: 20 random bytes in RFC 4648 base32,
// 32 characters), now kept as "h1." and the base64 of SHA-256 of a label, a
// zero byte, and the code in its canonical form: spaces and hyphens taken
// out, letters lowercased.
const twoStepCanonical = (typed) => typed.replace(/[\s-]+/g, "").toLowerCase();
const twoStepHash = (canonical) => `h1.${b64(sha256(Buffer.concat([TWO_STEP_LABEL, Buffer.from([0]), utf8(canonical)])))}`;
const twoStepCode = "JBSWY3DPEHPK3PXPKRSXG2LOMVZXG43U";
const twoStep = [
  { name: "as the server shows it", typed: twoStepCode },
  { name: "in fours with spaces", typed: twoStepCode.replace(/(.{4})(?!$)/g, "$1 ") },
  { name: "lowercase with hyphens", typed: twoStepCode.toLowerCase().replace(/(.{4})(?!$)/g, "$1-") },
  { name: "with a line break", typed: `${twoStepCode.slice(0, 16)}\n${twoStepCode.slice(16)}` },
].map((t) => {
  const canonical = twoStepCanonical(t.typed);
  return { ...t, canonical, stored: twoStepHash(canonical) };
});
if (new Set(twoStep.map((t) => t.stored)).size !== 1) throw new Error("every typed form of one code is one hash");
const twoStepOther = { name: "another code", typed: "MFRGGZDFMZTWQ2LKNNWG23TPOBYXE43U", stored: twoStepHash(twoStepCanonical("MFRGGZDFMZTWQ2LKNNWG23TPOBYXE43U")) };
if (twoStepOther.stored === twoStep[0].stored) throw new Error("two codes, one hash");

const out = {
  description:
    "The account recovery code, version 1 (DESIGN.md, Getting back into a personal account): 12 words of EFF's long list from random bytes, typed forms read back or refused, HKDF-SHA256 of the words to a proof (kept by the server as its SHA-256) and a 64-byte key that wraps the user key as a type 2 string; the user key proof; and the two-step recovery code kept as a hash. Made by make-recovery-code-v1.mjs.",
  version: 1,
  wordList: { name: "EFF's long list", words: 7776, perCode: COUNT, limit: LIMIT },
  derivation: {
    salt: CODE_SALT.toString("utf8"),
    proofInfo: PROOF_INFO.toString("utf8"),
    proofBytes: 32,
    wrapInfo: WRAP_INFO.toString("utf8"),
    wrapKeyBytes: 64,
    userKeyProofSalt: USER_KEY_PROOF_SALT.toString("utf8"),
    twoStepLabel: TWO_STEP_LABEL.toString("utf8"),
  },
  generation: generations,
  typed: typedCases,
  codes,
  wrongKeys,
  forms,
  userKeyProofs,
  userKeyProofRefusals,
  twoStep: { codes: twoStep, other: twoStepOther },
};
process.stdout.write(`${JSON.stringify(out, null, 2)}\n`);
