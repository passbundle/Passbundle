// Makes docs/vectors/legacy-contacts-v1.json:
//
//   node docs/vectors/make-legacy-contacts-v1.mjs <eff-large.txt> > docs/vectors/legacy-contacts-v1.json
//
// Legacy contacts on the hybrid wrap (DESIGN.md, "Quantum-safe encryption",
// "Piece 5: legacy contacts"): the grantor's user key wrapped to the
// contact's account hybrid key with purpose 3 ("legacy contact"), bound to
// the emergency access entry's id, the grantor's user id, and the contact's
// user id; and the same after the grantor's key change, his new user key
// wrapped again to the same contact. Plain Node only, as
// make-hybrid-wrap-v1.mjs, whose suite, keys, and opening rules this file
// uses: Ben is the grantor, Cleo his contact, Dev someone else.
//
// Node can't encapsulate from fixed randomness, so each KEM part is one this
// script checks with Node first (it decapsulates and must get the shared
// secret): the wrap at confirm takes B.3 vector 4's, as hybrid-wrap-v1.json's
// legacy contact wrap does, and comes out the same; the wrap after the key
// change takes legacy-contacts-kem-v1.json's, a second encapsulation to the
// same key (made once from the fixed randomness it names; Go makes it again
// from that randomness in check-hybrid).
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const [wordListPath] = process.argv.slice(2);
if (!wordListPath) {
  console.error("make-legacy-contacts-v1.mjs <eff-large.txt>");
  process.exit(2);
}
const here = path.dirname(fileURLToPath(import.meta.url));
const words = fs.readFileSync(wordListPath, "utf8").trim().split("\n");
if (words.length !== 7776) throw new Error(`EFF's long list has 7,776 words, not ${words.length}`);
const readJson = (name) => JSON.parse(fs.readFileSync(path.join(here, name), "utf8"));

const hex = (b) => Buffer.from(b).toString("hex");
const b64 = (b) => Buffer.from(b).toString("base64");
const H = (s) => Buffer.from(s, "hex");
const sha256 = (b) => crypto.createHash("sha256").update(b).digest();
const bytes = (start, length) => Buffer.from(Array.from({ length }, (_, i) => (start + i) & 0xff));
const u16 = (n) => Buffer.from([n >> 8, n & 0xff]);

// The suite, as hybrid-wrap-v1.json has it.
const FORMAT = 1;
const KEM = 0x0051;
const KDF = 0x0002;
const AEAD = 0x0002;
const WRAP_LEN = 1785;
const LEGACY_CONTACT = 3;
const PURPOSES = { 1: "organization key", 2: "account recovery", 3: "legacy contact", 4: "sign-in approval" };

const wrapVectors = readJson("hybrid-wrap-v1.json");
const suite = wrapVectors.suite;
if (suite.format !== FORMAT || suite.kem !== KEM || suite.kdf !== KDF || suite.aead !== AEAD || suite.wrapBytes !== WRAP_LEN) {
  throw new Error("hybrid-wrap-v1.json's suite isn't this one");
}
const keyNamed = (name) => {
  const k = wrapVectors.keys.find((x) => x.name === name);
  if (!k) throw new Error(`hybrid-wrap-v1.json has no key ${name}`);
  return k;
};
const wrapNamed = (name) => {
  const w = wrapVectors.wraps.find((x) => x.name === name);
  if (!w) throw new Error(`hybrid-wrap-v1.json has no wrap ${name}`);
  return w;
};

// MLKEM1024-P384 in Node, as make-hybrid-wrap-v1.mjs: a seed's key, and
// decapsulation, to check each KEM part before it's used.
function expandSeed(seed) {
  const full = crypto.createHash("shake256", { outputLength: 112 }).update(seed).digest();
  const pq = crypto.createPrivateKey({ key: full.subarray(0, 64), format: "raw-seed", asymmetricKeyType: "ml-kem-1024" });
  const ecdh = crypto.createECDH("secp384r1");
  ecdh.setPrivateKey(full.subarray(64));
  const ekT = ecdh.getPublicKey(null, "uncompressed");
  return { pq, ecdh, ekT, kemPublicKey: Buffer.concat([crypto.createPublicKey(pq).export({ format: "raw-public" }), ekT]) };
}
function decapsulate(seed, enc) {
  const { pq, ecdh, ekT } = expandSeed(seed);
  const ctT = enc.subarray(1568);
  const ssPQ = crypto.decapsulate(pq, enc.subarray(0, 1568));
  const ssT = ecdh.computeSecret(ctT);
  return crypto.createHash("sha3-256").update(Buffer.concat([ssPQ, ssT, ctT, ekT, Buffer.from("MLKEM1024-P384")])).digest();
}

// HPKE's key schedule (RFC 9180, 5.1), base mode, for this suite.
const SUITE_ID = Buffer.concat([Buffer.from("HPKE"), u16(KEM), u16(KDF), u16(AEAD)]);
const hmac384 = (key, data) => crypto.createHmac("sha384", key).update(data).digest();
const extract = (salt, ikm) => hmac384(salt.length ? salt : Buffer.alloc(48), ikm);
const expand = (prk, info, len) => {
  let t = Buffer.alloc(0);
  let out = Buffer.alloc(0);
  for (let i = 1; out.length < len; i++) {
    t = hmac384(prk, Buffer.concat([t, info, Buffer.from([i])]));
    out = Buffer.concat([out, t]);
  }
  return out.subarray(0, len);
};
const labeledExtract = (salt, label, ikm) =>
  extract(salt, Buffer.concat([Buffer.from("HPKE-v1"), SUITE_ID, Buffer.from(label), ikm]));
const labeledExpand = (prk, label, info, len) =>
  expand(prk, Buffer.concat([u16(len), Buffer.from("HPKE-v1"), SUITE_ID, Buffer.from(label), info]), len);
function keySchedule(sharedSecret, info) {
  const context = Buffer.concat([
    Buffer.from([0]),
    labeledExtract(Buffer.alloc(0), "psk_id_hash", Buffer.alloc(0)),
    labeledExtract(Buffer.alloc(0), "info_hash", info),
  ]);
  const secret = labeledExtract(sharedSecret, "secret", Buffer.alloc(0));
  return { key: labeledExpand(secret, "key", context, 32), baseNonce: labeledExpand(secret, "base_nonce", context, 12) };
}
function aesGcm(key, nonce, aad, plaintext) {
  const c = crypto.createCipheriv("aes-256-gcm", key, nonce);
  c.setAAD(aad);
  return Buffer.concat([c.update(plaintext), c.final(), c.getAuthTag()]);
}

// Upstream's fingerprint phrase over the 1,668-byte key, 8 words (DESIGN.md,
// Q8), as make-hybrid-wrap-v1.mjs: what the grantor reads before confirming
// a contact, and again for each contact at a key change.
function phrase(material, key) {
  const prk = sha256(key);
  const expanded = crypto.createHmac("sha256", prk).update(Buffer.concat([Buffer.from(material, "utf8"), Buffer.from([1])])).digest();
  let n = BigInt(`0x${hex(expanded)}`);
  const out = [];
  for (let i = 0; i < 8; i++) {
    out.push(words[Number(n % 7776n)]);
    n /= 7776n;
  }
  return out;
}

// Who: Ben names Cleo his legacy contact; Dev and Ana are other people.
const ben = keyNamed("ben");
const cleo = keyNamed("cleo");
const dev = keyNamed("dev");
const ana = keyNamed("ana");
const legacyWrap = wrapNamed("Ben's user key for Cleo, his legacy contact");
const emergencyAccessId = legacyWrap.context[0];
if (legacyWrap.context[1] !== ben.id || legacyWrap.context[2] !== cleo.id || legacyWrap.purpose !== LEGACY_CONTACT) {
  throw new Error("hybrid-wrap-v1.json's legacy contact wrap isn't Ben's for Cleo");
}
const otherEmergencyAccessId = "5e8b1d4a-7c0f-4e3b-96d9-2a5c8f1b4e7d";
const userKeys = { before: H(legacyWrap.key), after: bytes(0xc8, 64) };
if (!userKeys.before.equals(bytes(0x20, 64))) throw new Error("Ben's user key isn't the one hybrid-wrap-v1.json uses");

const cleoPublic = Buffer.from(cleo.publicKey, "base64");
if (!expandSeed(H(cleo.seed)).kemPublicKey.equals(cleoPublic.subarray(3))) throw new Error("Cleo's key isn't her seed's");
const cleoPhrase = phrase(cleo.id, cleoPublic);
if (cleoPhrase.join(" ") !== cleo.phrase.join(" ")) throw new Error("Cleo's phrase isn't hybrid-wrap-v1.json's");

// The KEM parts, each checked with Node.
const b3 = readJson("official/concrete-hybrid-kems-04-b3.json").vectors;
const confirmPart = {
  from: "draft-irtf-cfrg-concrete-hybrid-kems-04 B.3, vector 4",
  randomness: b3[3].randomness,
  enc: b3[3].ciphertext,
  sharedSecret: b3[3].shared_secret,
};
const kemInput = readJson("legacy-contacts-kem-v1.json");
if (kemInput.recipient !== "cleo" || kemInput.recipientKeyFrom !== cleo.from || cleo.from !== confirmPart.from) {
  throw new Error("legacy-contacts-kem-v1.json isn't an encapsulation to Cleo's key");
}
if (kemInput.randomness !== hex(bytes(0xd0, 80))) throw new Error("legacy-contacts-kem-v1.json's randomness isn't 0xd0, 0xd1, ...");
const keyChangePart = {
  from: "legacy-contacts-kem-v1.json",
  randomness: kemInput.randomness,
  enc: kemInput.enc,
  sharedSecret: kemInput.sharedSecret,
};
for (const part of [confirmPart, keyChangePart]) {
  if (!decapsulate(H(cleo.seed), H(part.enc)).equals(H(part.sharedSecret))) throw new Error(`${part.from}: Node doesn't decapsulate it to its secret`);
}
if (confirmPart.enc === keyChangePart.enc) throw new Error("the key change's wrap needs an encapsulation of its own");

// A wrap: the 40-byte header, HPKE's enc, and HPKE's ciphertext.
const header = (purpose, recipientPublic) =>
  Buffer.concat([Buffer.from([FORMAT]), u16(KEM), u16(KDF), u16(AEAD), Buffer.from([purpose]), sha256(recipientPublic)]);
const infoFor = (purpose) => Buffer.concat([Buffer.from("passbundle wrap v1"), Buffer.from([0]), Buffer.from(PURPOSES[purpose])]);
const aadFor = (head, context) => Buffer.concat([head, Buffer.from([0]), Buffer.from(context.join("\u0000"), "utf8")]);
const wrapText = (raw) => `pq1.${b64(raw)}`;
const rawOf = (text) => Buffer.from(text.slice(4), "base64");

function seal({ part, context, key, purpose = LEGACY_CONTACT, sealPurpose = purpose }) {
  const head = header(purpose, cleoPublic);
  const info = infoFor(sealPurpose);
  const aad = aadFor(head, context);
  const { key: aesKey, baseNonce } = keySchedule(H(part.sharedSecret), info);
  const raw = Buffer.concat([head, H(part.enc), aesGcm(aesKey, baseNonce, aad, key)]);
  if (raw.length !== WRAP_LEN) throw new Error("a wrap is 1,785 bytes");
  return { raw, info, aad, aesKey, baseNonce };
}

const context = [emergencyAccessId, ben.id, cleo.id];
const wrapSpecs = [
  {
    name: "At confirm: Ben's user key for Cleo",
    when: "confirm",
    part: confirmPart,
    key: userKeys.before,
  },
  {
    name: "After Ben's key change: his new user key for Cleo",
    when: "key change",
    part: keyChangePart,
    key: userKeys.after,
  },
];
const wraps = wrapSpecs.map((w) => {
  const s = seal({ part: w.part, context, key: w.key });
  return {
    name: w.name,
    when: w.when,
    purpose: LEGACY_CONTACT,
    purposeName: PURPOSES[LEGACY_CONTACT],
    recipient: "cleo",
    context,
    key: hex(w.key),
    info: hex(s.info),
    aad: hex(s.aad),
    kem: { from: w.part.from, randomness: w.part.randomness, enc: w.part.enc, sharedSecret: w.part.sharedSecret },
    hpke: { key: hex(s.aesKey), baseNonce: hex(s.baseNonce) },
    wrap: wrapText(s.raw),
  };
});
const [atConfirm, afterKeyChange] = wraps;
if (atConfirm.wrap !== legacyWrap.wrap) throw new Error("the wrap at confirm isn't hybrid-wrap-v1.json's legacy contact wrap");

const changed = (text, offset, value) => {
  const raw = Buffer.from(rawOf(text));
  raw[offset] = typeof value === "function" ? value(raw[offset]) : value;
  return wrapText(raw);
};
const oldRsaWrap = readJson("device-approval-v1.json").approval.key;
if (!/^4\./.test(oldRsaWrap)) throw new Error("device-approval-v1.json's wrap isn't type 4");
const sealedAsOrganizationKey = seal({ part: confirmPart, context, key: userKeys.before, sealPurpose: 1 });

// What Cleo's app refuses when it opens a legacy contact's wrap (View and
// Takeover), in hybrid-wrap-v1.json's order and names: "prefix", "base64",
// "format", "suite", "length", "purpose", "recipient", "open". The context
// is what her app knows of the entry she picked: its id, the grantor the
// server lists for it, and her own user id; so a wrap moved from another
// entry, another grantor, or another person doesn't open.
const cleoReads = { reader: "cleo", context };
const refusals = [
  { name: "the old type 4 (RSA-OAEP with SHA-1)", wrap: oldRsaWrap, ...cleoReads, refusedAt: "prefix" },
  { name: "a type 2 string", wrap: cleo.privateFormType2, ...cleoReads, refusedAt: "prefix" },
  { name: "a line break in the base64", wrap: `${atConfirm.wrap.slice(0, 80)}\n${atConfirm.wrap.slice(80)}`, ...cleoReads, refusedAt: "base64" },
  { name: "format 2", wrap: changed(afterKeyChange.wrap, 0, 2), ...cleoReads, refusedAt: "format" },
  { name: "KEM MLKEM768-X25519 (0x647a)", wrap: changed(changed(afterKeyChange.wrap, 1, 0x64), 2, 0x7a), ...cleoReads, refusedAt: "suite" },
  { name: "1,784 bytes", wrap: wrapText(rawOf(afterKeyChange.wrap).subarray(0, WRAP_LEN - 1)), ...cleoReads, refusedAt: "length" },
  { name: "the purpose byte says organization key", wrap: changed(atConfirm.wrap, 7, 1), ...cleoReads, refusedAt: "purpose" },
  { name: "the purpose byte says sign-in approval", wrap: changed(afterKeyChange.wrap, 7, 4), ...cleoReads, refusedAt: "purpose" },
  {
    name: "an organization key where a legacy contact's belongs",
    wrap: wrapNamed("Fabrikam's key for Dev").wrap,
    reader: "dev",
    context: [emergencyAccessId, ben.id, dev.id],
    refusedAt: "purpose",
  },
  { name: "Cleo's wrap read by Dev", wrap: atConfirm.wrap, reader: "dev", context: [emergencyAccessId, ben.id, dev.id], refusedAt: "recipient" },
  {
    name: "the wrap after the key change read by Dev",
    wrap: afterKeyChange.wrap,
    reader: "dev",
    context: [emergencyAccessId, ben.id, dev.id],
    refusedAt: "recipient",
  },
  { name: "the recipient's hash with one bit changed", wrap: changed(afterKeyChange.wrap, 8, (b) => b ^ 1), ...cleoReads, refusedAt: "recipient" },
  { name: "another entry's id", wrap: atConfirm.wrap, reader: "cleo", context: [otherEmergencyAccessId, ben.id, cleo.id], refusedAt: "open" },
  {
    name: "another grantor: Ben's wrap shown as Ana's",
    wrap: afterKeyChange.wrap,
    reader: "cleo",
    context: [otherEmergencyAccessId, ana.id, cleo.id],
    refusedAt: "open",
  },
  { name: "another grantor, the same entry id", wrap: afterKeyChange.wrap, reader: "cleo", context: [emergencyAccessId, ana.id, cleo.id], refusedAt: "open" },
  { name: "another contact's id", wrap: atConfirm.wrap, reader: "cleo", context: [emergencyAccessId, ben.id, dev.id], refusedAt: "open" },
  { name: "the grantor's and the contact's ids swapped", wrap: atConfirm.wrap, reader: "cleo", context: [emergencyAccessId, cleo.id, ben.id], refusedAt: "open" },
  {
    name: "the entry's id in capitals",
    wrap: afterKeyChange.wrap,
    reader: "cleo",
    context: [emergencyAccessId.toUpperCase(), ben.id, cleo.id],
    refusedAt: "open",
  },
  { name: "the entry's id and the grantor's only", wrap: atConfirm.wrap, reader: "cleo", context: [emergencyAccessId, ben.id], refusedAt: "open" },
  { name: "a field more", wrap: atConfirm.wrap, reader: "cleo", context: [...context, ""], refusedAt: "open" },
  {
    name: "an organization key's context (the ids as purpose 1 would have them)",
    wrap: atConfirm.wrap,
    reader: "cleo",
    context: [ben.id, cleo.id],
    refusedAt: "open",
  },
  {
    name: "sealed as an organization key, its header says legacy contact",
    wrap: wrapText(sealedAsOrganizationKey.raw),
    ...cleoReads,
    refusedAt: "open",
  },
  { name: "the ciphertext with one bit changed", wrap: changed(afterKeyChange.wrap, 40 + 1665, (b) => b ^ 1), ...cleoReads, refusedAt: "open" },
  { name: "the tag with one bit changed", wrap: changed(afterKeyChange.wrap, WRAP_LEN - 1, (b) => b ^ 1), ...cleoReads, refusedAt: "open" },
  { name: "ML-KEM's ciphertext with one bit changed", wrap: changed(afterKeyChange.wrap, 40, (b) => b ^ 1), ...cleoReads, refusedAt: "open" },
].map((r) => ({ ...r, outcome: r.refusedAt === "format" || r.refusedAt === "suite" ? "newer" : "damaged" }));

// What the server takes as a legacy contact's key, at confirm, at an
// update that carries one, and at the grantor's key change, for Cleo as the
// contact (it never opens one): a wrap of purpose 3 whose hash names her
// current hybrid public key. It refuses an RSA wrap (types 3 to 6) as
// "rsa", anything not a wrap of this suite and length as "form", another
// purpose as "purpose", and another key as "recipient".
const devPurpose3 = changed(wrapNamed("Fabrikam's key for Dev").wrap, 7, LEGACY_CONTACT);
const serverChecks = [
  { name: "the wrap at confirm", wrap: atConfirm.wrap, taken: true, refusal: null },
  { name: "the wrap after the key change", wrap: afterKeyChange.wrap, taken: true, refusal: null },
  { name: "the old type 4 (RSA-OAEP with SHA-1)", wrap: oldRsaWrap, taken: false, refusal: "rsa" },
  { name: "type 3 (RSA-OAEP with SHA-256)", wrap: `3.${oldRsaWrap.slice(2)}`, taken: false, refusal: "rsa" },
  { name: "type 5 (RSA-OAEP with SHA-256 and a MAC)", wrap: `5.${oldRsaWrap.slice(2)}|AAAA`, taken: false, refusal: "rsa" },
  { name: "type 6 (RSA-OAEP with SHA-1 and a MAC)", wrap: `6.${oldRsaWrap.slice(2)}|AAAA`, taken: false, refusal: "rsa" },
  { name: "a type 2 string", wrap: cleo.privateFormType2, taken: false, refusal: "form" },
  { name: "empty", wrap: "", taken: false, refusal: "form" },
  { name: "nothing after pq1.", wrap: "pq1.", taken: false, refusal: "form" },
  { name: "a line break in the base64", wrap: `${atConfirm.wrap.slice(0, 80)}\n${atConfirm.wrap.slice(80)}`, taken: false, refusal: "form" },
  { name: "1,784 bytes", wrap: wrapText(rawOf(atConfirm.wrap).subarray(0, WRAP_LEN - 1)), taken: false, refusal: "form" },
  { name: "1,786 bytes", wrap: wrapText(Buffer.concat([rawOf(atConfirm.wrap), Buffer.from([0])])), taken: false, refusal: "form" },
  { name: "format 2", wrap: changed(atConfirm.wrap, 0, 2), taken: false, refusal: "form" },
  { name: "KDF HKDF-SHA256 (0x0001)", wrap: changed(atConfirm.wrap, 4, 0x01), taken: false, refusal: "form" },
  { name: "the purpose byte says organization key", wrap: changed(atConfirm.wrap, 7, 1), taken: false, refusal: "purpose" },
  { name: "the purpose byte says account recovery", wrap: changed(afterKeyChange.wrap, 7, 2), taken: false, refusal: "purpose" },
  { name: "a wrap naming Dev's key", wrap: devPurpose3, taken: false, refusal: "recipient" },
  { name: "the recipient's hash with one bit changed", wrap: changed(afterKeyChange.wrap, 39, (b) => b ^ 0x80), taken: false, refusal: "recipient" },
];

const out = {
  description:
    "Legacy contacts on the hybrid wrap (DESIGN.md, Quantum-safe encryption, Piece 5: legacy contacts): the grantor's user key wrapped to the contact's account hybrid key with purpose 3 (legacy contact), bound to the emergency access entry's id, the grantor's user id, and the contact's user id, at confirm and again after the grantor's key change. Ben is the grantor, Cleo his contact, Dev and Ana other people; their keys, the suite, and the opening rules are hybrid-wrap-v1.json's. The phrase is what the grantor reads before confirming Cleo, and at a key change. Refusals are where Cleo's app refuses a wrap it opens for View or Takeover; serverChecks are what the server takes as Cleo's key. Made by make-legacy-contacts-v1.mjs.",
  purpose: { purpose: LEGACY_CONTACT, name: PURPOSES[LEGACY_CONTACT], info: hex(infoFor(LEGACY_CONTACT)) },
  emergencyAccessId,
  grantor: { name: "ben", userId: ben.id, userKeyBefore: hex(userKeys.before), userKeyAfter: hex(userKeys.after) },
  contact: {
    name: "cleo",
    userId: cleo.id,
    seed: cleo.seed,
    publicKey: cleo.publicKey,
    sha256: cleo.sha256,
    privateFormKey: cleo.privateFormKey,
    privateFormType2: cleo.privateFormType2,
    phrase: cleoPhrase,
  },
  wraps,
  refusals,
  serverChecks,
};
process.stdout.write(`${JSON.stringify(out, null, 2)}\n`);
