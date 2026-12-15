// Makes docs/vectors/hybrid-wrap-v1.json:
//
//   node docs/vectors/make-hybrid-wrap-v1.mjs <eff-large.txt> > docs/vectors/hybrid-wrap-v1.json
//
// The hybrid wrap (DESIGN.md, "Quantum-safe encryption", "Key wrapping: one
// hybrid, in HPKE", "Keys", "Formats"): MLKEM1024-P384 (HPKE KEM 0x0051),
// HKDF-SHA384, AES-256-GCM, in HPKE's base mode (RFC 9180). Plain Node only,
// independently of the core and of the web clients, so both are checked
// against it, and Go's own HPKE (check-hybrid/) checks it.
//
// Node can't encapsulate to an ML-KEM key from fixed randomness, so every
// key and every KEM output here is the official vectors' (official/): the
// seed, the public key, the ciphertext (HPKE's `enc`), and the shared
// secret, each checked here first (Node makes the key from the seed and
// decapsulates). The rest is done here: HPKE's key schedule, AES-256-GCM,
// the header, the context, the encodings, and the fingerprint phrases. The
// word list is EFF's long list, one word per line, as passbundle-apps keeps
// it (core/src/words/eff-large.txt).
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const [wordListPath] = process.argv.slice(2);
if (!wordListPath) {
  console.error("make-hybrid-wrap-v1.mjs <eff-large.txt>");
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

// The suite, and the formats' fixed parts.
const FORMAT = 1;
const KEM = 0x0051;
const KDF = 0x0002;
const AEAD = 0x0002;
const PUBLIC_KEY_LEN = 1668;
const WRAP_LEN = 1785;
const PURPOSES = {
  1: "organization key",
  2: "account recovery",
  3: "legacy contact",
  4: "sign-in approval",
  5: "agent session",
  6: "trusted device",
};

// MLKEM1024-P384 (draft-irtf-cfrg-concrete-hybrid-kems-04 over
// draft-irtf-cfrg-hybrid-kems-12's CG framework): a 32-byte seed, SHAKE256
// to 112 bytes, the first 64 ML-KEM-1024's seed (d, z), the last 48 the
// P-384 scalar (one try: zero or not below the order fails); the shared
// secret is SHA3-256(ss_PQ, ss_T, ct_T, ek_T, "MLKEM1024-P384").
const P384_ORDER = BigInt(
  "0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",
);
function expandSeed(seed) {
  if (seed.length !== 32) throw new Error("a seed is 32 bytes");
  const full = crypto.createHash("shake256", { outputLength: 112 }).update(seed).digest();
  const scalar = full.subarray(64);
  const k = BigInt(`0x${hex(scalar)}`);
  if (k === 0n || k >= P384_ORDER) throw new Error("rejection sampling failed");
  const pq = crypto.createPrivateKey({ key: full.subarray(0, 64), format: "raw-seed", asymmetricKeyType: "ml-kem-1024" });
  const ecdh = crypto.createECDH("secp384r1");
  ecdh.setPrivateKey(scalar);
  const ekPQ = crypto.createPublicKey(pq).export({ format: "raw-public" });
  const ekT = ecdh.getPublicKey(null, "uncompressed");
  return { pq, ecdh, ekT, kemPublicKey: Buffer.concat([ekPQ, ekT]) };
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

// The official vectors' KEM parts, each checked with Node before it's used.
const a6 = readJson("official/hpke-pq-05-a6.json").vectors[0];
const b3 = readJson("official/concrete-hybrid-kems-04-b3.json").vectors;
const official = [
  {
    from: "draft-ietf-hpke-pq-05 A.6",
    seed: a6.skRm,
    kemPublicKey: a6.pkRm,
    randomness: a6.ikmE,
    enc: a6.enc,
    sharedSecret: a6.shared_secret,
  },
  ...b3.map((v, i) => ({
    from: `draft-irtf-cfrg-concrete-hybrid-kems-04 B.3, vector ${i + 1}`,
    seed: v.seed,
    kemPublicKey: v.encapsulation_key,
    randomness: v.randomness,
    enc: v.ciphertext,
    sharedSecret: v.shared_secret,
  })),
];
for (const o of official) {
  if (!expandSeed(H(o.seed)).kemPublicKey.equals(H(o.kemPublicKey))) throw new Error(`${o.from}: the key isn't its seed's`);
  if (!decapsulate(H(o.seed), H(o.enc)).equals(H(o.sharedSecret))) throw new Error(`${o.from}: the shared secret differs`);
}
const kemPart = (from) => {
  const o = official.find((x) => x.from === from);
  if (!o) throw new Error(`no official vector ${from}`);
  return o;
};
const b3Part = (n) => kemPart(`draft-irtf-cfrg-concrete-hybrid-kems-04 B.3, vector ${n}`);

// A hybrid public key: format 1, the KEM id, then the KEM's public key.
const publicKey = (kemPublicKey) => Buffer.concat([Buffer.from([FORMAT]), u16(KEM), kemPublicKey]);
// Its private form, inside a type 2 string: format 1, the KEM id, the seed.
const privateForm = (seed) => Buffer.concat([Buffer.from([FORMAT]), u16(KEM), seed]);

// Type 2 (AES-256-CBC, then HMAC-SHA256 over the IV and ciphertext) with a
// fixed IV, so this file comes out the same every time.
function type2(key, iv, plaintext) {
  const c = crypto.createCipheriv("aes-256-cbc", key.subarray(0, 32), iv);
  const data = Buffer.concat([c.update(plaintext), c.final()]);
  const mac = crypto.createHmac("sha256", key.subarray(32)).update(Buffer.concat([iv, data])).digest();
  return `2.${b64(iv)}|${b64(data)}|${b64(mac)}`;
}

// Upstream's fingerprint phrase (KeyService.getFingerprint): SHA-256 of the
// public key (all 1,668 bytes here), HKDF-Expand-SHA256 under the account's
// or organization's id to 32 bytes, read as one big-endian number, written
// in base 7,776 from its lowest digit up, one word per digit: 8 words for an
// account's or organization's hybrid key (DESIGN.md, Q8), where upstream's
// 64 bits take 5.
function phrase(material, key, count) {
  const prk = sha256(key);
  const expanded = crypto.createHmac("sha256", prk).update(Buffer.concat([Buffer.from(material, "utf8"), Buffer.from([1])])).digest();
  let n = BigInt(`0x${hex(expanded)}`);
  const out = [];
  for (let i = 0; i < count; i++) {
    out.push(words[Number(n % 7776n)]);
    n /= 7776n;
  }
  return out;
}

// Who and what, with fixed ids and keys.
const ids = {
  ana: "4d8f5c2a-6b1e-4f3a-9c7d-2e5b8a1f0c3d",
  ben: "b3e6a9d2-5c8f-4e1b-a4d7-0f2c6e9b3a58",
  cleo: "c1f4b7e0-3a6d-4c9f-8e2b-5d8a1c4f7e09",
  dev: "d5a8c1f4-7e0b-4d3a-b6c9-2f5e8b1d4a76",
  sam: "e9c2f5a8-1d4b-4e7a-9f0c-3b6e9d2a5c81",
  eve: "f2b5e8c1-4a7d-4b0e-8c3f-6a9d2e5b8f14",
  acme: "0a3d6f9c-2e5b-4a8d-b1c4-7f0a3d6e9b27",
  fabrikam: "1b4e7a0d-3f6c-4b9e-a2d5-8c1f4a7e0d39",
  emergencyAccess: "2c5f8b1e-4a7d-4c0f-93e6-9d2a5c8f1b4a",
  request: "3d6a9c2f-5b8e-4d1a-a4f7-0e3b6d9a2c5e",
  device: "4e7b0d3a-6c9f-4e2b-b5a8-1f4c7e0b3d6f",
};
const symmetric = {
  ana: bytes(0x30, 64),
  ben: bytes(0x20, 64),
  cleo: bytes(0x70, 64),
  dev: bytes(0x60, 64),
  sam: bytes(0x80, 64),
  eve: bytes(0x90, 64),
  acme: bytes(0x10, 64),
  fabrikam: bytes(0x50, 64),
  session: bytes(0x40, 64),
};

// Each key, from an official vector's seed. Accounts' and organizations'
// private forms are type 2 under the account's user key or the
// organization's key; a sign-in request's, the agent's, and a device's are
// kept elsewhere (later pieces), so only their bytes are here.
const keySpecs = [
  { name: "ana", kind: "account", id: ids.ana, part: b3Part(2), owner: "ana", iv: bytes(0xa0, 16) },
  { name: "ben", kind: "account", id: ids.ben, part: kemPart("draft-ietf-hpke-pq-05 A.6"), owner: "ben", iv: bytes(0xa1, 16) },
  { name: "cleo", kind: "account", id: ids.cleo, part: b3Part(4), owner: "cleo", iv: bytes(0xa2, 16) },
  { name: "dev", kind: "account", id: ids.dev, part: b3Part(1), owner: "dev", iv: bytes(0xa3, 16) },
  { name: "sam", kind: "account", id: ids.sam, part: b3Part(8), owner: "sam", iv: bytes(0xa4, 16) },
  { name: "eve", kind: "account", id: ids.eve, part: b3Part(10), owner: "eve", iv: bytes(0xa5, 16) },
  { name: "acme", kind: "organization", id: ids.acme, part: b3Part(3), owner: "acme", iv: bytes(0xa6, 16) },
  { name: "fabrikam", kind: "organization", id: ids.fabrikam, part: b3Part(9), owner: "fabrikam", iv: bytes(0xa7, 16) },
  { name: "request", kind: "sign-in request", id: ids.request, part: b3Part(5) },
  { name: "agent", kind: "agent session", id: null, part: b3Part(6) },
  { name: "device", kind: "trusted device", id: ids.device, part: b3Part(7) },
];
const keys = keySpecs.map((k) => {
  const pub = publicKey(H(k.part.kemPublicKey));
  const out = {
    name: k.name,
    kind: k.kind,
    id: k.id,
    seed: k.part.seed,
    from: k.part.from,
    publicKey: b64(pub),
    sha256: hex(sha256(pub)),
    privateForm: hex(privateForm(H(k.part.seed))),
  };
  if (k.owner) {
    out.privateFormKey = hex(symmetric[k.owner]);
    out.privateFormType2 = type2(symmetric[k.owner], k.iv, privateForm(H(k.part.seed)));
    out.phrase = phrase(k.id, pub, 8);
  }
  return out;
});
const keyByName = Object.fromEntries(keys.map((k) => [k.name, k]));

// A wrap: the 40-byte header, HPKE's enc, and HPKE's ciphertext (the 64-byte
// key and the 16-byte tag), as `pq1.` and standard base64.
const header = ({ format = FORMAT, kem = KEM, kdf = KDF, aead = AEAD, purpose, recipient }) =>
  Buffer.concat([Buffer.from([format]), u16(kem), u16(kdf), u16(aead), Buffer.from([purpose]), recipient]);
const infoFor = (purpose) => Buffer.concat([Buffer.from("passbundle wrap v1"), Buffer.from([0]), Buffer.from(PURPOSES[purpose])]);
const aadFor = (head, context) =>
  Buffer.concat([head, Buffer.from([0]), Buffer.from(context.join("\u0000"), "utf8")]);
const wrapText = (raw) => `pq1.${b64(raw)}`;

function seal({ recipient, part, purpose, context, key, sealPurpose = purpose }) {
  const recipientHash = sha256(Buffer.from(keyByName[recipient].publicKey, "base64"));
  const head = header({ purpose, recipient: recipientHash });
  const info = infoFor(sealPurpose);
  const aad = aadFor(head, context);
  const { key: aesKey, baseNonce } = keySchedule(H(part.sharedSecret), info);
  const ct = aesGcm(aesKey, baseNonce, aad, key);
  const raw = Buffer.concat([head, H(part.enc), ct]);
  if (raw.length !== WRAP_LEN) throw new Error("a wrap is 1,785 bytes");
  return { raw, info, aad, aesKey, baseNonce };
}

const wrapSpecs = [
  {
    name: "Acme's key for Ben, a member",
    purpose: 1,
    recipient: "ben",
    context: [ids.acme, ids.ben],
    key: symmetric.acme,
  },
  {
    name: "Acme's key for Ana, its owner",
    purpose: 1,
    recipient: "ana",
    context: [ids.acme, ids.ana],
    key: symmetric.acme,
  },
  {
    name: "Acme's key for Sam, its MSP's technician",
    purpose: 1,
    recipient: "sam",
    context: [ids.acme, ids.sam],
    key: symmetric.acme,
  },
  {
    name: "Fabrikam's key for Dev",
    purpose: 1,
    recipient: "dev",
    context: [ids.fabrikam, ids.dev],
    key: symmetric.fabrikam,
  },
  {
    name: "Fabrikam's key for Eve",
    purpose: 1,
    recipient: "eve",
    context: [ids.fabrikam, ids.eve],
    key: symmetric.fabrikam,
  },
  {
    name: "Ben's user key for Acme's account recovery",
    purpose: 2,
    recipient: "acme",
    context: [ids.acme, ids.ben],
    key: symmetric.ben,
  },
  {
    name: "Dev's user key for Fabrikam's account recovery",
    purpose: 2,
    recipient: "fabrikam",
    context: [ids.fabrikam, ids.dev],
    key: symmetric.dev,
  },
  {
    name: "Ben's user key for Cleo, his legacy contact",
    purpose: 3,
    recipient: "cleo",
    context: [ids.emergencyAccess, ids.ben, ids.cleo],
    key: symmetric.ben,
  },
  {
    name: "Ben's user key for a sign-in request",
    purpose: 4,
    recipient: "request",
    context: [ids.request, "ben@example.test"],
    key: symmetric.ben,
  },
  {
    name: "A session key for the desktop agent",
    purpose: 5,
    recipient: "agent",
    context: [ids.ben],
    key: symmetric.session,
  },
  {
    name: "Ben's user key for a trusted device",
    purpose: 6,
    recipient: "device",
    context: [ids.ben, ids.device],
    key: symmetric.ben,
  },
];
const partFor = (name) => keySpecs.find((k) => k.name === name).part;
const wraps = wrapSpecs.map((w) => {
  const part = partFor(w.recipient);
  const s = seal({ ...w, part });
  return {
    name: w.name,
    purpose: w.purpose,
    purposeName: PURPOSES[w.purpose],
    recipient: w.recipient,
    context: w.context,
    key: hex(w.key),
    info: hex(s.info),
    aad: hex(s.aad),
    // The encapsulation's randomness: 32 bytes for ML-KEM, then 48 for
    // P-384's ephemeral scalar (draft-irtf-cfrg-hybrid-kems-12, Appendix A),
    // so an implementation that takes randomness makes this wrap exactly.
    kem: { from: part.from, randomness: part.randomness, enc: part.enc, sharedSecret: part.sharedSecret },
    hpke: { key: hex(s.aesKey), baseNonce: hex(s.baseNonce) },
    wrap: wrapText(s.raw),
  };
});
const wrapNamed = (name) => wraps.find((w) => w.name === name);
const rawOf = (w) => Buffer.from(w.wrap.slice(4), "base64");

// Wraps to refuse, each with who reads it, for what, and where opening must
// refuse it, in this order, all before decapsulating: "prefix" (not `pq1.`),
// "base64" (what follows isn't standard base64), then, with at least 7
// bytes, "format" and "suite" (read first, whatever the length), then
// "length" (fewer than 7 bytes, or not 1,785 for this suite), "purpose" (not
// the one expected where it was found), "recipient" (the hash doesn't name
// the reader's own public key), and last "open" (HPKE doesn't open it:
// decapsulation or the AEAD fails). Opening says "made by a newer app" for a
// format or suite it doesn't know, and "damaged" for everything else.
const forBen = wrapNamed("Acme's key for Ben, a member");
const forAna = wrapNamed("Acme's key for Ana, its owner");
const benReads = { reader: "ben", purpose: 1, context: [ids.acme, ids.ben] };
const changed = (w, offset, value) => {
  const raw = Buffer.from(rawOf(w));
  raw[offset] = typeof value === "function" ? value(raw[offset]) : value;
  return wrapText(raw);
};
const changedU16 = (w, offset, n) => {
  const raw = Buffer.from(rawOf(w));
  raw.writeUInt16BE(n, offset);
  return wrapText(raw);
};
const deviceApproval = readJson("device-approval-v1.json");
const oldRsaWrap = deviceApproval.approval.key;
if (!/^4\./.test(oldRsaWrap)) throw new Error("device-approval-v1.json's wrap isn't type 4");
const body = forBen.wrap.slice(4);
const P384_G = Buffer.from(
  "04aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab73617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f",
  "hex",
);
crypto.createECDH("secp384r1").setPrivateKey(bytes(1, 48));
if (!crypto.ECDH.convertKey(P384_G, "secp384r1", null, null, "uncompressed").equals(P384_G)) throw new Error("P-384's generator");
const offPoint = Buffer.from(rawOf(forBen));
offPoint[40 + 1568 + 96] ^= 0x01; // the y coordinate's last bit: off the curve
const withPoint = (point) => {
  const raw = Buffer.from(rawOf(forBen));
  point.copy(raw, 40 + 1568);
  return wrapText(raw);
};
const relabeled = Buffer.from(rawOf(forAna));
Buffer.from(keyByName.ben.sha256, "hex").copy(relabeled, 8);
const benSealedAs2 = seal({
  recipient: "ben",
  part: partFor("ben"),
  purpose: 1,
  sealPurpose: 2,
  context: [ids.acme, ids.ben],
  key: symmetric.acme,
});
const refusals = [
  { name: "the old type 4 (RSA-OAEP with SHA-1)", wrap: oldRsaWrap, ...benReads, refusedAt: "prefix" },
  { name: "empty", wrap: "", ...benReads, refusedAt: "prefix" },
  { name: "a type 2 string", wrap: keyByName.ben.privateFormType2, ...benReads, refusedAt: "prefix" },
  { name: "PQ1. in capitals", wrap: `PQ1.${body}`, ...benReads, refusedAt: "prefix" },
  { name: "pq2.", wrap: `pq2.${body}`, ...benReads, refusedAt: "prefix" },
  { name: "no dot after pq1", wrap: `pq1${body}`, ...benReads, refusedAt: "prefix" },
  { name: "a space before pq1.", wrap: ` pq1.${body}`, ...benReads, refusedAt: "prefix" },
  { name: "1,784 bytes", wrap: wrapText(rawOf(forBen).subarray(0, WRAP_LEN - 1)), ...benReads, refusedAt: "length" },
  { name: "1,786 bytes", wrap: wrapText(Buffer.concat([rawOf(forBen), Buffer.from([0])])), ...benReads, refusedAt: "length" },
  { name: "nothing after pq1.", wrap: "pq1.", ...benReads, refusedAt: "length" },
  { name: "a line break in the base64", wrap: `pq1.${body.slice(0, 76)}\n${body.slice(76)}`, ...benReads, refusedAt: "base64" },
  { name: "a space at the end", wrap: `pq1.${body} `, ...benReads, refusedAt: "base64" },
  { name: "padding where there is none", wrap: `pq1.${body}=`, ...benReads, refusedAt: "base64" },
  { name: "base64url's - in it", wrap: `pq1.-${body.slice(1)}`, ...benReads, refusedAt: "base64" },
  { name: "6 bytes", wrap: wrapText(rawOf(forBen).subarray(0, 6)), ...benReads, refusedAt: "length" },
  { name: "the first 7 bytes, this suite's", wrap: wrapText(rawOf(forBen).subarray(0, 7)), ...benReads, refusedAt: "length" },
  { name: "format 2 in 6 bytes", wrap: wrapText(Buffer.from([2, 0, 0x51, 0, 2, 0])), ...benReads, refusedAt: "length" },
  {
    name: "format 2 and 100 bytes",
    wrap: wrapText(Buffer.concat([Buffer.from([2]), rawOf(forBen).subarray(1, 100)])),
    ...benReads,
    refusedAt: "format",
  },
  {
    name: "an unknown KEM (0x0052) and 2,000 bytes",
    wrap: wrapText(Buffer.concat([Buffer.from([1, 0, 0x52]), rawOf(forBen).subarray(3), Buffer.alloc(2000 - WRAP_LEN)])),
    ...benReads,
    refusedAt: "suite",
  },
  {
    name: "an unknown AEAD (0x0003) and 7 bytes",
    wrap: wrapText(Buffer.from([1, 0, 0x51, 0, 2, 0, 3])),
    ...benReads,
    refusedAt: "suite",
  },
  { name: "format 2", wrap: changed(forBen, 0, 2), ...benReads, refusedAt: "format" },
  { name: "format 0", wrap: changed(forBen, 0, 0), ...benReads, refusedAt: "format" },
  { name: "KEM MLKEM768-P256 (0x0050)", wrap: changedU16(forBen, 1, 0x0050), ...benReads, refusedAt: "suite" },
  { name: "KEM MLKEM768-X25519 (0x647a)", wrap: changedU16(forBen, 1, 0x647a), ...benReads, refusedAt: "suite" },
  { name: "KEM ML-KEM-1024 alone (0x0042)", wrap: changedU16(forBen, 1, 0x0042), ...benReads, refusedAt: "suite" },
  { name: "KDF HKDF-SHA256 (0x0001)", wrap: changedU16(forBen, 3, 0x0001), ...benReads, refusedAt: "suite" },
  { name: "KDF HKDF-SHA512 (0x0003)", wrap: changedU16(forBen, 3, 0x0003), ...benReads, refusedAt: "suite" },
  { name: "AEAD AES-128-GCM (0x0001)", wrap: changedU16(forBen, 5, 0x0001), ...benReads, refusedAt: "suite" },
  { name: "AEAD ChaCha20Poly1305 (0x0003)", wrap: changedU16(forBen, 5, 0x0003), ...benReads, refusedAt: "suite" },
  { name: "the purpose byte says account recovery", wrap: changed(forBen, 7, 2), ...benReads, refusedAt: "purpose" },
  { name: "purpose 0", wrap: changed(forBen, 7, 0), ...benReads, refusedAt: "purpose" },
  { name: "purpose 7", wrap: changed(forBen, 7, 7), ...benReads, refusedAt: "purpose" },
  {
    name: "an account recovery wrap where an organization key belongs",
    wrap: wrapNamed("Ben's user key for Acme's account recovery").wrap,
    reader: "acme",
    purpose: 1,
    context: [ids.acme, ids.ben],
    refusedAt: "purpose",
  },
  {
    name: "an organization key where account recovery belongs",
    wrap: forBen.wrap,
    reader: "ben",
    purpose: 2,
    context: [ids.acme, ids.ben],
    refusedAt: "purpose",
  },
  {
    name: "a legacy contact's wrap where a sign-in approval belongs",
    wrap: wrapNamed("Ben's user key for Cleo, his legacy contact").wrap,
    reader: "cleo",
    purpose: 4,
    context: [ids.emergencyAccess, ids.ben, ids.cleo],
    refusedAt: "purpose",
  },
  {
    name: "Ana's wrap read by Ben",
    wrap: forAna.wrap,
    ...benReads,
    refusedAt: "recipient",
  },
  {
    name: "Ben's wrap read by Ana",
    wrap: forBen.wrap,
    reader: "ana",
    purpose: 1,
    context: [ids.acme, ids.ana],
    refusedAt: "recipient",
  },
  { name: "the recipient's hash with one bit changed", wrap: changed(forBen, 8, (b) => b ^ 1), ...benReads, refusedAt: "recipient" },
  {
    name: "Ana's wrap with its hash changed to Ben's",
    wrap: wrapText(relabeled),
    ...benReads,
    refusedAt: "open",
  },
  {
    name: "the purpose byte says account recovery, read as account recovery",
    wrap: changed(forBen, 7, 2),
    reader: "ben",
    purpose: 2,
    context: [ids.acme, ids.ben],
    refusedAt: "open",
  },
  {
    name: "sealed as account recovery, its header says organization key",
    wrap: wrapText(benSealedAs2.raw),
    ...benReads,
    refusedAt: "open",
  },
  { name: "ML-KEM's ciphertext with one bit changed", wrap: changed(forBen, 40, (b) => b ^ 1), ...benReads, refusedAt: "open" },
  { name: "ML-KEM's ciphertext's last byte changed", wrap: changed(forBen, 40 + 1567, (b) => b ^ 0x80), ...benReads, refusedAt: "open" },
  { name: "the P-384 point off the curve", wrap: wrapText(offPoint), ...benReads, refusedAt: "open" },
  { name: "the P-384 point compressed in form", wrap: changed(forBen, 40 + 1568, 0x02), ...benReads, refusedAt: "open" },
  { name: "the P-384 point all zeros", wrap: withPoint(Buffer.alloc(97)), ...benReads, refusedAt: "open" },
  { name: "the P-384 point the curve's generator", wrap: withPoint(P384_G), ...benReads, refusedAt: "open" },
  { name: "the ciphertext with one bit changed", wrap: changed(forBen, 40 + 1665, (b) => b ^ 1), ...benReads, refusedAt: "open" },
  { name: "the tag with one bit changed", wrap: changed(forBen, WRAP_LEN - 1, (b) => b ^ 1), ...benReads, refusedAt: "open" },
  {
    name: "another organization",
    wrap: forBen.wrap,
    reader: "ben",
    purpose: 1,
    context: [ids.fabrikam, ids.ben],
    refusedAt: "open",
  },
  {
    name: "another member",
    wrap: forBen.wrap,
    reader: "ben",
    purpose: 1,
    context: [ids.acme, ids.dev],
    refusedAt: "open",
  },
  {
    name: "the ids swapped",
    wrap: forBen.wrap,
    reader: "ben",
    purpose: 1,
    context: [ids.ben, ids.acme],
    refusedAt: "open",
  },
  {
    name: "the member's id in capitals",
    wrap: forBen.wrap,
    reader: "ben",
    purpose: 1,
    context: [ids.acme, ids.ben.toUpperCase()],
    refusedAt: "open",
  },
  {
    name: "the organization's id alone",
    wrap: forBen.wrap,
    reader: "ben",
    purpose: 1,
    context: [ids.acme],
    refusedAt: "open",
  },
  {
    name: "a field more",
    wrap: forBen.wrap,
    reader: "ben",
    purpose: 1,
    context: [ids.acme, ids.ben, ""],
    refusedAt: "open",
  },
  {
    name: "a sign-in approval for another email",
    wrap: wrapNamed("Ben's user key for a sign-in request").wrap,
    reader: "request",
    purpose: 4,
    context: [ids.request, "dev@example.test"],
    refusedAt: "open",
  },
  {
    name: "a sign-in approval with the email in capitals",
    wrap: wrapNamed("Ben's user key for a sign-in request").wrap,
    reader: "request",
    purpose: 4,
    context: [ids.request, "Ben@Example.test"],
    refusedAt: "open",
  },
].map((r) => ({ ...r, outcome: r.refusedAt === "format" || r.refusedAt === "suite" ? "newer" : "damaged" }));

// The forms the server checks before it stores a public key or a private
// form (it never opens either): a hybrid public key is base64 of 1,668
// bytes, format 1 and the KEM id first; a private form is a type 2 string
// of the 35 bytes (a 48-byte ciphertext).
const benPublic = Buffer.from(keyByName.ben.publicKey, "base64");
const withByte = (buf, offset, value) => {
  const out = Buffer.from(buf);
  out[offset] = value;
  return b64(out);
};
const forms = {
  publicKeys: [
    { name: "Ben's", value: keyByName.ben.publicKey, valid: true },
    { name: "Acme's", value: keyByName.acme.publicKey, valid: true },
    { name: "format 2", value: withByte(benPublic, 0, 2), valid: false },
    { name: "format 0", value: withByte(benPublic, 0, 0), valid: false },
    { name: "KEM 0x0050", value: withByte(benPublic, 2, 0x50), valid: false },
    { name: "1,667 bytes", value: b64(benPublic.subarray(0, 1667)), valid: false },
    { name: "1,669 bytes", value: b64(Buffer.concat([benPublic, Buffer.from([0])])), valid: false },
    { name: "an RSA key (SubjectPublicKeyInfo)", value: deviceApproval.request.publicKey, valid: false },
    { name: "base64url", value: keyByName.ben.publicKey.replace(/\+/g, "-").replace(/\//g, "_"), valid: keyByName.ben.publicKey.replace(/\+/g, "-").replace(/\//g, "_") === keyByName.ben.publicKey },
    { name: "empty", value: "", valid: false },
  ],
  privateForms: [
    { name: "Ben's", value: keyByName.ben.privateFormType2, valid: true },
    { name: "Acme's", value: keyByName.acme.privateFormType2, valid: true },
    { name: "a type 2 string of a 64-byte key", value: type2(symmetric.ben, bytes(0xb0, 16), symmetric.acme), valid: false },
    { name: "a type 2 string of 48 bytes", value: type2(symmetric.ben, bytes(0xb1, 16), bytes(0, 48)), valid: false },
    { name: "the bytes in the clear", value: b64(privateForm(H(keyByName.ben.seed))), valid: false },
    { name: "a type 4 string", value: oldRsaWrap, valid: false },
    { name: "empty", value: "", valid: false },
  ],
};
if (!deviceApproval.request || !/^MII/.test(deviceApproval.request.publicKey)) {
  throw new Error("device-approval-v1.json's request has no RSA public key");
}

const out = {
  description:
    "The hybrid wrap, version 1 (DESIGN.md, Quantum-safe encryption): MLKEM1024-P384 in HPKE's base mode (RFC 9180) with HKDF-SHA384 and AES-256-GCM. Keys from the official vectors' seeds (official/), their encodings, hashes, private forms, and 8-word fingerprint phrases; a wrap of each purpose; wraps opening must refuse, with where; and the forms the server takes. Made by make-hybrid-wrap-v1.mjs.",
  suite: { format: FORMAT, kem: KEM, kdf: KDF, aead: AEAD, publicKeyBytes: PUBLIC_KEY_LEN, wrapBytes: WRAP_LEN, prefix: "pq1." },
  purposes: Object.entries(PURPOSES).map(([n, name]) => ({ purpose: Number(n), name, info: hex(infoFor(Number(n))) })),
  keys,
  wraps,
  refusals,
  forms,
};
process.stdout.write(`${JSON.stringify(out, null, 2)}\n`);
