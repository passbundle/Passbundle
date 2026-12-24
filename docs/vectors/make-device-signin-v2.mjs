// Makes docs/vectors/device-signin-v2.json:
//
//   node docs/vectors/make-device-signin-v2.mjs <eff-large.txt> > docs/vectors/device-signin-v2.json
//
// Signing in with a device, the asking side, version 2 (DESIGN.md,
// "Approving a sign-in from another device", "Quantum-safe requests"; and
// "Quantum-safe encryption", piece 4): what PassBundle's apps, the web
// vault, the extension, and the command-line tool do when they ask. The
// request's hybrid key pair (MLKEM1024-P384) and the fingerprint phrase shown
// for it; the user key an approving device wraps to it (purpose 4, "sign-in
// approval", context the request's id and the account's email, trimmed and in
// lower case);
// the account's private key that user key must open before our apps keep
// anything, and another account's that it doesn't; and the approvals the
// asking device refuses, each named by where opening refuses it, as
// hybrid-wrap-v1.json names them. Version 1 (device-signin-v1.json) had an
// RSA-2048 key and a type 4 wrap; it's kept as the source of the RSA values
// refused here.
//
// Plain Node only, independently of the core, the web clients, and the
// server, so each is checked against it, and Go's own HPKE checks every value
// here (check-hybrid/, device_approval.go). The request's key and the wrap's
// KEM output are official vector 6's (official/concrete-hybrid-kems-04-b3.json),
// checked with Node first (hybrid-node.mjs): device-approval-v2.json's
// "another request's key", whose own request (vector 5's) is the other
// request here. The word list is EFF's long list, one word per line, as
// passbundle-apps keeps it (core/src/words/eff-large.txt). Everything here is
// made up for these vectors and protects nothing.
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { hybridPrivateForm, hybridPublicKey, hybridWrap, officialKemPart } from "./hybrid-node.mjs";

const [wordListPath] = process.argv.slice(2);
if (!wordListPath) {
  console.error("make-device-signin-v2.mjs <eff-large.txt>");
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

const PURPOSE = 4;
const WRAP_LEN = 1785;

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

// The fingerprint phrase, as device-approval-v2.json makes it: SHA-256 of
// the public key's 1,668 bytes, expanded with HKDF-SHA256 under the email in
// lower case to 32 bytes, read as one big-endian number, then written in base
// 7,776 from its lowest digit up, one word per digit, five words joined by
// hyphens.
function phrase(email, publicKey) {
  let n = BigInt(`0x${hex(hkdfExpand(sha256(publicKey), email.toLowerCase(), 32))}`);
  const picked = [];
  for (let i = 0; i < 5; i++) {
    picked.push(words[Number(n % 7776n)]);
    n /= 7776n;
  }
  return picked.join("-");
}

// A type 2 string: AES-256-CBC (PKCS#7) under the key's first 32 bytes, then
// HMAC-SHA256 under its last 32 over the IV and the ciphertext.
function type2(key, iv, plain) {
  const cipher = crypto.createCipheriv("aes-256-cbc", key.subarray(0, 32), iv);
  const data = Buffer.concat([cipher.update(plain), cipher.final()]);
  const mac = crypto.createHmac("sha256", key.subarray(32, 64)).update(Buffer.concat([iv, data])).digest();
  return `2.${b64(iv)}|${b64(data)}|${b64(mac)}`;
}
function openType2(key, text) {
  const [iv, data, mac] = text.slice(2).split("|").map((p) => Buffer.from(p, "base64"));
  const check = crypto.createHmac("sha256", key.subarray(32, 64)).update(Buffer.concat([iv, data])).digest();
  if (!crypto.timingSafeEqual(check, mac)) throw new Error("its MAC doesn't check out");
  const decipher = crypto.createDecipheriv("aes-256-cbc", key.subarray(0, 32), iv);
  return Buffer.concat([decipher.update(data), decipher.final()]);
}

const b3 = readJson("official/concrete-hybrid-kems-04-b3.json").vectors;
const requestPart = {
  ...officialKemPart(6),
  from: "draft-irtf-cfrg-concrete-hybrid-kems-04 B.3, vector 6",
  randomness: b3[5].randomness,
};
const requestPublic = hybridPublicKey(requestPart.kemPublicKey);

// The other request (device-approval-v2.json's own), and the RSA values of
// version 1.
const approvalV2 = readJson("device-approval-v2.json");
const signinV1 = readJson("device-signin-v1.json");
if (approvalV2.otherRequest.publicKey !== b64(requestPublic) || approvalV2.otherRequest.id === approvalV2.request.id) {
  throw new Error("device-approval-v2.json's other request isn't this request");
}
const REQUEST_ID = approvalV2.otherRequest.id;
const OTHER_REQUEST_ID = approvalV2.request.id;
const EMAIL = approvalV2.email;

// The approval: the account's user key (version 1's, and
// device-approval-v2.json's), wrapped to this request's public key.
const userKey = bytes(0x40, 64);
if (approvalV2.approval.userKey !== hex(userKey) || hex(Buffer.from(signinV1.approval.userKey, "base64")) !== hex(userKey)) {
  throw new Error("the user key isn't the other vectors'");
}
const context = [REQUEST_ID, EMAIL];
const wrap = hybridWrap(requestPart, PURPOSE, context, userKey);
// An approval made by a device that didn't put the email in lower case, read
// here as every asking device reads it (lower case). It reuses the request's
// one official encapsulation, so its ciphertext is the approval's and only the
// tag differs: test data, which protects nothing, and the refusal then depends
// on the context alone.
const madeWithCapitals = hybridWrap(requestPart, PURPOSE, [REQUEST_ID, "Dana@Example.TEST"], userKey);
if (madeWithCapitals.slice(0, -24) !== wrap.slice(0, -24) || madeWithCapitals === wrap) {
  throw new Error("the approval made with capitals isn't the approval with another tag");
}

// The account's keys as the server's sign-in answer carries them
// (`PrivateKey`, the RSA private key every account keeps for upstream's SDK,
// a type 2 string under the user key; nothing is wrapped to it): version 1's,
// under the same user key, the same bytes. And another account's sign-in
// answer, the same private key under another user key, which the approval's
// user key doesn't open: a server that answers the sign-in with keys of its
// own making is refused before anything is kept.
const accountPkcs8 = openType2(userKey, signinV1.account.privateKey);
const accountIv = Buffer.from(signinV1.account.iv, "base64");
if (type2(userKey, accountIv, accountPkcs8) !== signinV1.account.privateKey) {
  throw new Error("the account's private key isn't version 1's");
}
const accountPublic = crypto
  .createPublicKey(crypto.createPrivateKey({ key: accountPkcs8, format: "der", type: "pkcs8" }))
  .export({ type: "spki", format: "der" });
if (b64(accountPublic) !== signinV1.account.publicKey) {
  throw new Error("the account's public key isn't version 1's");
}
const otherUserKey = bytes(0x90, 64);
const notTheAccount = type2(otherUserKey, bytes(0x30, 16), accountPkcs8);

// Approvals the asking device refuses, read with its own key (made from its
// own seed), for purpose 4 and its own context unless one is given, each with
// where opening refuses it (DESIGN.md, "Formats"). Each ends the request, and
// nothing is kept. "newer" is a format or suite this version doesn't know.
const raw = Buffer.from(wrap.slice(4), "base64");
const changed = (offset, value) => {
  const out = Buffer.from(raw);
  out[offset] = typeof value === "function" ? value(out[offset]) : value;
  return `pq1.${b64(out)}`;
};
const refused = [
  { why: "the old type 4 (RSA-OAEP with SHA-1), what an approval carried before", key: signinV1.approval.key, refusedAt: "prefix" },
  { why: "type 3 (RSA-OAEP with SHA-256)", key: signinV1.refused.find((r) => r.key.startsWith("3.")).key, refusedAt: "prefix" },
  { why: "a symmetric string (type 2), not a wrap", key: notTheAccount, refusedAt: "prefix" },
  { why: "not an encrypted string", key: "not a key", refusedAt: "prefix" },
  { why: "empty", key: "", refusedAt: "prefix" },
  { why: "a line break in the base64", key: `${wrap.slice(0, 80)}\n${wrap.slice(80)}`, refusedAt: "base64" },
  { why: "format 2", key: changed(0, 2), refusedAt: "format" },
  { why: "KEM MLKEM768-X25519 (0x647a)", key: (() => { const out = Buffer.from(raw); out.writeUInt16BE(0x647a, 1); return `pq1.${b64(out)}`; })(), refusedAt: "suite" },
  { why: "1,784 bytes", key: `pq1.${b64(raw.subarray(0, WRAP_LEN - 1))}`, refusedAt: "length" },
  { why: "the purpose byte says organization key", key: changed(7, 1), refusedAt: "purpose" },
  { why: "the purpose byte says legacy contact", key: changed(7, 3), refusedAt: "purpose" },
  { why: "wrapped to another request's key (device-approval-v2.json's approval)", key: approvalV2.approval.key, refusedAt: "recipient" },
  { why: "made for this request, read as the other request", key: wrap, context: [OTHER_REQUEST_ID, EMAIL], refusedAt: "open" },
  { why: "made for this request, read for another account's email", key: wrap, context: [REQUEST_ID, "lee@example.test"], refusedAt: "open" },
  { why: "made by an approving device that didn't put the email in lower case", key: madeWithCapitals, refusedAt: "open" },
  { why: "made for this request, read with its id in capitals", key: wrap, context: [REQUEST_ID.toUpperCase(), EMAIL], refusedAt: "open" },
  { why: "made for this request, read with the context's fields swapped", key: wrap, context: [EMAIL, REQUEST_ID], refusedAt: "open" },
  { why: "the ciphertext with one bit changed", key: changed(40 + 1665, (b) => b ^ 1), refusedAt: "open" },
  { why: "the tag with one bit changed", key: changed(WRAP_LEN - 1, (b) => b ^ 1), refusedAt: "open" },
].map((r) => ({ ...r, outcome: r.refusedAt === "format" || r.refusedAt === "suite" ? "newer" : "damaged" }));

const out = {
  description:
    "Signing in with a device, the asking side, version 2: DESIGN.md, \"Approving a sign-in from another device\", \"Quantum-safe requests\". The request's hybrid key pair (MLKEM1024-P384, an official vector's seed) and its fingerprint phrase (5 words), the user key an approving device wraps to it (purpose 4, \"sign-in approval\"; context the request's id and the account's email, trimmed and in lower case), the account's private key that user key opens and another account's it doesn't, and the approvals the asking device refuses, with where. Made by docs/vectors/make-device-signin-v2.mjs with Node's crypto and EFF's long word list; checked by check-hybrid (Go).",
  // The access code: this many characters from these, at random (upstream's
  // generator's letters and digits without look-alikes), as version 1.
  accessCode: signinV1.accessCode,
  email: EMAIL,
  // The request's key pair: its seed (and private form: format 1, the KEM
  // id, the seed) stays on the asking device; the public key goes to the
  // server, and its id comes back.
  request: {
    id: REQUEST_ID,
    from: requestPart.from,
    seed: hex(requestPart.seed),
    privateForm: hex(hybridPrivateForm(requestPart.seed)),
    publicKey: b64(requestPublic),
    sha256: hex(sha256(requestPublic)),
  },
  // The phrase the asking device shows, for the email in lower case whatever
  // case it was typed in.
  fingerprints: [
    { why: "the account's email and the request's key", email: EMAIL, phrase: phrase(EMAIL, requestPublic) },
    { why: "the same email typed with capitals: the same phrase", email: "Dana@Example.TEST", phrase: phrase("Dana@Example.TEST", requestPublic) },
  ],
  // The approval: the user key wrapped to the request's public key.
  approval: {
    purpose: PURPOSE,
    context,
    userKey: hex(userKey),
    kem: {
      from: requestPart.from,
      randomness: requestPart.randomness,
      enc: hex(requestPart.enc),
      sharedSecret: hex(requestPart.sharedSecret),
    },
    key: wrap,
  },
  // The account's keys, as the server's sign-in answer has them: the private
  // key, a type 2 string under the user key, and its public key.
  account: {
    iv: b64(accountIv),
    privateKey: signinV1.account.privateKey,
    publicKey: signinV1.account.publicKey,
  },
  // Another account's sign-in answer: the approval's user key doesn't open
  // it, so nothing is kept.
  notTheAccount: {
    why: "a sign-in answer with a private key under another user key: the approval's user key doesn't open it",
    userKey: hex(otherUserKey),
    privateKey: notTheAccount,
  },
  refused,
};
process.stdout.write(`${JSON.stringify(out, null, 2)}\n`);
