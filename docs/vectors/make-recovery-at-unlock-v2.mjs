// Makes docs/vectors/recovery-at-unlock-v2.json:
//
//   node docs/vectors/make-recovery-at-unlock-v2.mjs > docs/vectors/recovery-at-unlock-v2.json
//
// Account recovery, quantum-safe (DESIGN.md, "Quantum-safe encryption",
// "Account recovery (piece 2)", and "Enrolling at unlock"): the install
// command's pin of an organization's hybrid public key, which pins the one
// key the extension and our apps enroll to; which key from the server is
// taken for a pin; the member's user key wrapped to the organization with
// purpose 2 (`account recovery`), bound to the organization's id and the
// member's user id; how an admin's Recover account opens it; what opening
// refuses; and what the server takes as a `resetPasswordKey`. Version 1 (RSA)
// is gone: an RSA wrap is refused everywhere, and an install command made
// before names an RSA key, which matches nothing now.
//
// Plain Node only, independently of the core and of the web clients, and Go's
// own HPKE (check-hybrid/) checks every value. Node can't encapsulate from
// fixed randomness, so the keys and the wraps are hybrid-wrap-v1.json's,
// made again here from the official vectors' KEM parts (hybrid-node.mjs) and
// compared with that file: the organization is Acme (B.3, vector 3), the
// member Ben, and the other organization's key a hacked server could serve
// is Fabrikam's (B.3, vector 9).
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { hybridPrivateForm, hybridPublicKey, hybridWrap, officialKemPart } from "./hybrid-node.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const hybridVectors = JSON.parse(fs.readFileSync(path.join(here, "hybrid-wrap-v1.json"), "utf8"));

const b64 = (b) => Buffer.from(b).toString("base64");
const b64url = (b) => Buffer.from(b).toString("base64url");
const hex = (b) => Buffer.from(b).toString("hex");
const sha256 = (b) => crypto.createHash("sha256").update(b).digest();
const bytes = (start, length) => Buffer.from(Array.from({ length }, (_, i) => (start + i) & 0xff));

// The pin: the SHA-256 of the organization's hybrid public key (all 1,668
// bytes), base64url without padding, 43 characters, as the install
// command's -OrgKey carries it (DESIGN.md, "Formats", "What else names a
// key").
const pinOf = (publicKey) => b64url(sha256(publicKey));

// Opens a type 2 string (AES-256-CBC, then HMAC-SHA256 over the IV and the
// ciphertext), checking its MAC first.
function openType2(key, text) {
  const [iv, data, mac] = text.slice(2).split("|").map((p) => Buffer.from(p, "base64"));
  const expected = crypto.createHmac("sha256", key.subarray(32)).update(Buffer.concat([iv, data])).digest();
  if (!text.startsWith("2.") || !crypto.timingSafeEqual(expected, mac)) throw new Error("a type 2 string's MAC");
  const d = crypto.createDecipheriv("aes-256-cbc", key.subarray(0, 32), iv);
  return Buffer.concat([d.update(data), d.final()]);
}

// hybrid-wrap-v1.json's keys and wraps, each made again here.
const keyNamed = (name) => {
  const k = hybridVectors.keys.find((x) => x.name === name);
  if (!k) throw new Error(`hybrid-wrap-v1.json has no key ${name}`);
  return k;
};
const wrapNamed = (name) => {
  const w = hybridVectors.wraps.find((x) => x.name === name);
  if (!w) throw new Error(`hybrid-wrap-v1.json has no wrap ${name}`);
  return w;
};
const acmePart = officialKemPart(3);
const fabrikamPart = officialKemPart(9);
const acme = keyNamed("acme");
const fabrikam = keyNamed("fabrikam");
const ben = keyNamed("ben");
const dev = keyNamed("dev");
const acmePublic = hybridPublicKey(acmePart.kemPublicKey);
const fabrikamPublic = hybridPublicKey(fabrikamPart.kemPublicKey);
if (b64(acmePublic) !== acme.publicKey) throw new Error("Acme's public key isn't hybrid-wrap-v1.json's");
if (b64(fabrikamPublic) !== fabrikam.publicKey) throw new Error("Fabrikam's public key isn't hybrid-wrap-v1.json's");
const organizationKey = Buffer.from(acme.privateFormKey, "hex");
if (!openType2(organizationKey, acme.privateFormType2).equals(hybridPrivateForm(acmePart.seed))) {
  throw new Error("Acme's private form doesn't open to its seed under its key");
}

// The member and his user key, and the wrap: purpose 2, context the
// organization's id and the member's user id.
const organizationId = acme.id;
const userId = ben.id;
const fromHybrid = wrapNamed("Ben's user key for Acme's account recovery");
const userKey = Buffer.from(fromHybrid.key, "hex");
const context = [organizationId, userId];
const resetPasswordKey = hybridWrap(acmePart, 2, context, userKey);
if (resetPasswordKey !== fromHybrid.wrap || fromHybrid.purpose !== 2 || fromHybrid.context.join() !== context.join()) {
  throw new Error("the wrap isn't hybrid-wrap-v1.json's");
}
// Another organization's recovery wrap (Dev's, to Fabrikam), and a member's
// organization key (Acme's for Ben, purpose 1), as wraps the server and the
// admin's app must not take for Ben's recovery.
const devsWrap = wrapNamed("Dev's user key for Fabrikam's account recovery");
const devForFabrikam = devsWrap.wrap;
const acmeForBen = wrapNamed("Acme's key for Ben, a member").wrap;
if (hybridWrap(fabrikamPart, 2, [fabrikam.id, dev.id], Buffer.from(devsWrap.key, "hex")) !== devForFabrikam) {
  throw new Error("Dev's wrap isn't hybrid-wrap-v1.json's");
}

// Version 1's organization key (RSA-2048, SPKI), and its pin: what an
// install command made before this names. Copied from
// recovery-at-unlock-v1.json, which this file replaces.
const oldRsaPublicKey = Buffer.from(
  "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA693uxG93b+rigaLbRtp6b4XX6llxb2pm+OjNctp0JzMfmDoJ5TYeE6nNpKpM3yEl" +
  "MbuvoTSOvooSYCZIeZd2UuWHWL5Ud/2QicgO0vcTFoD5etpUKiiy55lzbOopj9cpshIjffhYv/Hxu0l25qYQ11I6khEkkm1370CicIA+GARm" +
  "1RzZIct8cXp4JyMlmoL47b8qCai+gnjO4asZpj0l4JVsThpBXHSniiwAfhBUrFj/sUPX8m1v3m/vgX+8yzNGh+FtmjKwE4Ucs2uC8h4B9tS/" +
  "AiPrsK1zezEOYYEJY215SHwPMzPAwxfwne7Omc1PrGPCE42knm0mpe7Kjf7B9wIDAQAB",
  "base64",
);
// Version 1's wrap of the user key, type 4 (RSA-OAEP with SHA-1), as the
// old apps sent it: refused everywhere now.
const oldResetPasswordKey =
  "4.dLxTbgCkt1shegBUE+fbPghh+PmYNAx03M9mtDKYBuFa3rdyWE0SBT03RxnTgJABPQ8Qa4SLjgt11Zg2w8ZkZhJWn2ltoTvtFS70PV5J3Y" +
  "1TOvVH+cYfiDGfkmNdG7hcsX20wWm8paHeBYEhlIsp/3xOv9eyg5OuCCLDwLjigC+lBbD230ugwoyJBGW7NoVNqRSLLMoOVPnxhMl1acGF6e" +
  "pPhgvXicLAxDi4FtP0A4+c3wbJXL7/y9o0GOCCSrvTTIhLJ6fY+wkl5ff7x1TBNdfmKFxRhdUVz8OC/z4KNcBxsKgTxQkDzFEb2XDdNaoYgv" +
  "gAzlpLkBwhvhB18c1WUA==";
if (crypto.createPublicKey({ key: oldRsaPublicKey, format: "der", type: "spki" }).asymmetricKeyType !== "rsa") {
  throw new Error("version 1's key is an RSA key");
}
if (Buffer.from(oldResetPasswordKey.slice(2), "base64").length !== 256) {
  throw new Error("version 1's wrap is 256 bytes of RSA-2048");
}
const oldPin = pinOf(oldRsaPublicKey);

const pin = pinOf(acmePublic);
const otherPin = pinOf(fabrikamPublic);
for (const p of [pin, otherPin, oldPin]) {
  if (!/^[A-Za-z0-9_-]{43}$/.test(p)) throw new Error("a pin is 43 base64url characters");
}

// A key changed in one place, with the pin of exactly those bytes, so the
// pin alone doesn't decide: the key must also be a hybrid key in the form
// this version knows.
const withByte = (key, offset, value) => {
  const out = Buffer.from(key);
  out[offset] = value;
  return out;
};
const format2 = withByte(acmePublic, 0, 2);
const short = acmePublic.subarray(0, 1667);
// A key whose halves aren't keys, each with the pin of exactly its bytes: an
// ML-KEM-1024 coefficient that isn't below q (3,329; FIPS 203's modulus
// check), and a P-384 point off the curve (its y's last bit changed).
const badMlKem = Buffer.from(acmePublic);
badMlKem.set([0xff, 0xff, 0xff], 3);
const offCurve = withByte(acmePublic, 1667, acmePublic[1667] ^ 0x01);
const rsaAnswer = { publicKey: b64(oldRsaPublicKey) };
const answer = (keykeeperKemPublicKey) => ({ ...rsaAnswer, keykeeperKemPublicKey });

// Whether the key the server serves (GET /api/organizations/<id>/keys, as
// upstream's enrollment asks for it; or the install command's join, whose
// answer has the same field) is the pinned one. Only `keykeeperKemPublicKey`
// is read, as standard base64 of a hybrid public key in the form this
// version knows, and its SHA-256 must be the pin. The bytes checked are the
// bytes wrapped to.
const checks = [
  { why: "the organization's key, and its own pin", answer: answer(acme.publicKey), pin, takes: true },
  { why: "another organization's key (a hacked server's) with the organization's pin", answer: answer(fabrikam.publicKey), pin, takes: false },
  { why: "the organization's key with the other key's pin", answer: answer(acme.publicKey), pin: otherPin, takes: false },
  {
    why: "the organization's key with an install command from before, which pins its RSA key",
    answer: answer(acme.publicKey),
    pin: oldPin,
    takes: false,
  },
  {
    why: "only the RSA key the old pin names, where the RSA key has always been (publicKey)",
    answer: rsaAnswer,
    pin: oldPin,
    takes: false,
  },
  {
    why: "the RSA key the old pin names, where the hybrid key belongs",
    answer: answer(b64(oldRsaPublicKey)),
    pin: oldPin,
    takes: false,
  },
  {
    why: "the organization's hybrid key where the RSA key belongs (publicKey), and none where it belongs",
    answer: { publicKey: acme.publicKey },
    pin,
    takes: false,
  },
  {
    why: "the organization's key in base64url",
    answer: answer(acmePublic.toString("base64url")),
    pin,
    takes: false,
  },
  {
    why: "the organization's key with a line break in its base64",
    answer: answer(`${acme.publicKey.slice(0, 76)}\n${acme.publicKey.slice(76)}`),
    pin,
    takes: false,
  },
  { why: "a key of format 2, with the pin of exactly its bytes", answer: answer(b64(format2)), pin: pinOf(format2), takes: false },
  { why: "1,667 bytes, with the pin of exactly those bytes", answer: answer(b64(short)), pin: pinOf(short), takes: false },
  {
    why: "an ML-KEM half with a coefficient not below q, with the pin of exactly its bytes",
    answer: answer(b64(badMlKem)),
    pin: pinOf(badMlKem),
    takes: false,
  },
  {
    why: "a P-384 point off the curve, with the pin of exactly its bytes",
    answer: answer(b64(offCurve)),
    pin: pinOf(offCurve),
    takes: false,
  },
  { why: "no hybrid key from the server", answer: rsaAnswer, pin, takes: false },
  { why: "an empty hybrid key", answer: answer(""), pin, takes: false },
  { why: "a hybrid key that isn't base64", answer: answer("not base64!"), pin, takes: false },
];

// What counts as a pin where an administrator set one: 43 base64url
// characters, around which spaces are trimmed. Anything else is none, and
// with none nothing is sent, not even a request for the key. The form is
// version 1's, so an install command from before still reads as a pin and
// matches nothing.
const pinForms = [
  { why: "the install command's pin", value: pin, pin },
  { why: "with spaces around it", value: ` ${pin} `, pin },
  // Only spaces are trimmed: any other white space around it is no pin.
  { why: "with a tab before it", value: `\t${pin}`, pin: null },
  { why: "with a line break after it", value: `${pin}\n`, pin: null },
  { why: "with a no-break space before it", value: `\u00a0${pin}`, pin: null },
  { why: "an install command's pin from before, of its RSA key: a pin, which matches nothing", value: oldPin, pin: oldPin },
  { why: "with base64's padding", value: `${pin}=`, pin: null },
  { why: "one character short", value: pin.slice(0, 42), pin: null },
  { why: "in hex", value: hex(sha256(acmePublic)), pin: null },
  { why: "with a character that isn't base64url", value: `${pin.slice(0, 42)}+`, pin: null },
  { why: "empty", value: "", pin: null },
];

// Opening a member's recovery key, as an admin's Recover account does it:
// the organization's private form (type 2 under the organization's key,
// which the admin's app holds) gives the seed; the wrap opens with purpose
// 2 and the context of the member being recovered. What it must refuse, with
// where (as hybrid-wrap-v1.json names stages), reader Acme unless said.
const raw = Buffer.from(resetPasswordKey.slice(4), "base64");
const changed = (offset, value) => {
  const out = Buffer.from(raw);
  out[offset] = value;
  return `pq1.${b64(out)}`;
};
const changedU16 = (offset, n) => {
  const out = Buffer.from(raw);
  out.writeUInt16BE(n, offset);
  return `pq1.${b64(out)}`;
};
const opening = [
  { name: "the old type 4 (RSA-OAEP with SHA-1)", wrap: oldResetPasswordKey, context, refusedAt: "prefix" },
  { name: "the purpose byte says organization key", wrap: changed(7, 1), context, refusedAt: "purpose" },
  { name: "the purpose byte says legacy contact", wrap: changed(7, 3), context, refusedAt: "purpose" },
  { name: "a member's organization key (Acme's for Ben, purpose 1)", wrap: acmeForBen, context, refusedAt: "purpose" },
  { name: "another organization's recovery key (Dev's, to Fabrikam)", wrap: devForFabrikam, context, refusedAt: "recipient" },
  { name: "the recipient's hash with one bit changed", wrap: changed(8, raw[8] ^ 1), context, refusedAt: "recipient" },
  { name: "for another member", wrap: resetPasswordKey, context: [organizationId, dev.id], refusedAt: "open" },
  { name: "for another organization", wrap: resetPasswordKey, context: [fabrikam.id, userId], refusedAt: "open" },
  { name: "the ids swapped", wrap: resetPasswordKey, context: [userId, organizationId], refusedAt: "open" },
  { name: "the member's id in capitals", wrap: resetPasswordKey, context: [organizationId, userId.toUpperCase()], refusedAt: "open" },
  { name: "the organization's id alone", wrap: resetPasswordKey, context: [organizationId], refusedAt: "open" },
  { name: "the tag with one bit changed", wrap: changed(raw.length - 1, raw[raw.length - 1] ^ 1), context, refusedAt: "open" },
  // A format or suite this version doesn't know: made by a newer app, still
  // refused.
  { name: "format 2", wrap: changed(0, 2), context, refusedAt: "format" },
  { name: "KEM MLKEM768-X25519 (0x647a)", wrap: changedU16(1, 0x647a), context, refusedAt: "suite" },
  { name: "AEAD ChaCha20Poly1305 (0x0003)", wrap: changedU16(5, 0x0003), context, refusedAt: "suite" },
].map((r) => ({ ...r, outcome: r.refusedAt === "format" || r.refusedAt === "suite" ? "newer" : "damaged" }));

// What the server takes as a membership's `resetPasswordKey` in Acme
// (enrolling, accepting an invitation, the install command's join, single
// sign-on's first password, and a key change): a wrap of purpose 2 whose
// hash names the organization's current hybrid public key. It can't check
// the context, which only the organization's members can open. Refused, in
// this order: an RSA wrap (types 3 to 6, "rsa"); anything not a wrap of this
// suite and length ("form"); another purpose ("purpose"); another
// recipient ("recipient"). An empty or missing key withdraws, as upstream's
// does, and isn't a form.
const typed = (n) => `${n}.${resetPasswordKey.slice(4)}`;
const serverForms = [
  { name: "the member's recovery key", value: resetPasswordKey, refused: null },
  { name: "the old type 4 (RSA-OAEP with SHA-1)", value: oldResetPasswordKey, refused: "rsa" },
  { name: "type 3", value: typed(3), refused: "rsa" },
  { name: "type 5", value: typed(5), refused: "rsa" },
  { name: "type 6", value: typed(6), refused: "rsa" },
  { name: "a type 2 string", value: acme.privateFormType2, refused: "form" },
  { name: "PQ1. in capitals", value: `PQ1.${resetPasswordKey.slice(4)}`, refused: "form" },
  { name: "a line break in the base64", value: `pq1.${resetPasswordKey.slice(4, 80)}\n${resetPasswordKey.slice(80)}`, refused: "form" },
  { name: "1,784 bytes", value: `pq1.${b64(raw.subarray(0, raw.length - 1))}`, refused: "form" },
  { name: "1,786 bytes", value: `pq1.${b64(Buffer.concat([raw, Buffer.from([0])]))}`, refused: "form" },
  { name: "format 2", value: changed(0, 2), refused: "form" },
  { name: "KEM MLKEM768-X25519 (0x647a)", value: changedU16(1, 0x647a), refused: "form" },
  { name: "KDF HKDF-SHA256 (0x0001)", value: changedU16(3, 0x0001), refused: "form" },
  { name: "AEAD ChaCha20Poly1305 (0x0003)", value: changedU16(5, 0x0003), refused: "form" },
  { name: "the purpose byte says organization key", value: changed(7, 1), refused: "purpose" },
  { name: "a member's organization key (Acme's for Ben, purpose 1)", value: acmeForBen, refused: "purpose" },
  { name: "another organization's recovery key (Dev's, to Fabrikam)", value: devForFabrikam, refused: "recipient" },
  { name: "the recipient's hash with one bit changed", value: changed(8, raw[8] ^ 1), refused: "recipient" },
];

const vectors = {
  description:
    "Account recovery, quantum-safe, version 2: DESIGN.md, \"Quantum-safe encryption\", \"Account recovery (piece 2)\", and \"Enrolling at unlock\". The organization's hybrid key and its pin, which key from the server a pin takes, the member's user key wrapped to the organization (purpose 2), opening it for Recover account, and what the server takes. The keys and wraps are hybrid-wrap-v1.json's (Acme, Ben, Fabrikam). Made by docs/vectors/make-recovery-at-unlock-v2.mjs with Node's crypto, checked by Go's (check-hybrid).",
  organization: {
    id: organizationId,
    // The organization's symmetric key (64 bytes), which every member holds
    // and which seals its private form.
    key: b64(organizationKey),
    seed: hex(acmePart.seed),
    // The hybrid public key, as the server serves it (keykeeperKemPublicKey).
    publicKey: acme.publicKey,
    sha256: acme.sha256,
    // Its private form (format 1, the KEM id, the seed) as type 2 under the
    // organization's key, as the server serves it (keykeeperKemPrivateKey).
    privateFormType2: acme.privateFormType2,
    // SHA-256 of the 1,668-byte public key, base64url without padding: the pin.
    fingerprint: pin,
  },
  // Another organization's hybrid key: what a hacked server could serve in
  // the organization's place. Its pin isn't the organization's.
  other: { id: fabrikam.id, publicKey: fabrikam.publicKey, fingerprint: otherPin },
  // Version 1: the organization's RSA key (SPKI), the pin an install
  // command from before carries, and the wrap the old apps sent. None of
  // them counts now.
  old: { publicKey: b64(oldRsaPublicKey), fingerprint: oldPin, resetPasswordKey: oldResetPasswordKey },
  checks,
  pinForms,
  enrollment: {
    userId,
    userKey: b64(userKey),
    // The wrap's context: the organization's id, then the member's user id.
    context,
    // The KEM's part of the wrap (B.3, vector 3), so an implementation that
    // takes randomness makes this wrap exactly.
    kem: {
      from: fromHybrid.kem.from,
      randomness: fromHybrid.kem.randomness,
      enc: hex(acmePart.enc),
      sharedSecret: hex(acmePart.sharedSecret),
    },
    // The user key, wrapped to the organization's hybrid key with purpose 2.
    resetPasswordKey,
    // The two requests at unlock, in order: the key, then the enrollment,
    // without the master password hash (the server's no-password path).
    requests: [
      { method: "GET", path: `/api/organizations/${organizationId}/keys` },
      {
        method: "PUT",
        path: `/api/organizations/${organizationId}/users/${userId}/reset-password-enrollment`,
        body: { resetPasswordKey },
      },
    ],
  },
  opening,
  serverForms,
};

process.stdout.write(`${JSON.stringify(vectors, null, 2)}\n`);
