// Makes docs/vectors/join-proofs-v2.json:
//
//   node docs/vectors/make-join-proofs-v2.mjs > docs/vectors/join-proofs-v2.json
//
// Join proofs, version 2 (DESIGN.md, "Quantum-safe encryption", "Formats",
// "What else names a key"): the proof a joining browser sends with the
// install command or a family's invite link binds the SHA-256 of the person's
// hybrid public key (all 1,668 bytes), and is written `v2.` and the MAC in
// base64url without padding. The apps and the server take only that form; a
// bare 44-character proof (version 1's form) is refused as a proof that
// doesn't match. The keys are hybrid-wrap-v1.json's. Plain Node only.
import { createHash, createHmac } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const hybrid = JSON.parse(fs.readFileSync(path.join(here, "hybrid-wrap-v1.json"), "utf8"));
const keyNamed = (name) => {
  const key = hybrid.keys.find((k) => k.name === name);
  if (!key) throw new Error(`no key ${name} in hybrid-wrap-v1.json`);
  return key;
};

const bytes = (start, length) => Buffer.from(Array.from({ length }, (_, i) => (start + i) & 0xff));
const sha256 = (data) => createHash("sha256").update(data).digest();
/** Parts joined with a zero byte between them, as UTF-8. */
const join = (parts) =>
  Buffer.concat(
    parts.flatMap((p, i) => [i ? Buffer.from([0]) : Buffer.alloc(0), Buffer.isBuffer(p) ? p : Buffer.from(p, "utf8")]),
  );
const hmac = (key, ...parts) => createHmac("sha256", key).update(join(parts)).digest();

const organizationId = "0a3d6f9c-2e5b-4a8d-b1c4-7f0a3d6e9b27";
const otherOrganizationId = "1b4e7a0d-3f6c-4b9e-a2d5-8c1f4a7e0d39";
const ben = keyNamed("ben");
const ana = keyNamed("ana");
const joinSecret = bytes(0x40, 32);
const publicKeyOf = (key) => Buffer.from(key.publicKey, "base64");

// HMAC-SHA256(secret, "passbundle join v2" ‖ 0x00 ‖ organization id ‖ 0x00 ‖
// user id ‖ 0x00 ‖ SHA-256(the person's hybrid public key)).
const mac = (label, org, user, key) => hmac(joinSecret, label, org, user, sha256(publicKeyOf(key)));
const v2 = (raw) => `v2.${raw.toString("base64url")}`;
const proofFor = (org, user, key) => v2(mac("passbundle join v2", org, user, key));

const proof = proofFor(organizationId, ben.id, ben);
const benMac = mac("passbundle join v2", organizationId, ben.id, ben);
const asked = { organizationId, userId: ben.id, publicKey: "ben" };
if (proof.length !== 46) throw new Error("a version 2 proof is 46 characters");

const out = {
  description:
    "Join proofs, version 2 (DESIGN.md, Quantum-safe encryption): HMAC-SHA256 of the join secret over \"passbundle join v2\", the organization id, the user id, and the SHA-256 of the person's hybrid public key (hybrid-wrap-v1.json's keys), each joined with a zero byte, written v2. and the MAC in base64url without padding. Made by make-join-proofs-v2.mjs.",
  version: 2,
  inputs: {
    organizationId,
    joinSecret: joinSecret.toString("base64url"),
    people: [ben, ana].map((k) => ({
      name: k.name,
      userId: k.id,
      publicKey: k.publicKey,
      publicKeySha256: sha256(publicKeyOf(k)).toString("hex"),
    })),
  },
  proofs: [
    { name: "Ben joins Acme", organizationId, userId: ben.id, publicKey: "ben", proof },
    { name: "Ana joins Acme", organizationId, userId: ana.id, publicKey: "ana", proof: proofFor(organizationId, ana.id, ana) },
    {
      name: "Ben joins Fabrikam with the same secret",
      organizationId: otherOrganizationId,
      userId: ben.id,
      publicKey: "ben",
      proof: proofFor(otherOrganizationId, ben.id, ben),
    },
  ],
  // Each checked against what the app is about to confirm (`asked`, or the
  // refusal's own): "form" for a proof that isn't `v2.` and 43 base64url
  // characters of a 32-byte MAC, "mismatch" for one whose MAC isn't the one
  // the app computes. Both are refused as today's proof that doesn't match:
  // the person waits for an owner's or admin's approval.
  refusals: [
    { name: "version 1's form: the MAC alone, standard base64", proof: benMac.toString("base64"), ...asked, why: "form" },
    { name: "the MAC alone, base64url", proof: benMac.toString("base64url"), ...asked, why: "form" },
    { name: "v1.", proof: `v1.${benMac.toString("base64url")}`, ...asked, why: "form" },
    { name: "V2. in capitals", proof: `V2.${benMac.toString("base64url")}`, ...asked, why: "form" },
    { name: "padding after the MAC", proof: `${proof}=`, ...asked, why: "form" },
    { name: "the MAC in standard base64 with padding", proof: `v2.${benMac.toString("base64")}`, ...asked, why: "form" },
    { name: "a line break at the end", proof: `${proof}\n`, ...asked, why: "form" },
    { name: "a character short", proof: proof.slice(0, -1), ...asked, why: "form" },
    { name: "a character more", proof: `${proof}A`, ...asked, why: "form" },
    { name: "empty", proof: "", ...asked, why: "form" },
    { name: "v2. alone", proof: "v2.", ...asked, why: "form" },
    {
      name: "version 1's MAC (passbundle join v1) in version 2's form",
      proof: v2(mac("passbundle join v1", organizationId, ben.id, ben)),
      ...asked,
      why: "mismatch",
    },
    { name: "another organization", proof, organizationId: otherOrganizationId, userId: ben.id, publicKey: "ben", why: "mismatch" },
    { name: "another person", proof, organizationId, userId: ana.id, publicKey: "ben", why: "mismatch" },
    { name: "another key", proof, organizationId, userId: ben.id, publicKey: "ana", why: "mismatch" },
    { name: "the user id in capitals", proof, organizationId, userId: ben.id.toUpperCase(), publicKey: "ben", why: "mismatch" },
    { name: "another secret", proof: v2(hmac(bytes(0x41, 32), "passbundle join v2", organizationId, ben.id, sha256(publicKeyOf(ben)))), ...asked, why: "mismatch" },
  ],
  // What the server takes, before it stores a proof with a join (it can't
  // check the MAC): `v2.` and 43 base64url characters that decode to 32 bytes.
  serverForms: [
    { name: "a version 2 proof", value: proof, valid: true },
    { name: "version 1's form", value: benMac.toString("base64"), valid: false },
    { name: "padding after the MAC", value: `${proof}=`, valid: false },
    { name: "V2.", value: `V2.${benMac.toString("base64url")}`, valid: false },
    { name: "a character short", value: proof.slice(0, -1), valid: false },
    { name: "standard base64 after v2.", value: `v2.${benMac.toString("base64")}`, valid: false },
    { name: "empty", value: "", valid: false },
  ],
};
process.stdout.write(`${JSON.stringify(out, null, 2)}\n`);
