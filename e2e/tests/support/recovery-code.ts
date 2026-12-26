// The recovery code and the user key's signing key, as a device makes them
// (DESIGN.md, "The recovery code" and "The user key's signing key"), in plain
// Node, for the API tests: the server only ever gets the proof, its hash, the
// wrap, and signatures. docs/vectors/recovery-code-v1.json pins each step, and
// recovery-code.spec.ts checks these against it before it uses them.
import { createECDH, createHash, createPrivateKey, hkdfSync, randomInt, sign } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { decrypt, encrypt, type SymmetricKey } from "./vault-crypto";

const here = path.dirname(fileURLToPath(import.meta.url));

/** The vectors, as the server, the web clients, and the core copy them. */
export const recoveryVectors = () =>
  JSON.parse(fs.readFileSync(path.join(here, "../../../docs/vectors/recovery-code-v1.json"), "utf8"));

const sha256 = (data: Buffer) => createHash("sha256").update(data).digest();
const zero = Buffer.from([0]);

/** HKDF-SHA256, extract then expand. */
const hkdf = (ikm: Buffer, salt: string, info: string, length: number) =>
  Buffer.from(hkdfSync("sha256", ikm, Buffer.from(salt), Buffer.from(info), length));

export type RecoveryCode = {
  /** The 12 words on the person's sheet. */
  words: string;
  /** What the device sends to show it has the code (base64). */
  proof: string;
  /** What the server keeps of it: the proof's SHA-256 (base64). */
  proofHash: string;
  /** The user key under the code's own key, which the server can't open. */
  wrap: string;
};

/** The proof and the wrap key of a code's words. */
export function fromWords(words: string) {
  const ikm = Buffer.from(words);
  const proof = hkdf(ikm, "passbundle recovery code v1", "proof", 32);
  return {
    proof: proof.toString("base64"),
    proofHash: sha256(proof).toString("base64"),
    wrapKey: hkdf(ikm, "passbundle recovery code v1", "wrap", 64) as SymmetricKey,
  };
}

/**
 * A new code for this user key. Its words are made up here, not the list's:
 * the server never sees them. A page checks them, so for one, `words` are the
 * vectors' own.
 */
export function newRecoveryCode(userKey: SymmetricKey, words = madeUpWords()): RecoveryCode {
  const { proof, proofHash, wrapKey } = fromWords(words);
  return { words, proof, proofHash, wrap: encrypt(wrapKey, userKey) };
}

function madeUpWords(): string {
  const word = () => Array.from({ length: 7 }, () => "abcdefghijklmnopqrstuvwxyz"[randomInt(26)]).join("");
  return Array.from({ length: 12 }, word).join(" ");
}

/** The user key a wrap holds, opened with the words typed again. */
export const openWrap = (words: string, wrap: string): SymmetricKey => decrypt(fromWords(words).wrapKey, wrap);

const P384_ORDER = BigInt(
  "0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",
);

/** The user key's signing key for an account: 56 bytes of HKDF, modulo n minus 1, plus 1. */
export function signingKey(userKey: SymmetricKey, userId: string) {
  const okm = hkdf(userKey, "passbundle user key signing key v1", userId, 56);
  const d = (BigInt(`0x${okm.toString("hex")}`) % (P384_ORDER - 1n)) + 1n;
  const scalar = Buffer.from(d.toString(16).padStart(96, "0"), "hex");
  const ecdh = createECDH("secp384r1");
  ecdh.setPrivateKey(scalar);
  const point = ecdh.getPublicKey();
  const key = createPrivateKey({
    format: "jwk",
    key: {
      kty: "EC",
      crv: "P-384",
      d: scalar.toString("base64url"),
      x: point.subarray(1, 49).toString("base64url"),
      y: point.subarray(49).toString("base64url"),
    },
  });
  return { publicKey: point.toString("base64"), point, key };
}

/** ECDSA P-384 with SHA-384 over a challenge and a hash, for one purpose and account: r then s (base64). */
function prove(
  userKey: SymmetricKey,
  userId: string,
  purpose: "register" | "finish" | "without-current",
  challenge: string,
  hash: Buffer,
) {
  const message = Buffer.concat([
    ...["passbundle user key proof v1", purpose, userId].flatMap((part) => [Buffer.from(part), zero]),
    Buffer.from(challenge, "base64"),
    hash,
  ]);
  const { key } = signingKey(userKey, userId);
  return sign("sha384", message, { key, dsaEncoding: "ieee-p1363" }).toString("base64");
}

/** What registers the signing key: the public key, and its own signature over the challenge. */
export function registerSigningKey(userKey: SymmetricKey, userId: string, challenge: string) {
  const { publicKey, point } = signingKey(userKey, userId);
  return { publicKey, challenge, signature: prove(userKey, userId, "register", challenge, sha256(point)) };
}

export type NewValues = {
  requestId: string;
  masterPasswordHash: string;
  /** The user key under the new master key. */
  key: string;
  /** `type:iterations:memory:parallelism`. */
  kdf: string;
  recoveryCodeProofHash: string;
  recoveryCodeWrap: string;
  helperHalfWrap?: string;
  serverHalf?: string;
  approvalKey?: string;
  keyWrap?: string;
};

/** The new values' hash: a label, then each of them, each followed by a zero byte (the last four are helpers'). */
export function valuesHash(v: NewValues): Buffer {
  const values = [v.requestId, v.masterPasswordHash, v.key, v.kdf, v.recoveryCodeProofHash, v.recoveryCodeWrap];
  values.push(v.helperHalfWrap ?? "", v.serverHalf ?? "", v.approvalKey ?? "", v.keyWrap ?? "");
  return sha256(
    Buffer.concat(
      ["passbundle new master password v1", ...values].flatMap((part) => [Buffer.from(part), zero]),
    ),
  );
}

/** The signature that finishes a recovery, by the user key it opened. */
export const signFinish = (userKey: SymmetricKey, userId: string, challenge: string, values: NewValues) =>
  prove(userKey, userId, "finish", challenge, valuesHash(values));

/** The signature that sets a new master password from a device that still unlocks: no request id, and no new code. */
export const signWithoutCurrent = (
  userKey: SymmetricKey,
  userId: string,
  challenge: string,
  values: Pick<NewValues, "masterPasswordHash" | "key" | "kdf">,
) =>
  prove(
    userKey,
    userId,
    "without-current",
    challenge,
    valuesHash({ ...values, requestId: "", recoveryCodeProofHash: "", recoveryCodeWrap: "" }),
  );

