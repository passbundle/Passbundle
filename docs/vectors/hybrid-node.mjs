// The hybrid wrap in plain Node, for other vector makers (make-core-v1.mjs)
// whose syncs carry quantum-safe organization keys: the same construction as
// make-hybrid-wrap-v1.mjs, which pins it (DESIGN.md, "Quantum-safe
// encryption", "Formats"). Node can't encapsulate from fixed randomness, so a
// wrap here takes an official vector's KEM part (official/): its seed, public
// key, ciphertext (HPKE's enc), and shared secret, each checked first.
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const H = (s) => Buffer.from(s, "hex");
const u16 = (n) => Buffer.from([n >> 8, n & 0xff]);
const KEM = 0x0051;
const KDF = 0x0002;
const AEAD = 0x0002;
const PURPOSES = {
  1: "organization key",
  2: "account recovery",
  3: "legacy contact",
  4: "sign-in approval",
  5: "agent session",
  6: "trusted device",
};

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

/** B.3's vector n (1 to 10), checked: its seed makes its key, and its ciphertext decapsulates to its secret. */
export function officialKemPart(n) {
  const v = JSON.parse(fs.readFileSync(path.join(here, "official", "concrete-hybrid-kems-04-b3.json"), "utf8"))
    .vectors[n - 1];
  const part = {
    seed: H(v.seed),
    kemPublicKey: H(v.encapsulation_key),
    // What makes `enc`: 32 bytes for ML-KEM, then 48 for P-384's ephemeral scalar.
    randomness: H(v.randomness),
    enc: H(v.ciphertext),
    sharedSecret: H(v.shared_secret),
  };
  if (!expandSeed(part.seed).kemPublicKey.equals(part.kemPublicKey)) throw new Error(`B.3 vector ${n}: the key`);
  if (!decapsulate(part.seed, part.enc).equals(part.sharedSecret)) throw new Error(`B.3 vector ${n}: the secret`);
  return part;
}

/** A hybrid public key (1,668 bytes): format 1, the KEM id, the KEM's key. */
export const hybridPublicKey = (kemPublicKey) => Buffer.concat([Buffer.from([1]), u16(KEM), kemPublicKey]);
/** Its private form (35 bytes): format 1, the KEM id, the seed. */
export const hybridPrivateForm = (seed) => Buffer.concat([Buffer.from([1]), u16(KEM), seed]);

const SUITE_ID = Buffer.concat([Buffer.from("HPKE"), u16(KEM), u16(KDF), u16(AEAD)]);
const hmac384 = (key, data) => crypto.createHmac("sha384", key).update(data).digest();
const labeledExtract = (salt, label, ikm) =>
  hmac384(salt.length ? salt : Buffer.alloc(48), Buffer.concat([Buffer.from("HPKE-v1"), SUITE_ID, Buffer.from(label), ikm]));
const labeledExpand = (prk, label, info, len) =>
  hmac384(prk, Buffer.concat([u16(len), Buffer.from("HPKE-v1"), SUITE_ID, Buffer.from(label), info, Buffer.from([1])])).subarray(
    0,
    len,
  );

/** A `pq1.` wrap of a 64-byte key to a KEM part's key, for a purpose and context. */
export function hybridWrap(part, purpose, context, key) {
  const recipient = hybridPublicKey(part.kemPublicKey);
  const header = Buffer.concat([
    Buffer.from([1]),
    u16(KEM),
    u16(KDF),
    u16(AEAD),
    Buffer.from([purpose]),
    crypto.createHash("sha256").update(recipient).digest(),
  ]);
  const info = Buffer.concat([Buffer.from("passbundle wrap v1"), Buffer.from([0]), Buffer.from(PURPOSES[purpose])]);
  const aad = Buffer.concat([header, Buffer.from([0]), Buffer.from(context.join("\u0000"), "utf8")]);
  const ksContext = Buffer.concat([
    Buffer.from([0]),
    labeledExtract(Buffer.alloc(0), "psk_id_hash", Buffer.alloc(0)),
    labeledExtract(Buffer.alloc(0), "info_hash", info),
  ]);
  const secret = labeledExtract(part.sharedSecret, "secret", Buffer.alloc(0));
  const cipher = crypto.createCipheriv("aes-256-gcm", labeledExpand(secret, "key", ksContext, 32), labeledExpand(secret, "base_nonce", ksContext, 12));
  cipher.setAAD(aad);
  const sealed = Buffer.concat([cipher.update(key), cipher.final(), cipher.getAuthTag()]);
  return `pq1.${Buffer.concat([header, part.enc, sealed]).toString("base64")}`;
}
