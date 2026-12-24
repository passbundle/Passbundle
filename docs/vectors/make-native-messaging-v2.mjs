// node docs/vectors/make-native-messaging-v2.mjs > docs/vectors/native-messaging-v2.json
// Keep the four messages from passbundle-apps/agent/tests/vectors/native-messaging.json.
// Only setupEncryption changes. Use a different KEM part from the purpose 5
// example in hybrid-wrap-v1 so the two examples have different HPKE nonces.
import crypto from "node:crypto";

import { hybridPublicKey, hybridWrap, officialKemPart } from "./hybrid-node.mjs";

const extension = officialKemPart(3);
const userId = "3f1c2a64-8d0e-4b7f-9a55-6c2e1d0b9f10";
const b64 = (b) => Buffer.from(b).toString("base64");
const bytes = (n, start) => Buffer.from(Array.from({ length: n }, (_, i) => (start + i) & 0xff));

// The 64-byte session key: AES-256 key, then HMAC-SHA256 key.
const sessionKey = bytes(64, 0x00);
const encKey = sessionKey.subarray(0, 32);
const macKey = sessionKey.subarray(32);

function encString(plaintext, iv) {
  const cipher = crypto.createCipheriv("aes-256-cbc", encKey, iv);
  const ct = Buffer.concat([cipher.update(Buffer.from(plaintext, "utf8")), cipher.final()]);
  const mac = crypto.createHmac("sha256", macKey).update(Buffer.concat([iv, ct])).digest();
  return `2.${b64(iv)}|${b64(ct)}|${b64(mac)}`;
}

const messages = [
  {
    // A request, as the extension sends it.
    iv: bytes(16, 0xa0),
    plaintext: JSON.stringify({
      command: "unlockWithBiometricsForUser",
      messageId: 7,
      userId,
      timestamp: 1760000000000,
    }),
  },
  {
    // A reply with a user key, as the agent sends it.
    iv: bytes(16, 0xb0),
    plaintext: JSON.stringify({
      command: "unlockWithBiometricsForUser",
      messageId: 7,
      response: true,
      timestamp: 1760000000500,
      userKeyB64: b64(bytes(64, 0x40)),
    }),
  },
  {
    // Exactly two AES blocks, so padding adds a whole block.
    iv: bytes(16, 0xc0),
    plaintext: "0123456789abcdef0123456789abcdef",
  },
  {
    // Non-ASCII text: UTF-8 on both sides.
    iv: bytes(16, 0xd0),
    plaintext: "Ünïcödé ✓ 鍵",
  },
].map((m) => ({ iv: b64(m.iv), plaintext: m.plaintext, encString: encString(m.plaintext, m.iv) }));

const vectors = {
  description: "Agent channel v2. Test keys only. The extension's KEM part is B.3 vector 3. Made by make-native-messaging-v2.mjs.",
  seed: b64(extension.seed),
  setup: {
    command: "setupEncryption",
    publicKey: b64(hybridPublicKey(extension.kemPublicKey)),
    userId,
    messageId: 0,
    timestamp: 1760000000000,
  },
  sharedSecret: hybridWrap(extension, 5, [userId], sessionKey),
  // The agent's encapsulation randomness (B.3 vector 3's): 32 bytes for
  // ML-KEM, then 48 for P-384's ephemeral scalar. An implementation that takes
  // randomness makes sharedSecret from it byte for byte.
  randomness: b64(extension.randomness),
  sessionKey: b64(sessionKey),
  messages,
};
console.log(JSON.stringify(vectors, null, 2));
