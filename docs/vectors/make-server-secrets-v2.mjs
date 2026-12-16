// Makes docs/vectors/server-secrets-v2.json
// (node docs/vectors/make-server-secrets-v2.mjs > docs/vectors/server-secrets-v2.json):
// fixed inputs and what the server must compute from them for every key it
// derives from its secret (DESIGN.md, "The server's secret"), so none is
// derived from its RSA key any more:
// - the secret's file: one line of standard base64 with padding for 32
//   bytes, with or without a newline at its end, and files it must refuse;
// - each key: HKDF-SHA256 (RFC 5869) of the secret, extracted with an empty
//   salt and expanded with the label as info, 32 bytes;
// - tokens: HS256 under the tokens' key, and tokens to refuse (RS256, none,
//   another secret, another HMAC, expired);
// - sealed values: "v2." and base64 of a 12-byte nonce, the AES-256-GCM
//   ciphertext, and its 16-byte tag, bound to what they're for by associated
//   data, for event destinations' secrets, single sign-on client secrets, and
//   install command tokens, and values to refuse (the "v1." prefix, a changed
//   byte, another binding, another feature's key);
// - site fix reporters: HMAC-SHA256 over the account id, a zero byte, and the
//   fix's id.
// Uses only Node's crypto, independently of the server's code (ring and
// jsonwebtoken), whose unit tests check their own results against a copy of
// the file (passbundle-server, src/vectors/server-secrets-v2.json). Replaces
// event-streaming-secrets-v1.json, sso-client-secret-v1.json, and
// server-derived-keys-v1.json, whose keys came from the RSA key.
//
// The secret, the RSA key (for a token the server must refuse), the
// accounts, organizations, and tokens are made up for these vectors and
// protect nothing.
import { createCipheriv, createDecipheriv, createHash, createHmac, createPrivateKey, hkdfSync, sign } from "node:crypto";

const secret = Buffer.from(Array.from({ length: 32 }, (_, i) => (0x5a + 7 * i) & 0xff));
const otherSecret = Buffer.alloc(32, 0x11);

const labels = {
  jwt: "passbundle jwt v1",
  eventStreaming: "passbundle event streaming secrets v2",
  ssoClientSecrets: "passbundle sso client secrets v2",
  installTokens: "passbundle install command tokens v2",
  siteFixReporters: "passbundle site fix reporters v2",
};
const derive = (ikm, label) => Buffer.from(hkdfSync("sha256", ikm, Buffer.alloc(0), Buffer.from(label, "utf8"), 32));
// The same by hand (RFC 5869, 2.2 and 2.3): an empty salt is HashLen zeros.
const byHand = (ikm, label) => {
  const prk = createHmac("sha256", Buffer.alloc(32)).update(ikm).digest();
  return createHmac("sha256", prk).update(Buffer.concat([Buffer.from(label, "utf8"), Buffer.from([1])])).digest();
};
const keys = Object.fromEntries(Object.entries(labels).map(([name, label]) => [name, derive(secret, label)]));
for (const [name, label] of Object.entries(labels)) {
  if (!keys[name].equals(byHand(secret, label))) {
    throw new Error(`HKDF by hand differs for ${label}`);
  }
}
if (new Set(Object.values(keys).map((k) => k.toString("hex"))).size !== Object.keys(keys).length) {
  throw new Error("Every label must give a key of its own");
}

// The file.
const file = `${secret.toString("base64")}\n`;
const fileVariants = [
  { why: "without the newline", text: secret.toString("base64") },
  { why: "with a Windows line ending", text: `${secret.toString("base64")}\r\n` },
];
const refusedFiles = [
  { why: "empty", text: "" },
  { why: "not base64", text: "not a secret at all, just some text\n" },
  { why: "31 bytes", text: `${secret.subarray(0, 31).toString("base64")}\n` },
  { why: "33 bytes", text: `${Buffer.concat([secret, Buffer.from([0])]).toString("base64")}\n` },
  { why: "without the padding", text: `${secret.toString("base64").replace(/=+$/, "")}\n` },
  { why: "base64url's alphabet", text: `${secret.toString("base64url")}=\n` },
  { why: "a space before it", text: ` ${secret.toString("base64")}\n` },
  { why: "two lines", text: `${secret.toString("base64")}\n${secret.toString("base64")}\n` },
  { why: "a blank line after it", text: `${secret.toString("base64")}\n\n` },
];
if (!refusedFiles.find((f) => f.why === "base64url's alphabet").text.match(/[-_]/)) {
  throw new Error("The base64url case must use base64url's own characters");
}

// Tokens.
const b64url = (data) => Buffer.from(data).toString("base64url");
const jwt = (header, claims, signer) => {
  const input = `${b64url(JSON.stringify(header))}.${b64url(JSON.stringify(claims))}`;
  return `${input}.${b64url(signer(Buffer.from(input, "utf8")))}`;
};
const hmac = (algorithm, key) => (input) => createHmac(algorithm, key).update(input).digest();
const issuer = "https://vault.example.test|login";
const claims = { nbf: 1765000000, exp: 4102444800, iss: issuer, sub: "6a1f0c2e-8b3d-4c5e-9f60-7a8b9c0d1e2f" };
const header = { typ: "JWT", alg: "HS256" };
const rsaPkcs1Pem = `-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEAjbgs5xJqgE/ETAZxoclSM2YNg0G9pbkL3GLUDsI7G5wf2EUV
iYYdMtxLUI7sp83klRu7ochUgm3+5DN/7VA4p9wrQcQERJfvJ9vbASz545XaJ3Ot
ppwXxNxrr8glj2KCB1xtp7dHsHIvLQzZxem/NokCUBw3wB0VOtvqAXaXW0hpQNhW
60uDeFzavb8WVtO60LhlLMfkMqYu8c56h99Z+mIPKkR84Pybj6EYbMpxs48kBa0D
vAXqfgzFJUX5kNwsYJcf2Iuf0q2mMVL9XzSOJgq40Zz4d0ww4KS90SQwK1F/EVDz
rGL7+wdSq21/8iX8Dc/u9zGCnq+0J0kNwr+0AQIDAQABAoIBAAHuG4Xy4DKSy4oL
xyvIeLMwoU/bowolE9hWu/u+uVR8Hwqob7V3lzGWcpvkc2yKY0Hk3pyCpISBfCCG
Y0hTkK74Epp+4X4/6brbrZ8VqkpXQ9EoXBnGG9SDej+60IikM0BHieqIJmy8tF/n
Ijbl4uPasDZwOPHnz36FiNmH4II2rEAZopsyCrwS1ag9LyVf68MPc2kAHEXA/XYy
cDn9n5QV6CaNRgF8Lkk9A6Bc9VI7+noHZ9rQeL+Ccv3qsLYnWCum7NrHycheGK7T
m1kQmZjgV8vvQA8LtgLqqgzK9Ydljjtpg/R6JBxIL67RlX5U0XNnOP7p0iPAt+Xi
VrGnxwECgYEAw8aFG6fkqxGUmMY+tG5rwrawAaOmqE3sTlu/EELG+8Uvc6HnJqa8
HM3hwaxyM6NEC5ZkJST7XcbC/yRkPBCKGU9fAixrNABMefJDr04OvMw9NUW/Lk7d
76BlGAA+BkbC/3Bl5Bc7lfiBQNJCRJ4GgQpjEofPY7TdpkNGiGAQ48ECgYEAuVCy
t6n3mWUGCTE29H01N7C19LtMbcjLPUyTHu4AGCpEYEgM3miE28eYQ2ib4LjRjQ8A
oCUL27iKSdVOMOrNa1p5D0E2HII7TH/L+pvEDqDcQMzexwsm6UmpwsLAv+cBlPOl
otQHRJ42/ZvJJCgiDXnwAAz8m+hWaW1FvR5t4EECgYAkGRKqCscLE+7GTKd7NXEB
MhY59ybfmZ6cxCXypZ1zBuS8+XlZkxzUYtHhmB5mjxAY4t4MS0ld/SwvR1KEELil
+hCWogISUIvJYHZCeK4W+cG/dODPdRNO/9AkIMdO+PUzjFH9QJtoB64teZdmd4zT
dkrWO9xtkgfchEMZGj2DAQKBgQCkSIEXR0ukJiYSshmI5xLtmu/D1ONtlAtw/ViT
m+Rjh9z0Cgu2g6v8dtZqM+u0bcP/rCQe1JjNoayexcW6of2XxS37MxF4do+BQu4e
7kYBveNkYvrANAe72rzvVt2vgmgpl1HoptUGpMgVTi0jq5x8m/QC54Bt6qvobKHd
hYNcwQKBgAqSgdwya4mkNYmsnym7+buTQPbGwyaWJGeXCq3F9TQcT/7f5M4eownO
wr2QaV7O89lZyYztUGkjpjw47uX1CtCBgXBq/CXZ9zobKcFI5ZAop+dat8BWB7cU
EenmRTTp5XZ70AxOnIUhHkT5dMZnSgc1zCQksat8ELYxczJQRQ8C
-----END RSA PRIVATE KEY-----`;
const rsaKey = createPrivateKey(rsaPkcs1Pem);
const tokens = {
  issuer,
  header,
  claims,
  token: jwt(header, claims, hmac("sha256", keys.jwt)),
  refused: [
    {
      why: "RS256",
      token: jwt({ typ: "JWT", alg: "RS256" }, claims, (input) => sign("sha256", input, rsaKey)),
    },
    { why: "none", token: `${b64url(JSON.stringify({ typ: "JWT", alg: "none" }))}.${b64url(JSON.stringify(claims))}.` },
    { why: "another secret", token: jwt(header, claims, hmac("sha256", derive(otherSecret, labels.jwt))) },
    { why: "another label's key", token: jwt(header, claims, hmac("sha256", keys.eventStreaming)) },
    { why: "HS384 under the same key", token: jwt({ typ: "JWT", alg: "HS384" }, claims, hmac("sha384", keys.jwt)) },
    { why: "expired", token: jwt(header, { ...claims, exp: 1765000600 }, hmac("sha256", keys.jwt)) },
    { why: "another issuer", token: jwt(header, { ...claims, iss: "https://vault.example.test|invite" }, hmac("sha256", keys.jwt)) },
  ],
};

// Sealed values.
const PREFIX = "v2.";
function seal(key, associated, nonce, plaintext) {
  const cipher = createCipheriv("aes-256-gcm", key, nonce);
  cipher.setAAD(associated);
  const data = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  return `${PREFIX}${Buffer.concat([nonce, data, cipher.getAuthTag()]).toString("base64")}`;
}
function opens(key, associated, sealed) {
  if (!sealed.startsWith(PREFIX)) {
    return false;
  }
  const bytes = Buffer.from(sealed.slice(PREFIX.length), "base64");
  const decipher = createDecipheriv("aes-256-gcm", key, bytes.subarray(0, 12));
  decipher.setAAD(associated);
  decipher.setAuthTag(bytes.subarray(bytes.length - 16));
  try {
    decipher.update(bytes.subarray(12, bytes.length - 16));
    decipher.final();
    return true;
  } catch {
    return false;
  }
}
/** A sealed value with one byte of its ciphertext changed. */
const changed = (sealed) => {
  const bytes = Buffer.from(sealed.slice(PREFIX.length), "base64");
  bytes[14] ^= 1;
  return `${PREFIX}${bytes.toString("base64")}`;
};
/** What each feature's sealed values must refuse, made from its first. */
const refusals = (sealed) => [
  { why: "the v1 prefix", sealed: `v1.${sealed.slice(PREFIX.length)}` },
  { why: "no prefix", sealed: sealed.slice(PREFIX.length) },
  { why: "a changed byte", sealed: changed(sealed) },
];

// Event destinations' secrets.
const streamingAad = ({ id, owner, kind }) =>
  Buffer.from(`event destination ${id}\u0000owner ${owner}\u0000kind ${kind}`, "utf8");
const binding = { id: "6f1d2c3b-4a59-4687-9e0f-a1b2c3d4e5f6", owner: "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d", kind: "webhook" };
const streamingCases = [
  {
    binding,
    nonce: Buffer.from("000102030405060708090a0b", "hex"),
    plaintext: JSON.stringify({ url: "https://siem.example.test/hook?token=abc", signingSecret: "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw" }),
  },
  {
    binding: { ...binding, kind: "sentinel" },
    nonce: Buffer.from("f0e1d2c3b4a5968778695a4b", "hex"),
    plaintext: JSON.stringify({ clientSecret: "app-secret-value" }),
  },
].map((c) => ({ ...c, sealed: seal(keys.eventStreaming, streamingAad(c.binding), c.nonce, c.plaintext) }));
const wrongBindings = [
  { ...binding, id: "6f1d2c3b-4a59-4687-9e0f-a1b2c3d4e5f7" },
  { ...binding, owner: "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4e" },
  { ...binding, kind: "syslog" },
];

// Single sign-on client secrets.
const ssoAad = (organization) => Buffer.from(`sso client secret\u0000organization ${organization}`, "utf8");
// The first organization is the event destination's owner, on purpose.
const ssoCases = [
  { organization: binding.owner, nonce: Buffer.from("a0a1a2a3a4a5a6a7a8a9aaab", "hex"), plaintext: "not-a-real-secret.vector-1" },
  { organization: "3c4d5e6f-7a8b-4c9d-8e0f-1a2b3c4d5e6f", nonce: Buffer.from("0f0e0d0c0b0a090807060504", "hex"), plaintext: "not.a~real_secret-2" },
].map((c) => ({ ...c, sealed: seal(keys.ssoClientSecrets, ssoAad(c.organization), c.nonce, c.plaintext) }));
const ssoWrongOrganizations = ["0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4e", ssoCases[1].organization];
// The first client secret, sealed with event streaming's key over the same
// associated data and nonce: it must not open as a client secret.
const streamingSealed = seal(keys.eventStreaming, ssoAad(ssoCases[0].organization), ssoCases[0].nonce, ssoCases[0].plaintext);

// Install command tokens.
const installAad = (organization) => Buffer.from(`install command token\u0000organization ${organization}`, "utf8");
const sha256 = (text) => createHash("sha256").update(text, "utf8").digest("base64");
const installCases = [
  { organization: "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d", nonce: Buffer.from("b0b1b2b3b4b5b6b7b8b9babb", "hex"), token: Buffer.alloc(32, 7).toString("base64url") },
  { organization: "3c4d5e6f-7a8b-4c9d-8e0f-1a2b3c4d5e6f", nonce: Buffer.from("1f1e1d1c1b1a191817161514", "hex"), token: Buffer.from("not a real install command token", "utf8").toString("base64url") },
].map((c) => ({ ...c, sealed: seal(keys.installTokens, installAad(c.organization), c.nonce, c.token), hash: sha256(c.token) }));
const installWrongOrganizations = ["0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4e", installCases[1].organization];

// Site fix reporters.
const reporterHash = (user, fix) => createHmac("sha256", keys.siteFixReporters).update(`${user}\u0000${fix}`, "utf8").digest("base64");
const reporterCases = [
  { user: "5b1c2d3e-4f50-4a6b-8c7d-9e0f1a2b3c4d", fix: "7a8b9c0d-1e2f-4a3b-8c4d-5e6f7a8b9c0d" },
  { user: "5b1c2d3e-4f50-4a6b-8c7d-9e0f1a2b3c4d", fix: "0f1e2d3c-4b5a-4968-8776-5a4b3c2d1e0f" },
  { user: "6c2d3e4f-5061-4b7c-9d8e-0f1a2b3c4d5e", fix: "7a8b9c0d-1e2f-4a3b-8c4d-5e6f7a8b9c0d" },
].map((c) => ({ ...c, hash: reporterHash(c.user, c.fix) }));
if (new Set(reporterCases.map((c) => c.hash)).size !== reporterCases.length) {
  throw new Error("Hashes must differ across fixes and people");
}

// What must open does, and what mustn't doesn't.
const mustOpen = [
  ...streamingCases.map((c) => opens(keys.eventStreaming, streamingAad(c.binding), c.sealed)),
  ...ssoCases.map((c) => opens(keys.ssoClientSecrets, ssoAad(c.organization), c.sealed)),
  ...installCases.map((c) => opens(keys.installTokens, installAad(c.organization), c.sealed)),
  opens(keys.eventStreaming, ssoAad(ssoCases[0].organization), streamingSealed),
];
const mustNot = [
  ...wrongBindings.map((b) => opens(keys.eventStreaming, streamingAad(b), streamingCases[0].sealed)),
  ...refusals(streamingCases[0].sealed).map((r) => opens(keys.eventStreaming, streamingAad(binding), r.sealed)),
  ...ssoWrongOrganizations.map((o) => opens(keys.ssoClientSecrets, ssoAad(o), ssoCases[0].sealed)),
  ...refusals(ssoCases[0].sealed).map((r) => opens(keys.ssoClientSecrets, ssoAad(ssoCases[0].organization), r.sealed)),
  opens(keys.ssoClientSecrets, ssoAad(ssoCases[0].organization), streamingSealed),
  opens(keys.eventStreaming, ssoAad(ssoCases[0].organization), ssoCases[0].sealed),
  opens(keys.eventStreaming, streamingAad({ id: binding.owner, owner: binding.owner, kind: "webhook" }), ssoCases[0].sealed),
  ...installWrongOrganizations.map((o) => opens(keys.installTokens, installAad(o), installCases[0].sealed)),
  ...refusals(installCases[0].sealed).map((r) => opens(keys.installTokens, installAad(installCases[0].organization), r.sealed)),
  opens(keys.siteFixReporters, installAad(installCases[0].organization), installCases[0].sealed),
];
if (!mustOpen.every(Boolean) || mustNot.some(Boolean)) {
  throw new Error("A sealed value opened where it mustn't, or didn't where it must");
}

const hex = (b) => b.toString("hex");
const vectors = {
  version: 2,
  description:
    "The server's secret and every key it derives from it: DESIGN.md, \"The server's secret\". Made by docs/vectors/make-server-secrets-v2.mjs with Node's crypto alone. Keys and nonces are hex; the secret is base64.",
  secret: secret.toString("base64"),
  file,
  fileVariants,
  refusedFiles,
  hkdf: { hash: "SHA-256", salt: "", length: 32 },
  keys: Object.fromEntries(Object.entries(labels).map(([name, label]) => [name, { label, key: hex(keys[name]) }])),
  tokens,
  eventStreaming: {
    cases: streamingCases.map((c) => ({
      binding: c.binding,
      aad: streamingAad(c.binding).toString("utf8"),
      nonce: hex(c.nonce),
      plaintext: c.plaintext,
      sealed: c.sealed,
    })),
    // The first case's ciphertext must not open with any of these.
    wrongBindings,
    // Nor must any of these, made from it, open for the first case's binding.
    refused: refusals(streamingCases[0].sealed),
  },
  ssoClientSecrets: {
    cases: ssoCases.map((c) => ({
      organization: c.organization,
      aad: ssoAad(c.organization).toString("utf8"),
      nonce: hex(c.nonce),
      plaintext: c.plaintext,
      sealed: c.sealed,
    })),
    wrongOrganizations: ssoWrongOrganizations,
    refused: refusals(ssoCases[0].sealed),
    // The first case sealed with event streaming's key: not a client secret.
    // And the first case's ciphertext doesn't open with event streaming's key,
    // as a client secret or as a destination's secrets.
    streamingSealed,
  },
  installTokens: {
    cases: installCases.map((c) => ({
      organization: c.organization,
      aad: installAad(c.organization).toString("utf8"),
      nonce: hex(c.nonce),
      token: c.token,
      sealed: c.sealed,
      hash: c.hash,
    })),
    wrongOrganizations: installWrongOrganizations,
    refused: refusals(installCases[0].sealed),
  },
  siteFixReporters: { cases: reporterCases },
};

process.stdout.write(`${JSON.stringify(vectors, null, 2)}\n`);
