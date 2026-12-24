// Real keys and encryption for tests whose client decrypts what the server
// holds (the command-line tool, say), made with plain Node the way our apps
// make them: a master key from PBKDF2, an account key wrapped by the
// stretched master key, an RSA key pair (upstream's SDK still needs one), a
// hybrid key pair (DESIGN.md, "Quantum-safe encryption"), organization keys
// wrapped to each member's hybrid public key (`pq1.`), and values encrypted as
// type 2 (AES-256-CBC with HMAC-SHA256). Everything else in the API tests uses
// stand-ins (tests/api/support.ts), since the server never decrypts anything;
// the stand-ins for hybrid keys and wraps are here too (standInHybrid*), in
// the form the server checks. The test tenants tool (tools/test-tenants)
// makes its accounts, organizations, and items with these too.
import {
  constants,
  createCipheriv,
  createDecipheriv,
  createHash,
  createHmac,
  generateKeyPairSync,
  pbkdf2Sync,
  publicEncrypt,
  randomBytes,
  randomUUID,
  timingSafeEqual,
} from "node:crypto";

import { ml_kem1024_p384 } from "@noble/post-quantum/hybrid.js";
import { type APIRequestContext, expect } from "@playwright/test";

const KDF_ITERATIONS = 600_000;

/** A 64-byte key: 32 bytes for AES-256-CBC, then 32 for HMAC-SHA256. */
export type SymmetricKey = Buffer;

/** A value encrypted with a symmetric key, as upstream's type 2 string. */
export function encrypt(key: SymmetricKey, value: string | Buffer): string {
  const iv = randomBytes(16);
  const cipher = createCipheriv("aes-256-cbc", key.subarray(0, 32), iv);
  const ct = Buffer.concat([cipher.update(value), cipher.final()]);
  const mac = createHmac("sha256", key.subarray(32))
    .update(Buffer.concat([iv, ct]))
    .digest();
  return `2.${iv.toString("base64")}|${ct.toString("base64")}|${mac.toString("base64")}`;
}

/** Opens a type 2 value, checking its MAC first, as the apps do: for reading back what a client saved. */
export function decrypt(key: SymmetricKey, value: string): Buffer {
  const parts = /^2\.([^|]+)\|([^|]+)\|([^|]+)$/.exec(value);
  expect(parts, "a type 2 encrypted value").toBeTruthy();
  const [iv, ct, mac] = parts!.slice(1).map((p) => Buffer.from(p, "base64"));
  const want = createHmac("sha256", key.subarray(32)).update(Buffer.concat([iv, ct])).digest();
  expect(want.length === mac.length && timingSafeEqual(want, mac), "its MAC checks out").toBe(true);
  const decipher = createDecipheriv("aes-256-cbc", key.subarray(0, 32), iv);
  return Buffer.concat([decipher.update(ct), decipher.final()]);
}

/** A value encrypted to an RSA public key (SPKI, DER), as upstream's type 4 string. */
export function encryptTo(publicKey: Buffer, value: Buffer): string {
  const sealed = publicEncrypt(
    {
      key: publicKey,
      format: "der",
      type: "spki",
      padding: constants.RSA_PKCS1_OAEP_PADDING,
      oaepHash: "sha1",
    },
    value,
  );
  return `4.${sealed.toString("base64")}`;
}

// The hybrid wrap (DESIGN.md, "Quantum-safe encryption", "Formats"):
// MLKEM1024-P384 (noble's ml_kem1024_p384) in HPKE's base mode with
// HKDF-SHA384 and AES-256-GCM (Node's), pinned by
// docs/vectors/hybrid-wrap-v1.json.

/** The format byte and the suite (KEM 0x0051, KDF 0x0002, AEAD 0x0002), a wrap's first 7 bytes. */
const HYBRID_SUITE = Buffer.from([0x01, 0x00, 0x51, 0x00, 0x02, 0x00, 0x02]);
/** A hybrid public key's first 3 bytes: format 1, the KEM id. */
const HYBRID_KEY_HEAD = Buffer.from([0x01, 0x00, 0x51]);

/** What a wrap is for: its header's purpose byte, and its name in `info`. */
export const HYBRID_PURPOSES = {
  organizationKey: { byte: 1, name: "organization key" },
  accountRecovery: { byte: 2, name: "account recovery" },
  legacyContact: { byte: 3, name: "legacy contact" },
  signInApproval: { byte: 4, name: "sign-in approval" },
  agentSession: { byte: 5, name: "agent session" },
  trustedDevice: { byte: 6, name: "trusted device" },
} as const;
export type HybridPurpose = keyof typeof HYBRID_PURPOSES;

/** An account's or organization's hybrid key pair: its 32-byte seed, and its 1,668-byte public key. */
export type HybridKeyPair = { seed: Buffer; publicKey: Buffer };

const sha256 = (data: Buffer) => createHash("sha256").update(data).digest();

/** The hybrid key pair a seed makes (a new random seed if none is given). */
export function hybridKeyPair(seed: Buffer = randomBytes(32)): HybridKeyPair {
  const { publicKey } = ml_kem1024_p384.keygen(Uint8Array.from(seed));
  return {
    seed: Buffer.from(seed),
    publicKey: Buffer.concat([HYBRID_KEY_HEAD, Buffer.from(publicKey)]),
  };
}

/** Its private form: format 1, the KEM id, the seed (35 bytes), as a type 2 string under `key`. */
export function sealedHybridPrivateForm(key: SymmetricKey, pair: HybridKeyPair): string {
  return encrypt(key, Buffer.concat([HYBRID_KEY_HEAD, pair.seed]));
}

/** The pair a sealed private form holds. */
export function openHybridPrivateForm(key: SymmetricKey, sealed: string): HybridKeyPair {
  const form = decrypt(key, sealed);
  expect(form.length, "a hybrid private form is 35 bytes").toBe(35);
  expect(form.subarray(0, 3).equals(HYBRID_KEY_HEAD), "format 1, MLKEM1024-P384").toBe(true);
  return hybridKeyPair(form.subarray(3));
}

// HPKE's key schedule (RFC 9180, base mode) with HKDF-SHA384, for this suite.
const HPKE_SUITE_ID = Buffer.concat([Buffer.from("HPKE"), HYBRID_SUITE.subarray(1)]);
const hmac384 = (key: Buffer, data: Buffer) => createHmac("sha384", key).update(data).digest();
const labeledExtract = (salt: Buffer, label: string, ikm: Buffer) =>
  hmac384(salt.length ? salt : Buffer.alloc(48), Buffer.concat([Buffer.from("HPKE-v1"), HPKE_SUITE_ID, Buffer.from(label), ikm]));
function labeledExpand(prk: Buffer, label: string, info: Buffer, length: number): Buffer {
  const labeled = Buffer.concat([Buffer.from([length >> 8, length & 0xff]), Buffer.from("HPKE-v1"), HPKE_SUITE_ID, Buffer.from(label), info]);
  // One HMAC-SHA384 block is enough for the 32-byte key and the 12-byte nonce.
  return hmac384(prk, Buffer.concat([labeled, Buffer.from([1])])).subarray(0, length);
}
function hpkeKeySchedule(sharedSecret: Buffer, info: Buffer) {
  const context = Buffer.concat([
    Buffer.from([0]),
    labeledExtract(Buffer.alloc(0), "psk_id_hash", Buffer.alloc(0)),
    labeledExtract(Buffer.alloc(0), "info_hash", info),
  ]);
  const secret = labeledExtract(sharedSecret, "secret", Buffer.alloc(0));
  return { key: labeledExpand(secret, "key", context, 32), nonce: labeledExpand(secret, "base_nonce", context, 12) };
}

const hybridInfo = (purpose: HybridPurpose) =>
  Buffer.concat([Buffer.from("passbundle wrap v1"), Buffer.from([0]), Buffer.from(HYBRID_PURPOSES[purpose].name)]);
const hybridAad = (header: Buffer, context: string[]) =>
  Buffer.concat([header, Buffer.from([0]), Buffer.from(context.join("\u0000"), "utf8")]);
const hybridHeader = (purpose: HybridPurpose, recipient: Buffer) =>
  Buffer.concat([HYBRID_SUITE, Buffer.from([HYBRID_PURPOSES[purpose].byte]), sha256(recipient)]);

/**
 * Wraps a 64-byte key to a hybrid public key (1,668 bytes) for one purpose
 * and the context of where it will be found: `pq1.` and the base64 of 1,785
 * bytes, as our apps make it.
 */
export function wrapHybrid(recipient: Buffer, purpose: HybridPurpose, context: string[], key: Buffer): string {
  expect(recipient.length, "a hybrid public key is 1,668 bytes").toBe(1668);
  expect(key.length, "a wrap holds a 64-byte key").toBe(64);
  const { sharedSecret, cipherText } = ml_kem1024_p384.encapsulate(Uint8Array.from(recipient.subarray(3)));
  const header = hybridHeader(purpose, recipient);
  const schedule = hpkeKeySchedule(Buffer.from(sharedSecret), hybridInfo(purpose));
  const cipher = createCipheriv("aes-256-gcm", schedule.key, schedule.nonce);
  cipher.setAAD(hybridAad(header, context));
  const sealed = Buffer.concat([cipher.update(key), cipher.final(), cipher.getAuthTag()]);
  return `pq1.${Buffer.concat([header, Buffer.from(cipherText), sealed]).toString("base64")}`;
}

/** Opens a wrap with the reader's own pair, as our apps open one; the test fails if it doesn't open. */
export function openHybrid(reader: HybridKeyPair, wrap: string, purpose: HybridPurpose, context: string[]): Buffer {
  expect(wrap.startsWith("pq1."), "a wrap starts with pq1.").toBe(true);
  const raw = Buffer.from(wrap.slice(4), "base64");
  expect(raw.length, "a wrap is 1,785 bytes").toBe(1785);
  expect(raw.subarray(0, 7).equals(HYBRID_SUITE), "format 1, MLKEM1024-P384, HKDF-SHA384, AES-256-GCM").toBe(true);
  expect(raw[7], "the wrap's purpose").toBe(HYBRID_PURPOSES[purpose].byte);
  expect(raw.subarray(8, 40).equals(sha256(reader.publicKey)), "the wrap names the reader's key").toBe(true);
  const sharedSecret = ml_kem1024_p384.decapsulate(Uint8Array.from(raw.subarray(40, 1705)), Uint8Array.from(reader.seed));
  const schedule = hpkeKeySchedule(Buffer.from(sharedSecret), hybridInfo(purpose));
  const decipher = createDecipheriv("aes-256-gcm", schedule.key, schedule.nonce);
  decipher.setAAD(hybridAad(raw.subarray(0, 40), context));
  decipher.setAuthTag(raw.subarray(1769));
  return Buffer.concat([decipher.update(raw.subarray(1705, 1769)), decipher.final()]);
}

/** An organization's key wrapped to a member, as an owner's or admin's app confirms them. */
export function wrapOrganizationKey(
  member: { userId: string; kem: HybridKeyPair },
  organizationId: string,
  key: SymmetricKey,
): string {
  return wrapHybrid(member.kem.publicKey, "organizationKey", [organizationId, member.userId], key);
}

/**
 * A member's user key wrapped to their organization for account recovery, as
 * their app enrolls them (DESIGN.md, "Account recovery (piece 2)"): purpose 2,
 * bound to the organization's id and the member's user id.
 */
export function wrapForRecovery(
  organization: { id: string; kem: HybridKeyPair },
  userId: string,
  userKey: SymmetricKey,
): string {
  return wrapHybrid(organization.kem.publicKey, "accountRecovery", [organization.id, userId], userKey);
}

/** The user key a member's recovery key holds, as their organization's admins' Recover account opens it. */
export function openForRecovery(
  organization: { id: string; kem: HybridKeyPair },
  userId: string,
  wrap: string,
): SymmetricKey {
  return openHybrid(organization.kem, wrap, "accountRecovery", [organization.id, userId]);
}

/** The organization key a member's own wrap holds, as their apps open it. */
export function openOrganizationKey(
  member: { userId: string; kem: HybridKeyPair },
  organizationId: string,
  wrap: string,
): SymmetricKey {
  return openHybrid(member.kem, wrap, "organizationKey", [organizationId, member.userId]);
}

/**
 * A grantor's user key wrapped to their legacy contact, as the grantor's web
 * vault confirms them or changes its key (DESIGN.md, "Legacy contacts", "On
 * the hybrid wrap"): purpose 3, bound to the emergency access entry's id, the
 * grantor's user id, and the contact's.
 */
export function wrapLegacyContactKey(
  contact: { userId: string; kem: HybridKeyPair },
  emergencyAccessId: string,
  grantorId: string,
  userKey: SymmetricKey,
): string {
  return wrapHybrid(contact.kem.publicKey, "legacyContact", [emergencyAccessId, grantorId, contact.userId], userKey);
}

/** The grantor's user key a legacy contact's wrap holds, as the contact's web vault opens it for View and Takeover. */
export function openLegacyContactKey(
  contact: { userId: string; kem: HybridKeyPair },
  emergencyAccessId: string,
  grantorId: string,
  wrap: string,
): SymmetricKey {
  return openHybrid(contact.kem, wrap, "legacyContact", [emergencyAccessId, grantorId, contact.userId]);
}

/**
 * A stand-in hybrid public key, base64, for API tests: a real key, from a
 * random seed, so an app could still wrap to it.
 */
export function standInHybridPublicKey(): string {
  return hybridKeyPair().publicKey.toString("base64");
}

/**
 * A stand-in for a hybrid key's private form, in the form the server checks
 * (a type 2 string: a 16-byte IV, a 48-byte ciphertext, a 32-byte MAC), which
 * nothing opens.
 */
export function standInHybridPrivateForm(): string {
  return `2.${randomBytes(16).toString("base64")}|${randomBytes(48).toString("base64")}|${randomBytes(32).toString("base64")}`;
}

/**
 * The one stand-in for a wrapped key in API tests: `pq1.` and 1,785 bytes in
 * the form the server checks, the header naming `recipient` (a hybrid public
 * key, base64 or bytes) and the purpose, and random bytes where HPKE's `enc`
 * and ciphertext go. The server can't tell it from a real one; nothing opens it.
 */
export function standInHybridWrap(recipient: string | Buffer, purpose: HybridPurpose = "organizationKey"): string {
  const key = typeof recipient === "string" ? Buffer.from(recipient, "base64") : recipient;
  expect(key.length, "a hybrid public key is 1,668 bytes").toBe(1668);
  return `pq1.${Buffer.concat([hybridHeader(purpose, key), randomBytes(1745)]).toString("base64")}`;
}

/** A new organization's id, made by the app that makes it (DESIGN.md, "Formats"): a random lowercase v4 UUID. */
export function newOrganizationId(): string {
  return randomUUID();
}

/** HKDF-Expand (RFC 5869) for one 32-byte block, as upstream stretches a master key. */
function expand(prk: Buffer, info: string): Buffer {
  return createHmac("sha256", prk)
    .update(Buffer.concat([Buffer.from(info), Buffer.from([1])]))
    .digest();
}

/** An RSA key pair as an account's or organization's: the public key as SPKI, the private key as PKCS #8, both DER. */
export function rsaKeyPair() {
  const { publicKey, privateKey } = generateKeyPairSync("rsa", {
    modulusLength: 2048,
    publicKeyEncoding: { type: "spki", format: "der" },
    privateKeyEncoding: { type: "pkcs8", format: "der" },
  });
  return { publicKey, privateKey };
}

/**
 * What a master password gives, as upstream's apps derive it (PBKDF2, 600,000
 * iterations): the master password hash the apps send, and the stretched
 * master key that wraps the account's own key.
 */
export function masterKeys(email: string, password: string) {
  const masterKey = pbkdf2Sync(password, email, KDF_ITERATIONS, 32, "sha256");
  const passwordHash = pbkdf2Sync(
    masterKey,
    password,
    1,
    32,
    "sha256",
  ).toString("base64");
  const stretched = Buffer.concat([
    expand(masterKey, "enc"),
    expand(masterKey, "mac"),
  ]);
  return { passwordHash, stretched };
}

/** The KDF settings an account made with masterKeys has, as registration sends them. */
export const KDF = { kdf: 0, kdfIterations: KDF_ITERATIONS } as const;

export type RealAccount = {
  email: string;
  /** The master password, as the person types it. */
  password: string;
  /** What the apps send for it: the master password hash. */
  passwordHash: string;
  token: string;
  userId: string;
  /** Its RSA public key (SPKI, DER), which upstream's SDK still needs; nothing is wrapped to it. */
  publicKey: Buffer;
  /** Its hybrid key pair, which organization keys are wrapped to. */
  kem: HybridKeyPair;
  /** The account's own key, for items in its Personal folders. */
  userKey: SymmetricKey;
};

/** A new account with real keys (PBKDF2, 600,000 iterations), signed in. */
export async function realAccount(
  request: APIRequestContext,
  prefix: string,
  email = `${prefix}-${randomUUID().slice(0, 8)}@cli.example.test`,
): Promise<RealAccount> {
  const password = `correct horse ${randomUUID()}`;
  const { passwordHash, stretched } = masterKeys(email, password);
  const userKey = randomBytes(64);
  const { publicKey, privateKey } = rsaKeyPair();
  const kem = hybridKeyPair();

  const verify = await request.post(
    "/identity/accounts/register/send-verification-email",
    {
      data: { email, name: prefix, receiveMarketingEmails: false },
      headers: { Accept: "application/json" },
    },
  );
  expect(verify.status(), await verify.text()).toBe(200);
  const finish = await request.post("/identity/accounts/register/finish", {
    data: {
      email,
      emailVerificationToken: await verify.json(),
      masterPasswordHash: passwordHash,
      masterPasswordHint: null,
      userSymmetricKey: encrypt(stretched, userKey),
      userAsymmetricKeys: {
        publicKey: publicKey.toString("base64"),
        encryptedPrivateKey: encrypt(userKey, privateKey),
      },
      keykeeperKemPublicKey: kem.publicKey.toString("base64"),
      keykeeperKemPrivateKey: sealedHybridPrivateForm(userKey, kem),
      kdf: 0,
      kdfIterations: KDF_ITERATIONS,
    },
  });
  expect(finish.status(), await finish.text()).toBe(200);
  const login = await request.post("/identity/connect/token", {
    form: {
      grant_type: "password",
      username: email,
      password: passwordHash,
      scope: "api offline_access",
      client_id: "web",
      deviceType: "10",
      deviceIdentifier: randomUUID(),
      deviceName: "cli-test",
    },
  });
  expect(login.status(), await login.text()).toBe(200);
  const token = (await login.json()).access_token;
  const profile = await request.get("/api/accounts/profile", {
    headers: { Authorization: `Bearer ${token}` },
  });
  return {
    email,
    password,
    passwordHash,
    token,
    userId: (await profile.json()).id,
    publicKey,
    kem,
    userKey,
  };
}

export type RealOrganization = { id: string; key: SymmetricKey; kem: HybridKeyPair };

const auth = (account: { token: string }) => ({
  Authorization: `Bearer ${account.token}`,
});

/**
 * What making an organization sends besides its name and folders, made as
 * the browser makes it (DESIGN.md, "Formats"): its id, its key wrapped to
 * the owner's hybrid key for that id, its RSA pair (upstream's SDK needs
 * one), and its hybrid pair, the private halves under its key. The same for
 * all three ways to make one (upstream's, a company's own, an MSP's client).
 */
export function newOrganizationKeys(owner: { userId: string; kem: HybridKeyPair }) {
  const id = newOrganizationId();
  const key = randomBytes(64);
  const { publicKey, privateKey } = rsaKeyPair();
  const kem = hybridKeyPair();
  return {
    id,
    key,
    kem,
    rsa: { publicKey, privateKey },
    body: {
      keykeeperId: id,
      key: wrapOrganizationKey(owner, id, key),
      keys: {
        publicKey: publicKey.toString("base64"),
        encryptedPrivateKey: encrypt(key, privateKey),
      },
      keykeeperKemPublicKey: kem.publicKey.toString("base64"),
      keykeeperKemPrivateKey: sealedHybridPrivateForm(key, kem),
    },
  };
}

/** A new organization with a real key, owned by this account. */
export async function realOrganization(
  request: APIRequestContext,
  owner: RealAccount,
  name: string,
): Promise<RealOrganization> {
  const made = newOrganizationKeys(owner);
  const created = await request.post("/api/organizations", {
    headers: auth(owner),
    data: {
      name,
      billingEmail: owner.email,
      collectionName: encrypt(made.key, "Default collection"),
      ...made.body,
      planType: 0,
    },
  });
  expect(created.status(), await created.text()).toBe(200);
  const id = (await created.json()).id;
  expect(id, "the server keeps the id the browser made").toBe(made.id);
  return { id, key: made.key, kem: made.kem };
}

/** A shared folder (collection) of the organization, with an encrypted name. */
export async function realCollection(
  request: APIRequestContext,
  owner: RealAccount,
  org: RealOrganization,
  name: string,
): Promise<string> {
  const created = await request.post(
    `/api/organizations/${org.id}/collections`,
    {
      headers: auth(owner),
      data: { name: encrypt(org.key, name), groups: [], users: [] },
    },
  );
  expect(created.status(), await created.text()).toBe(200);
  return (await created.json()).id;
}

/**
 * Adds an account to the organization as a regular member with these
 * folders (upstream's grant fields, and a folder's grid in `keykeeper` when
 * it isn't a preset), confirmed with the organization's key wrapped to the
 * member's hybrid public key, as an owner's app confirms them. `role` makes it
 * another role instead, such as a custom role (type 4) with its permissions.
 */
export async function realMember(
  request: APIRequestContext,
  owner: RealAccount,
  org: RealOrganization,
  member: RealAccount,
  collections: {
    id: string;
    readOnly: boolean;
    hidePasswords: boolean;
    manage: boolean;
    keykeeper?: Record<string, boolean>;
  }[],
  role: { type: number; permissions: Record<string, boolean> } = { type: 2, permissions: {} },
): Promise<string> {
  const invited = await request.post(
    `/api/organizations/${org.id}/users/invite`,
    {
      headers: auth(owner),
      data: {
        emails: [member.email],
        type: role.type,
        collections,
        groups: [],
        accessSecretsManager: false,
        permissions: role.permissions,
      },
    },
  );
  expect(invited.status(), await invited.text()).toBe(200);
  const listed = await request.get(`/api/organizations/${org.id}/users`, {
    headers: auth(owner),
  });
  const membership = (await listed.json()).data.find(
    (m: { email: string }) => m.email === member.email,
  );
  expect(membership, `membership for ${member.email}`).toBeTruthy();
  const confirmed = await request.post(
    `/api/organizations/${org.id}/users/${membership.id}/confirm`,
    {
      headers: auth(owner),
      data: { key: wrapOrganizationKey(member, org.id, org.key) },
    },
  );
  expect(confirmed.status(), await confirmed.text()).toBe(200);
  return membership.id;
}

export type LoginValues = {
  name: string;
  username: string;
  password: string;
  uri: string;
  totp?: string;
};

function loginBody(
  org: RealOrganization,
  owner: RealAccount,
  values: LoginValues,
) {
  return {
    type: 1,
    organizationId: org.id,
    encryptedFor: owner.userId,
    name: encrypt(org.key, values.name),
    notes: null,
    favorite: false,
    reprompt: 0,
    fields: [],
    login: {
      username: encrypt(org.key, values.username),
      password: encrypt(org.key, values.password),
      totp: values.totp ? encrypt(org.key, values.totp) : null,
      uris: [{ uri: encrypt(org.key, values.uri), match: null }],
    },
  };
}

/** A login in one of the organization's folders (or several), encrypted with its key. */
export async function realLogin(
  request: APIRequestContext,
  owner: RealAccount,
  org: RealOrganization,
  collectionId: string | string[],
  values: LoginValues,
): Promise<string> {
  const created = await request.post("/api/ciphers/create", {
    headers: auth(owner),
    data: {
      cipher: loginBody(org, owner, values),
      collectionIds: Array.isArray(collectionId) ? collectionId : [collectionId],
    },
  });
  expect(created.status(), await created.text()).toBe(200);
  return (await created.json()).id;
}

/**
 * A login in the account's own Personal items, encrypted with its own key;
 * `reprompt` 1 marks it "Master password re-prompt".
 */
export async function realPersonalLogin(
  request: APIRequestContext,
  account: RealAccount,
  values: LoginValues,
  { reprompt = 0 }: { reprompt?: 0 | 1 } = {},
): Promise<string> {
  const key = account.userKey;
  const created = await request.post("/api/ciphers", {
    headers: auth(account),
    data: {
      type: 1,
      organizationId: null,
      encryptedFor: account.userId,
      name: encrypt(key, values.name),
      notes: null,
      favorite: false,
      reprompt,
      fields: [],
      login: {
        username: encrypt(key, values.username),
        password: encrypt(key, values.password),
        totp: null,
        uris: [{ uri: encrypt(key, values.uri), match: null }],
      },
    },
  });
  expect(created.status(), await created.text()).toBe(200);
  return (await created.json()).id;
}

/** An item of any kind in one of the organization's folders: each value of its part, and its fields, encrypted. */
export async function realItem(
  request: APIRequestContext,
  owner: RealAccount,
  org: RealOrganization,
  collectionId: string,
  item: {
    type: number;
    name: string;
    part?: string;
    values?: Record<string, string>;
    fields?: { name: string; value: string; type: number }[];
  },
): Promise<string> {
  const cipher: Record<string, unknown> = {
    type: item.type,
    organizationId: org.id,
    encryptedFor: owner.userId,
    name: encrypt(org.key, item.name),
    notes: null,
    favorite: false,
    reprompt: 0,
    fields: (item.fields ?? []).map((f) => ({
      name: encrypt(org.key, f.name),
      value: encrypt(org.key, f.value),
      type: f.type,
      linkedId: null,
    })),
  };
  if (item.type === 2) {
    cipher.secureNote = { type: 0 };
  }
  if (item.part != null) {
    cipher[item.part] = Object.fromEntries(
      Object.entries(item.values ?? {}).map(([k, v]) => [k, encrypt(org.key, v)]),
    );
  }
  const created = await request.post("/api/ciphers/create", {
    headers: auth(owner),
    data: { cipher, collectionIds: [collectionId] },
  });
  expect(created.status(), await created.text()).toBe(200);
  return (await created.json()).id;
}

/** Saves new values for a login, as an edit in an app does (its last version goes to history). */
export async function editLogin(
  request: APIRequestContext,
  owner: RealAccount,
  org: RealOrganization,
  id: string,
  values: LoginValues,
): Promise<void> {
  const current = await request.get(`/api/ciphers/${id}`, {
    headers: auth(owner),
  });
  const revisionDate = (await current.json()).revisionDate;
  const saved = await request.put(`/api/ciphers/${id}`, {
    headers: auth(owner),
    data: {
      ...loginBody(org, owner, values),
      lastKnownRevisionDate: revisionDate,
    },
  });
  expect(saved.status(), await saved.text()).toBe(200);
}

/** The account's API key (client_credentials), as its account settings show it. */
export async function apiKey(request: APIRequestContext, account: RealAccount) {
  const answer = await request.post("/api/accounts/api-key", {
    headers: auth(account),
    data: { masterPasswordHash: account.passwordHash },
  });
  expect(answer.status(), await answer.text()).toBe(200);
  return {
    clientId: `user.${account.userId}`,
    clientSecret: (await answer.json()).apiKey as string,
  };
}
