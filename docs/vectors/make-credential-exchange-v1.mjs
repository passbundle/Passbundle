// Makes docs/vectors/credential-exchange-v1.json:
//
//   node docs/vectors/make-credential-exchange-v1.mjs > docs/vectors/credential-exchange-v1.json
//
// Items handed over by another app on the phone, in the FIDO Alliance's
// Credential Exchange Format 1.0 (DESIGN.md, "Straight from another app on
// the phone"):
//
// - `passkeys`: a private key as an app may write it, what the vault keeps
//   for it, and an assertion signed with it after the import;
// - `refusedPasskeys`: ones that must not come in;
// - `documents`: one with an item of every type, as the standard spells it
//   (`standard`) and as Apple's own encoder in iOS 26 does (`apple`), each
//   with the items it must come in as and what's counted as left out.
//
// Plain Node only, independently of the core (Rust). Every input is fixed, so
// this file comes out the same every time. The keys are made up, or the
// published test keys of RFC 6979 (A.2.5) and RFC 8032 (7.1).
import { createHash, createPrivateKey, createPublicKey, verify } from "node:crypto";

import { publicKey, sign } from "./rfc6979-p256.mjs";

const hex = (text) => Buffer.from(text.replace(/\s+/g, ""), "hex");
const b64url = (buffer) => Buffer.from(buffer).toString("base64url");
const b64 = (buffer) => Buffer.from(buffer).toString("base64");
const sha256 = (...parts) => {
  const h = createHash("sha256");
  for (const part of parts) h.update(part);
  return h.digest();
};
const counted = (start, length) => Buffer.from(Array.from({ length }, (_, i) => (start + i) & 0xff));

// --- DER, by hand -----------------------------------------------------------

const der = (tag, ...parts) => {
  const body = Buffer.concat(parts);
  const length =
    body.length < 0x80
      ? [body.length]
      : body.length < 0x100
        ? [0x81, body.length]
        : [0x82, body.length >> 8, body.length & 0xff];
  return Buffer.concat([Buffer.from([tag, ...length]), body]);
};
const ecPublicKey = hex("06072a8648ce3d0201");
const prime256v1 = hex("06082a8648ce3d030107");
const secp384r1 = hex("06052b81040022");

// PKCS#8 (RFC 5208) around SEC1's ECPrivateKey (RFC 5915), with the key's
// public half or without it, and with the curve named twice, as some write it.
const pkcs8 = (d, { curve = prime256v1, point, curveAgain = false } = {}) =>
  der(
    0x30,
    hex("020100"),
    der(0x30, ecPublicKey, curve),
    der(
      0x04,
      der(
        0x30,
        hex("020101"),
        der(0x04, d),
        curveAgain ? der(0xa0, curve) : Buffer.alloc(0),
        point ? der(0xa1, der(0x03, Buffer.from([0]), point)) : Buffer.alloc(0),
      ),
    ),
  );
const pointOf = (d) => {
  const { x, y } = publicKey(d);
  return Buffer.concat([Buffer.from([4]), x, y]);
};
const spki = (point) => der(0x30, der(0x30, ecPublicKey, prime256v1), der(0x03, Buffer.from([0]), point));
const ed25519 = (seed) => Buffer.concat([hex("302e020100300506032b657004220420"), seed]);

// --- Passkeys ---------------------------------------------------------------

const rfc6979 = hex("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721");
const other = counted(0x21, 32);

/** What the vault keeps for a passkey, and an assertion with it. */
const kept = (d, { credentialId, rpId, userHandle, username, userDisplayName }) => {
  const point = pointOf(d);
  const full = pkcs8(d, { point });
  // OpenSSL reads the document, and finds the same public half in it.
  const read = createPublicKey(createPrivateKey({ key: full, format: "der", type: "pkcs8" }));
  if (!read.export({ format: "der", type: "spki" }).equals(spki(point))) throw new Error("not its public half");
  // Present, eligible for backup, and backed up; a counter of 0.
  const authenticatorData = Buffer.concat([sha256(rpId), Buffer.from([0x19, 0, 0, 0, 0])]);
  const clientDataHash = counted(0x40, 32);
  const { der: signature } = sign(d, Buffer.concat([authenticatorData, clientDataHash]));
  if (!verify("sha256", Buffer.concat([authenticatorData, clientDataHash]), read, signature)) throw new Error("not its signature");
  return {
    stored: {
      credentialId: `b64.${b64url(credentialId)}`,
      keyType: "public-key",
      keyAlgorithm: "ECDSA",
      keyCurve: "P-256",
      keyValue: b64url(full),
      rpId,
      userHandle: b64url(userHandle),
      userName: username,
      counter: "0",
      userDisplayName,
      discoverable: "true",
    },
    assertion: {
      publicKey: b64url(spki(point)),
      clientDataHash: b64url(clientDataHash),
      authenticatorData: b64url(authenticatorData),
      signature: b64url(signature),
    },
  };
};
const passkey = (key, { credentialId, rpId, userHandle, username, userDisplayName }, encode = b64url) => ({
  type: "passkey",
  credentialId: encode(credentialId),
  rpId,
  username,
  userDisplayName,
  userHandle: encode(userHandle),
  key: encode(key),
});

const ana = {
  credentialId: hex("fbefff00112233445566778899aabbcc"),
  rpId: "harbor-books.test",
  userHandle: counted(0xf0, 20),
  username: "ana@example.test",
  userDisplayName: "Ana Example",
};
const passkeys = [
  ["with its public half", passkey(pkcs8(rfc6979, { point: pointOf(rfc6979) }), ana)],
  ["without it", passkey(pkcs8(rfc6979), ana)],
  ["with the curve named twice", passkey(pkcs8(rfc6979, { point: pointOf(rfc6979), curveAgain: true }), ana)],
  ["in the other base64, padded", passkey(pkcs8(rfc6979), ana, b64)],
].map(([name, credential]) => ({ name, credential, ...kept(rfc6979, ana) }));

const good = pkcs8(rfc6979, { point: pointOf(rfc6979) });
const refusedPasskeys = [
  ["an Ed25519 key", passkey(ed25519(counted(1, 32)), ana)],
  ["a P-384 key", passkey(pkcs8(counted(1, 48), { curve: secp384r1 }), ana)],
  ["another key's public half", passkey(pkcs8(rfc6979, { point: pointOf(other) }), ana)],
  ["a private key of zero", passkey(pkcs8(Buffer.alloc(32)), ana)],
  ["a public key", passkey(spki(pointOf(rfc6979)), ana)],
  ["half a document", passkey(good.subarray(0, 60), ana)],
  ["more after the document", passkey(Buffer.concat([good, Buffer.from([0])]), ana)],
  ["no key", passkey(Buffer.alloc(0), ana)],
  ["a key that isn't base64", { ...passkey(good, ana), key: "not base64!" }],
  ["an empty credential ID", passkey(good, { ...ana, credentialId: Buffer.alloc(0) })],
  ["a credential ID too long", passkey(good, { ...ana, credentialId: counted(0, 1024) })],
  ["no site", passkey(good, { ...ana, rpId: "" })],
  ["an address for a site", passkey(good, { ...ana, rpId: "https://harbor-books.test/" })],
  ["a user handle that isn't base64", { ...passkey(good, ana), userHandle: "%" }],
].map(([name, credential]) => ({ name, credential }));

// --- A document with an item of every type ----------------------------------

const field = (fieldType, value, label) => ({ fieldType, value, ...(label ? { label } : {}) });
const text = (value, label) => field("string", value, label);
const hidden = (value, label) => field("concealed-string", value, label);
const id = (n) => b64url(Buffer.from([0xfb, 0xf0, n]));

const bea = { ...ana, credentialId: counted(0x10, 32), username: "bea", userDisplayName: "Bea" };
// RFC 8032, 7.1, test 1.
const sshSeed = hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
const sshPublic = hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");

const items = [
  {
    id: id(1),
    creationAt: 1705142400,
    modifiedAt: 1705228800,
    title: "Harbor Books",
    subtitle: "ana@example.test",
    favorite: true,
    scope: {
      urls: ["https://harbor-books.test/sign-in", "https://shop.harbor-books.test"],
      androidApps: [
        {
          bundleId: "test.harborbooks.app",
          certificate: { fingerprint: b64url(counted(1, 32)), hashAlg: "sha256" },
          name: "Harbor Books",
        },
      ],
    },
    credentials: [
      { type: "basic-auth", username: text("ana@example.test", "Email"), password: hidden('p"a\\ss \u00e9\u{1f511}', "Password") },
      { type: "totp", secret: "JBSWY3DPEHPK3PXP", period: 30, digits: 6, algorithm: "sha1" },
      passkey(pkcs8(rfc6979), ana),
      { type: "note", content: text("The shop on the pier.\nAsk for Sam.") },
      {
        type: "custom-fields",
        label: "Card",
        fields: [
          text("12-345", "Member number"),
          hidden("0042", "PIN"),
          field("boolean", "true", "Newsletter"),
          field("something-new", "kept, and hidden", "New kind"),
          text("no name of its own"),
          hidden("{}", "Keykeeper.Fill "),
        ],
      },
    ],
    tags: ["reading", "shops"],
  },
  {
    id: id(2),
    title: "Two people",
    scope: { urls: ["https://two.example.test"], androidApps: [] },
    credentials: [
      { type: "basic-auth", username: text("first"), password: hidden("one") },
      { type: "basic-auth", username: text("second"), password: hidden("two") },
      passkey(pkcs8(other, { point: pointOf(other) }), bea),
      passkey(pkcs8(rfc6979), { ...bea, credentialId: counted(0x50, 16), username: "cid", userDisplayName: "Cid" }),
      { type: "totp", secret: "GEZDGNBVGY3TQOJQ", period: 60, digits: 8, algorithm: "sha512", username: "first person", issuer: "Two & Co" },
    ],
  },
  { id: id(3), title: "", credentials: [passkey(pkcs8(rfc6979), { ...ana, credentialId: counted(0x70, 16), rpId: "only-a-passkey.test" })] },
  {
    id: id(4),
    title: "Visa",
    scope: { urls: ["https://bank.example.test"], androidApps: [] },
    credentials: [
      {
        type: "credit-card",
        number: hidden("4111111111111111"),
        fullName: text("Ana Example"),
        cardType: text("visa"),
        verificationNumber: hidden("123"),
        pin: hidden("9876"),
        expiryDate: field("year-month", "2029-07"),
        validFrom: field("year-month", "2024-02"),
      },
      { type: "note", content: text("Joint account") },
    ],
    tags: ["money"],
  },
  {
    id: id(5),
    title: "Me",
    credentials: [
      {
        type: "person-name",
        title: text("Dr"),
        given: text("Ana"),
        givenInformal: text("Annie"),
        given2: text("Maria"),
        surnamePrefix: text("van der"),
        surname: text("Example"),
        surname2: text("Lopez"),
        credentials: text("PhD"),
        generation: text("III"),
      },
      {
        type: "address",
        streetAddress: text("1 Pier Road\nFlat 2\nThe Back\nDoor 3"),
        postalCode: text("99201"),
        city: text("Spokane"),
        territory: field("subdivision-code", "US-WA"),
        country: field("country-code", "US"),
        tel: text("+1 509 555 0100"),
      },
      { type: "address", streetAddress: text("2 Hill Street"), city: text("London"), country: field("country-code", "GB") },
    ],
  },
  {
    id: id(6),
    title: "Passport",
    credentials: [
      {
        type: "passport",
        issuingCountry: field("country-code", "US"),
        passportType: text("P"),
        passportNumber: text("A12345678"),
        nationalIdentificationNumber: text("ID99"),
        nationality: text("American"),
        fullName: text("Ana Maria Example"),
        birthDate: field("date", "1990-04-15"),
        birthPlace: text("Spokane"),
        sex: text("F"),
        issueDate: field("date", "2020-01-01"),
        expiryDate: field("date", "2030-01-01"),
        issuingAuthority: text("Department of State"),
      },
    ],
  },
  {
    id: id(7),
    title: "License",
    credentials: [
      {
        type: "drivers-license",
        fullName: text("Ana Example"),
        birthDate: field("date", "1990-04-15"),
        issueDate: field("date", "2021-02-03"),
        expiryDate: field("date", "2031-02-03"),
        issuingAuthority: text("Department of Licensing"),
        territory: field("subdivision-code", "US-WA"),
        country: field("country-code", "US"),
        licenseNumber: text("WDL123"),
        licenseClass: text("C"),
      },
    ],
  },
  {
    id: id(8),
    title: "Social Security",
    credentials: [{ type: "identity-document", issuingCountry: field("country-code", "US"), identificationNumber: text("078-05-1120") }],
  },
  {
    id: id(9),
    title: "Health card",
    credentials: [
      {
        type: "identity-document",
        issuingCountry: field("country-code", "NL"),
        documentNumber: text("H-1"),
        identificationNumber: text("123456782"),
        nationality: text("Dutch"),
        fullName: text("Ana"),
      },
    ],
  },
  {
    id: id(10),
    title: "Deploy key",
    credentials: [
      {
        type: "ssh-key",
        keyType: "ssh-ed25519",
        privateKey: b64url(ed25519(sshSeed)),
        keyComment: "deploy@example.test",
        creationDate: field("date", "2025-01-01"),
        expiryDate: field("date", "2027-01-01"),
        keyGenerationSource: text("ssh-keygen"),
      },
    ],
  },
  {
    id: id(11),
    title: "Home Wi-Fi",
    credentials: [
      {
        type: "wifi",
        ssid: text("Harbor 5G"),
        networkSecurityType: field("wifi-network-security-type", "wpa2-personal"),
        passphrase: hidden("correct horse"),
        hidden: field("boolean", "true"),
      },
    ],
  },
  {
    id: id(12),
    title: "Maps",
    credentials: [
      {
        type: "api-key",
        key: hidden("k-123"),
        username: text("ana"),
        keyType: text("Bearer"),
        url: text("https://api.example.test"),
        validFrom: field("date", "2025-01-01"),
        expiryDate: field("date", "2026-01-01"),
      },
    ],
  },
  { id: id(13), title: "Alarm", credentials: [{ type: "note", content: text("Press 4, then hash.") }] },
  { id: id(14), title: "Made earlier", credentials: [{ type: "generated-password", password: "KozyS!cf" }] },
  // What can't come in, each counted.
  { id: id(15), title: "Nothing in it", credentials: [] },
  {
    id: id(16),
    title: "Left out",
    credentials: [
      { type: "item-reference", reference: { item: id(1) } },
      { type: "totp", secret: "not base32!", period: 30, digits: 6, algorithm: "sha1" },
      { type: "ssh-key", keyType: "ecdsa-sha2-nistp256", privateKey: b64url(pkcs8(rfc6979)) },
      passkey(ed25519(counted(1, 32)), ana),
    ],
  },
];
// Only the standard's: Apple's types have no place for these.
const onlyStandard = {
  id: id(17),
  title: "More",
  credentials: [
    { type: "file", id: id(90), name: "scan.pdf", decryptedSize: 21, integrityHash: b64url(sha256("this is a sample file")) },
    { type: "from-the-future", value: "?" },
    { type: "totp", secret: "JBSWY3DPEHPK3PXP", period: 30, digits: 6, algorithm: "sha3" },
  ],
  extensions: [
    { name: "shared", accessors: [{ type: "user", accountId: id(91), name: "bea", permissions: ["read"] }] },
    { name: "exporter.example.test/VaultType", kind: 3 },
  ],
};
const beside = {
  fido2Extensions: {
    hmacCredentials: { algorithm: "hmac-sha256", credWithUV: b64url(counted(1, 32)), credWithoutUV: b64url(counted(2, 32)) },
  },
};

const collections = (sub) => [
  {
    id: id(40),
    creationAt: 1705142400,
    title: "Shops",
    items: [{ item: id(1) }, { item: id(99) }],
    [sub]: [{ id: id(41), title: "Online / web", items: [{ item: id(2) }, { item: id(1) }] }],
  },
];
const document = (list, sub, name) => ({
  version: { major: 1, minor: 0 },
  exporterRpId: "exporter.example.test",
  exporterDisplayName: name,
  timestamp: 1705228800,
  accounts: [{ id: id(0), username: "ana", email: "ana@example.test", fullName: "Ana Example", collections: collections(sub), items: list }],
});

// As Apple's encoder writes the same items: base32 with its padding, an SSH
// key in the other base64, and no extensions.
const likeApple = items.map((item) => ({
  ...item,
  credentials: item.credentials.map((c) =>
    c.type === "totp"
      ? { ...c, secret: c.secret.includes("!") ? "" : c.secret.padEnd(Math.ceil(c.secret.length / 8) * 8, "=") }
      : c.type === "ssh-key"
        ? { ...c, privateKey: b64(Buffer.from(c.privateKey, "base64url")) }
        : c,
  ),
}));
const standard = [
  // The secret some sites use to unlock data, beside a passkey's key.
  ...items.map((item) => (item.id === id(3) ? { ...item, credentials: item.credentials.map((c) => ({ ...c, ...beside })) } : item)),
  onlyStandard,
];

// --- What they come in as ---------------------------------------------------

const sshString = (bytes) => {
  const length = Buffer.alloc(4);
  length.writeUInt32BE(bytes.length);
  return Buffer.concat([length, bytes]);
};
const sshBlob = Buffer.concat([sshString(Buffer.from("ssh-ed25519")), sshString(sshPublic)]);
const sshFile = () => {
  const check = sha256(sshBlob).subarray(0, 4);
  let inner = Buffer.concat([check, check, sshBlob, sshString(Buffer.concat([sshSeed, sshPublic])), sshString(Buffer.alloc(0))]);
  for (let pad = 1; inner.length % 8; pad++) inner = Buffer.concat([inner, Buffer.from([pad])]);
  const none = sshString(Buffer.from("none"));
  const file = Buffer.concat([
    Buffer.from("openssh-key-v1\0"), none, none, sshString(Buffer.alloc(0)), hex("00000001"), sshString(sshBlob), sshString(inner),
  ]);
  const lines = b64(file).match(/.{1,70}/g).join("\n");
  return `-----BEGIN OPENSSH PRIVATE KEY-----\n${lines}\n-----END OPENSSH PRIVATE KEY-----\n`;
};
const stored = (d, who) => kept(d, who).stored;
// Fields: [name, value, upstream's type: 0 text, 1 hidden, 2 yes or no].
const expected = [
  {
    type: 1,
    name: "Harbor Books",
    folder: "Shops",
    favorite: true,
    username: "ana@example.test",
    password: 'p"a\\ss \u00e9\u{1f511}',
    totp: "JBSWY3DPEHPK3PXP",
    // A passkey's site is always among its login's websites.
    uris: [
      "https://harbor-books.test/sign-in",
      "https://shop.harbor-books.test",
      "androidapp://test.harborbooks.app",
      "https://harbor-books.test",
    ],
    passkeys: [stored(rfc6979, ana)],
    notes: "The shop on the pier.\nAsk for Sam.\nTags: Shops/Online - web, reading, shops",
    fields: [
      ["Member number", "12-345", 0],
      ["PIN", "0042", 1],
      ["Newsletter", "true", 2],
      ["New kind", "kept, and hidden", 1],
      ["Card", "no name of its own", 0],
      ["Imported Keykeeper.Fill", "{}", 1],
    ],
  },
  {
    type: 1,
    name: "Two people",
    folder: "Shops/Online - web",
    username: "first",
    password: "one",
    totp: "otpauth://totp/Two%20%26%20Co:first%20person?secret=GEZDGNBVGY3TQOJQ&issuer=Two%20%26%20Co&algorithm=SHA512&digits=8&period=60",
    uris: ["https://two.example.test"],
  },
  { type: 1, name: "Two people", folder: "Shops/Online - web", username: "second", password: "two", uris: ["https://two.example.test"] },
  // A passkey joins a login only for the same account and site: bea's and
  // cid's are logins of their own, on harbor-books.test.
  {
    type: 1,
    name: "Two people",
    folder: "Shops/Online - web",
    username: "bea",
    uris: ["https://harbor-books.test"],
    passkeys: [stored(other, bea)],
  },
  {
    type: 1,
    name: "Two people",
    folder: "Shops/Online - web",
    username: "cid",
    uris: ["https://harbor-books.test"],
    passkeys: [stored(rfc6979, { ...bea, credentialId: counted(0x50, 16), username: "cid", userDisplayName: "Cid" })],
  },
  {
    type: 1,
    name: "only-a-passkey.test",
    username: "ana@example.test",
    uris: ["https://only-a-passkey.test"],
    passkeys: [stored(rfc6979, { ...ana, credentialId: counted(0x70, 16), rpId: "only-a-passkey.test" })],
  },
  {
    type: 3,
    name: "Visa",
    folder: "money",
    notes: "Joint account",
    card: { cardholderName: "Ana Example", brand: "Visa", number: "4111111111111111", expMonth: "7", expYear: "2029", code: "123" },
    fields: [
      ["PIN", "9876", 1],
      ["Valid from", "2024-02", 0],
      ["Website", "https://bank.example.test", 0],
    ],
  },
  {
    type: 4,
    name: "Me",
    identity: {
      title: "Dr",
      firstName: "Ana",
      middleName: "Maria",
      lastName: "van der Example Lopez",
      address1: "1 Pier Road",
      address2: "Flat 2",
      address3: "The Back, Door 3",
      city: "Spokane",
      state: "WA",
      postalCode: "99201",
      country: "US",
      phone: "+1 509 555 0100",
    },
    fields: [
      ["Nickname", "Annie", 0],
      ["Letters after the name", "PhD", 0],
      ["Suffix", "III", 0],
    ],
  },
  { type: 4, name: "Me", identity: { address1: "2 Hill Street", city: "London", country: "GB" } },
  {
    type: 4,
    name: "Passport",
    identity: { firstName: "Ana", middleName: "Maria", lastName: "Example", country: "US", passportNumber: "A12345678" },
    fields: [
      ["Passport type", "P", 0],
      ["National ID number", "ID99", 1],
      ["Nationality", "American", 0],
      ["Date of birth", "1990-04-15", 0],
      ["Place of birth", "Spokane", 0],
      ["Sex", "F", 0],
      ["Issue date", "2020-01-01", 0],
      ["Expiration date", "2030-01-01", 0],
      ["Issuing authority", "Department of State", 0],
    ],
  },
  {
    type: 4,
    name: "License",
    identity: { firstName: "Ana", lastName: "Example", state: "WA", country: "US", licenseNumber: "WDL123" },
    fields: [
      ["Date of birth", "1990-04-15", 0],
      ["Issue date", "2021-02-03", 0],
      ["Expiration date", "2031-02-03", 0],
      ["Issuing authority", "Department of Licensing", 0],
      ["License class", "C", 0],
    ],
  },
  { type: 4, name: "Social Security", identity: { country: "US", ssn: "078-05-1120" } },
  {
    type: 4,
    name: "Health card",
    identity: { firstName: "Ana", country: "NL" },
    fields: [
      ["Document number", "H-1", 1],
      ["ID number", "123456782", 1],
      ["Nationality", "Dutch", 0],
    ],
  },
  {
    type: 5,
    name: "Deploy key",
    sshKey: {
      privateKey: sshFile(),
      publicKey: `ssh-ed25519 ${b64(sshBlob)}`,
      keyFingerprint: `SHA256:${b64(sha256(sshBlob)).replace(/=+$/, "")}`,
    },
    fields: [
      ["Comment", "deploy@example.test", 0],
      ["Created", "2025-01-01", 0],
      ["Expires", "2027-01-01", 0],
      ["Made with", "ssh-keygen", 0],
    ],
  },
  {
    type: 2,
    name: "Home Wi-Fi",
    fields: [
      ["Network name", "Harbor 5G", 0],
      ["Password", "correct horse", 1],
      ["Security type", "WPA2 Personal", 0],
      ["Hidden network", "true", 2],
      ["keykeeper.template", '{"id":"wifi","name":"Wi-Fi network","v":1}', 0],
    ],
  },
  {
    type: 2,
    name: "Maps",
    fields: [
      ["Key", "k-123", 1],
      ["Service URL", "https://api.example.test", 0],
      ["Username", "ana", 0],
      ["Type", "Bearer", 0],
      ["Valid from", "2025-01-01", 0],
      ["Expires", "2026-01-01", 0],
      ["keykeeper.template", '{"id":"api-key","name":"API key","v":1,"types":{"Service URL":"url"}}', 0],
    ],
  },
  { type: 2, name: "Alarm", notes: "Press 4, then hash." },
  { type: 1, name: "Made earlier", password: "KozyS!cf" },
];
const leftOut = { empty: 1, link: 1, codeUnreadable: 1, sshKeyUnreadable: 1, passkeyUnreadable: 1 };

process.stdout.write(
  `${JSON.stringify(
    {
      about: "The FIDO Alliance's Credential Exchange Format 1.0, read into PassBundle's items. Made by make-credential-exchange-v1.mjs; every key is made up or a published test key.",
      passkeys,
      refusedPasskeys,
      documents: {
        standard: {
          document: document(standard, "subCollections", "Another app"),
          items: expected,
          leftOut: { ...leftOut, codeUnreadable: 2, passkeyExtras: 1, attachment: 1, unknownKind: 1, shared: 1, extra: 1 },
        },
        apple: { document: document(likeApple, "subcollections", "Passwords"), items: expected, leftOut },
      },
    },
    null,
    2,
  )}\n`,
);
