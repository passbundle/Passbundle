// Changing an account's encryption key saves everything or nothing, and so
// does an import (DESIGN.md, "Key changes and imports: everything or
// nothing"). The key changes here use real keys, so each part of the account
// says which user key opens it: the one before the change, or the new one.
// They run on a server of their own that sends email, since account recovery
// needs it.
import { type ChildProcess, spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { type APIRequestContext, expect, request as apiRequest, test } from "@playwright/test";

import { keyChangeServerPort } from "../../paths.mjs";
import { inviteParams, waitForMessage } from "../mail/mailbox";
import {
  decrypt,
  encrypt,
  encryptTo,
  masterKeys,
  type RealAccount,
  realAccount,
  type RealOrganization,
  realOrganization,
  realPersonalLogin,
  type SymmetricKey,
  openForRecovery,
  openHybridPrivateForm,
  openLegacyContactKey,
  openOrganizationKey,
  standInHybridPublicKey,
  wrapForRecovery,
  wrapHybrid,
  wrapLegacyContactKey,
  wrapOrganizationKey,
} from "../support/vault-crypto";

import { type Account, Api, encString } from "./support";

const PERSONAL_OWNERSHIP = 5;
const RESET_PASSWORD = 8;

const POLICY_REFUSAL =
  "Due to an Enterprise Policy, you are restricted from saving items to your personal vault.";

// What the server says when a legacy contact's key isn't a quantum-safe wrap
// to the contact's current key (passbundle-server, keykeeper_hybrid.rs).
const RSA_WRAP = "This server doesn't take keys shared with RSA. Update the app, then try again.";
const OTHER_KEY = "That shared key isn't for this person's current key. Reload, then try again.";
const OTHER_PURPOSE = "That shared key was made for something else. Update the app, then try again.";

const e2eDir = path.join(path.dirname(fileURLToPath(import.meta.url)), "../..");

async function ok(result: Promise<{ status: number; body: any }>) {
  const { status, body } = await result;
  expect(status, JSON.stringify(body)).toBe(200);
  return body;
}

/** Which of the two user keys opens a value. */
function openedBy(value: string, old: SymmetricKey, next: SymmetricKey): "old" | "new" | "neither" {
  const opens = (key: SymmetricKey) => {
    try {
      decrypt(key, value);
      return true;
    } catch {
      return false;
    }
  };
  return opens(next) ? "new" : opens(old) ? "old" : "neither";
}

const which = (key: Buffer, old: SymmetricKey, next: SymmetricKey) =>
  key.equals(next) ? "new" : key.equals(old) ? "old" : "neither";

test.describe("changing the key of a member of an organization that removes the individual vault", () => {
  let server: ChildProcess;
  let dataDir: string;
  let http: APIRequestContext;
  let api: Api;

  test.beforeAll(async () => {
    dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "keykeeper-e2e-key-change-"));
    server = spawn(process.execPath, ["server.mjs"], {
      cwd: e2eDir,
      env: { ...process.env, KK_PORT: keyChangeServerPort, KK_DATA_DIR: dataDir, KK_MAIL: "1" },
      stdio: "ignore",
    });
    http = await apiRequest.newContext({
      baseURL: `https://127.0.0.1:${keyChangeServerPort}`,
      ignoreHTTPSErrors: true,
    });
    await expect
      .poll(async () => (await http.get("/alive").catch(() => null))?.status() ?? 0, { timeout: 60_000 })
      .toBe(200);
    api = new Api(http);
  });

  test.afterAll(async () => {
    await http?.dispose();
    const exited = new Promise((resolve) => server.once("exit", resolve));
    server.kill("SIGTERM");
    await exited;
    fs.rmSync(dataDir, { recursive: true, force: true });
  });

  type Member = {
    member: RealAccount;
    owner: RealAccount;
    contact: RealAccount;
    org: RealOrganization;
    membershipId: string;
    legacyId: string;
  };

  /**
   * A member with two logins (one with a file whose key is under the user
   * key, one with an item key of its own), a folder, a Send, synced settings,
   * a legacy contact, and account recovery, whose organization then turns on
   * "Remove individual vault".
   */
  async function memberWithEverything(name: string): Promise<Member> {
    const orgName = `Key Change ${name}`;
    const owner = await realAccount(http, `${name}-owner`);
    const member = await realAccount(http, `${name}-member`);
    const contact = await realAccount(http, `${name}-contact`);
    const org = await realOrganization(http, owner, orgName);

    await ok(
      api.call(owner, "POST", `/api/organizations/${org.id}/users/invite`, {
        emails: [member.email],
        type: 2,
        collections: [],
        groups: [],
        permissions: {},
      }),
    );
    const invitation = inviteParams(await waitForMessage(member.email, new RegExp(`Join ${orgName}`)));
    const membershipId = invitation.get("organizationUserId")!;
    const users = `/api/organizations/${org.id}/users`;
    await ok(api.call(member, "POST", `${users}/${membershipId}/accept`, { token: invitation.get("token") }));
    await ok(api.call(owner, "POST", `${users}/${membershipId}/confirm`, { key: wrapOrganizationKey(member, org.id, org.key) }));

    const policy = (type: number, data: unknown) =>
      ok(api.call(owner, "PUT", `/api/organizations/${org.id}/policies/${type}`, { policy: { enabled: true, data } }));
    await policy(RESET_PASSWORD, { autoEnrollEnabled: false });
    // The user key wrapped to the organization's quantum-safe key (purpose 2),
    // as the member's app enrolls (DESIGN.md, "Account recovery (piece 2)").
    const { keykeeperKemPublicKey } = await ok(api.call(member, "GET", `/api/organizations/${org.id}/keys`));
    expect(keykeeperKemPublicKey).toBe(org.kem.publicKey.toString("base64"));
    await ok(
      api.call(member, "PUT", `${users}/${member.userId}/reset-password-enrollment`, {
        resetPasswordKey: wrapForRecovery(org, member.userId, member.userKey),
        masterPasswordHash: member.passwordHash,
      }),
    );

    await ok(api.call(member, "POST", "/api/emergency-access/invite", { email: contact.email, type: 1, waitTimeDays: 7 }));
    const request = await waitForMessage(contact.email, new RegExp(`Emergency access for ${name}-member`));
    const address = /https?:\/\/\S*accept-emergency\S*/.exec(request.text)?.[0];
    expect(address, request.text).toBeTruthy();
    const link = new URLSearchParams(address!.slice(address!.indexOf("?") + 1));
    const legacyId = link.get("id")!;
    await ok(api.call(contact, "POST", `/api/emergency-access/${legacyId}/accept`, { token: link.get("token") }));
    await ok(
      api.call(member, "POST", `/api/emergency-access/${legacyId}/confirm`, {
        key: wrapLegacyContactKey(contact, legacyId, member.userId, member.userKey),
      }),
    );

    const key = member.userKey;
    const folder = await ok(api.call(member, "POST", "/api/folders", { name: encrypt(key, "Bills") }));
    const bank = await realPersonalLogin(http, member, {
      name: "Bank",
      username: "mia",
      password: "bank password",
      uri: "https://bank.example.test",
    });
    await ok(api.call(member, "PUT", `/api/ciphers/${bank}/partial`, { folderId: folder.id, favorite: true }));
    const file = await ok(
      api.call(member, "POST", `/api/ciphers/${bank}/attachment/v2`, {
        key: encrypt(key, randomBytes(64)),
        fileName: encrypt(key, "statement.pdf"),
        fileSize: 10,
      }),
    );
    expect(file.attachmentId).toBeTruthy();
    const itemKey = randomBytes(64);
    await ok(
      api.call(member, "POST", "/api/ciphers", {
        type: 2,
        organizationId: null,
        encryptedFor: member.userId,
        key: encrypt(key, itemKey),
        name: encrypt(itemKey, "Alarm code"),
        notes: encrypt(itemKey, "4711"),
        favorite: false,
        secureNote: { type: 0 },
      }),
    );
    const seed = randomBytes(16);
    await ok(
      api.call(member, "POST", "/api/sends", {
        type: 0,
        key: encrypt(key, seed),
        name: encString("send-name"),
        notes: null,
        text: { text: encString("send-text"), hidden: false },
        deletionDate: new Date(Date.now() + 7 * 86_400_000).toISOString(),
        disabled: false,
        hideEmail: false,
      }),
    );
    await ok(api.call(member, "PUT", "/api/keykeeper/settings", { data: encrypt(key, "{}") }));

    await policy(PERSONAL_OWNERSHIP, null);
    return { member, owner, contact, org, membershipId, legacyId };
  }

  /** The key change the web vault sends: everything under the old key, encrypted again with the new one. */
  async function keyChange(who: Member, next: SymmetricKey) {
    const { member } = who;
    const old = member.userKey;
    const again = (value: string | null) => (value == null ? null : encrypt(next, decrypt(old, value)));
    const { body: vault } = await api.call(member, "GET", "/api/sync?excludeDomains=true");
    const { stretched } = masterKeys(member.email, member.password);
    // The hybrid key's private form: the same seed under the new key,
    // encrypted once, since the copy at the top and the one in accountKeys
    // must be the same.
    const kemPrivateKey = again(vault.profile.keykeeperKemPrivateKey);
    return {
      oldMasterKeyAuthenticationHash: member.passwordHash,
      accountUnlockData: {
        masterPasswordUnlockData: {
          kdfType: 0,
          kdfIterations: 600_000,
          kdfParallelism: null,
          kdfMemory: null,
          email: member.email,
          masterKeyAuthenticationHash: member.passwordHash,
          masterKeyEncryptedUserKey: encrypt(stretched, next),
        },
        emergencyAccessUnlockData: [
          {
            id: who.legacyId,
            type: 1,
            waitTimeDays: 7,
            keyEncrypted: wrapLegacyContactKey(who.contact, who.legacyId, member.userId, next),
          },
        ],
        organizationAccountRecoveryUnlockData: [
          {
            organizationId: who.org.id,
            resetPasswordKey: wrapForRecovery(who.org, member.userId, next),
            masterPasswordHash: "ignored",
          },
        ],
      },
      keykeeperKemPrivateKey: kemPrivateKey,
      accountKeys: {
        userKeyEncryptedAccountPrivateKey: again(vault.profile.privateKey),
        accountPublicKey: member.publicKey.toString("base64"),
        keykeeperKemPrivateKey: kemPrivateKey,
        keykeeperKemPublicKey: member.kem.publicKey.toString("base64"),
      },
      accountData: {
        ciphers: vault.ciphers
          .filter((c: any) => c.organizationId == null)
          .map((c: any) => {
            // An item with a key of its own keeps it, under the new user key.
            const value = c.key ? (v: string | null) => v : again;
            return {
              id: c.id,
              type: c.type,
              encryptedFor: member.userId,
              organizationId: null,
              folderId: c.folderId,
              favorite: c.favorite,
              reprompt: c.reprompt,
              lastKnownRevisionDate: c.revisionDate,
              archivedDate: c.archivedDate ?? null,
              key: again(c.key),
              name: value(c.name),
              notes: value(c.notes),
              login: c.login && {
                username: value(c.login.username),
                password: value(c.login.password),
                totp: null,
                uris: c.login.uris.map((u: any) => ({ uri: value(u.uri), match: null })),
              },
              secureNote: c.secureNote && { type: 0 },
              attachments2: c.attachments
                ? Object.fromEntries(
                    c.attachments.map((a: any) => [a.id, { fileName: value(a.fileName), key: value(a.key) }]),
                  )
                : undefined,
            };
          }),
        folders: vault.folders.map((f: any) => ({ id: f.id, name: again(f.name) })),
        sends: vault.sends.map((s: any) => ({
          id: s.id,
          type: s.type,
          key: again(s.key),
          name: s.name,
          notes: s.notes,
          text: s.text,
          deletionDate: s.deletionDate,
          disabled: s.disabled,
          hideEmail: s.hideEmail,
        })),
      },
    };
  }

  const changeKey = (who: Member, data: unknown) =>
    api.call(who.member, "POST", "/api/accounts/key-management/rotate-user-account-keys", data);

  /** Which user key opens each part of the account, as their apps, the organization, and the contact read it. */
  async function opens(who: Member, next: SymmetricKey) {
    const { member, owner, contact, org } = who;
    const old = member.userKey;
    const by = (value: string) => openedBy(value, old, next);
    const token = await api.logIn(member.email, member.passwordHash);
    const vault = await ok(api.call({ token }, "GET", "/api/sync?excludeDomains=true"));
    const { stretched } = masterKeys(member.email, member.password);
    const item = (type: number) => vault.ciphers.find((c: any) => c.organizationId == null && c.type === type);
    const login = item(1);

    const details = await ok(
      api.call(owner, "GET", `/api/organizations/${org.id}/users/${who.membershipId}/reset-password-details`),
    );
    // As an admin's Recover account opens it: the organization's quantum-safe
    // private form, opened with the organization's key, opens the member's
    // recovery key for this organization and member.
    expect(details.keykeeperUserId).toBe(member.userId);
    // Never upstream's RSA private key, which opens nothing a recovery uses.
    expect(details).not.toHaveProperty("encryptedPrivateKey");
    const recovered = openForRecovery(
      { id: org.id, kem: openHybridPrivateForm(org.key, details.keykeeperKemPrivateKey) },
      details.keykeeperUserId,
      details.resetPasswordKey,
    );

    // The contact asks, the member says yes, and the contact takes over,
    // opening the member's key with their own hybrid key as their web vault
    // does (DESIGN.md, "Legacy contacts", "On the hybrid wrap").
    await ok(api.call(contact, "POST", `/api/emergency-access/${who.legacyId}/initiate`));
    await ok(api.call({ token }, "POST", `/api/emergency-access/${who.legacyId}/approve`));
    const takeover = await ok(api.call(contact, "POST", `/api/emergency-access/${who.legacyId}/takeover`));
    const taken = openLegacyContactKey(contact, who.legacyId, member.userId, takeover.keyEncrypted);

    // The organization's key is wrapped to the member's hybrid key, which a
    // key change doesn't change: it opens with the same pair either way.
    const orgKey = vault.profile.organizations.find((o: { id: string }) => o.id === org.id).key;
    return {
      account: which(decrypt(stretched, vault.profile.key), old, next),
      privateKey: by(vault.profile.privateKey),
      hybridKey: by(vault.profile.keykeeperKemPrivateKey),
      organizationKeyOpens: openOrganizationKey(member, org.id, orgKey).equals(org.key),
      folder: by(vault.folders[0].name),
      login: by(login.name),
      loginPassword: by(login.login.password),
      file: by(login.attachments[0].key),
      fileName: by(login.attachments[0].fileName),
      itemKey: by(item(2).key),
      send: by(vault.sends[0].key),
      recovery: which(recovered, old, next),
      legacyContact: which(taken, old, next),
    };
  }

  const all = (key: "old" | "new") => ({
    account: key,
    privateKey: key,
    hybridKey: key,
    organizationKeyOpens: true,
    folder: key,
    login: key,
    loginPassword: key,
    file: key,
    fileName: key,
    itemKey: key,
    send: key,
    recovery: key,
    legacyContact: key,
  });

  test("everything opens with the new key, and account recovery and the legacy contact still get in", async () => {
    test.setTimeout(120_000);
    const who = await memberWithEverything("good");
    const next = randomBytes(64);
    const changed = await changeKey(who, await keyChange(who, next));
    const opened = await opens(who, next);
    expect({ status: changed.status, message: changed.body?.message, ...opened }).toEqual({
      status: 200,
      message: undefined,
      ...all("new"),
    });

    // The policy still refuses an ordinary save and an import.
    const again = { token: await api.logIn(who.member.email, who.member.passwordHash) };
    const note = {
      type: 2,
      organizationId: null,
      encryptedFor: who.member.userId,
      name: encrypt(next, "New note"),
      secureNote: { type: 0 },
    };
    const saved = await api.call(again, "POST", "/api/ciphers", note);
    expect([saved.status, saved.body.message]).toEqual([400, POLICY_REFUSAL]);
    const imported = await api.call(again, "POST", "/api/ciphers/import", {
      ciphers: [note],
      folders: [],
      folderRelationships: [],
    });
    expect([imported.status, imported.body.message]).toEqual([400, POLICY_REFUSAL]);
    // Nothing could open the synced settings anymore.
    expect((await ok(api.call(again, "GET", "/api/keykeeper/settings"))).data).toBeNull();
  });

  test("a refused key change leaves everything as it was, and signs nobody out", async () => {
    test.setTimeout(120_000);
    const who = await memberWithEverything("refused");
    const next = randomBytes(64);
    // A web vault tab of theirs, unlocked across a reload.
    const tabId = randomBytes(16).toString("hex");
    const key = randomBytes(64).toString("base64");
    await ok(api.call(who.member, "POST", "/api/keykeeper/reload-key", { tabId, key, timeoutMinutes: 15 }));
    const before = await everything(api, who.member);

    const refusals: [string, (item: any) => void, string][] = [
      ["an item with no data", (item) => delete item[item.type === 1 ? "login" : "secureNote"], "Data missing"],
      [
        "an item edited since",
        (item) => (item.lastKnownRevisionDate = new Date(Date.parse(item.lastKnownRevisionDate) - 60_000).toISOString()),
        "The client copy of this cipher is out of date. Resync the client and try again.",
      ],
      [
        "an item too large",
        (item) => (item.fields = [{ type: 0, name: null, value: "x".repeat(530 * 1024) }]),
        "One of your items is too large to encrypt with a new key, so nothing was changed. Items can be up to 512 KB, not counting attachments.",
      ],
    ];
    for (const [what, change, message] of refusals) {
      const data = await keyChange(who, next);
      // The last item, so everything before it has passed.
      change(data.accountData.ciphers.at(-1));
      const refused = await changeKey(who, data);
      expect([refused.status, refused.body.message], what).toEqual([400, message]);
      // Read with the session from before, which still works.
      expect(await everything(api, who.member), what).toEqual(before);
    }
    // A change without the hybrid key's private form under the new key
    // (DESIGN.md, "Keys"), or with another hybrid public key, would leave a
    // key nothing opens: refused, with nothing changed.
    for (const [what, change] of [
      [
        "no hybrid private key",
        (data: any) => {
          delete data.keykeeperKemPrivateKey;
          delete data.accountKeys.keykeeperKemPrivateKey;
        },
      ],
      [
        "another hybrid public key",
        (data: any) => {
          const other = standInHybridPublicKey();
          data.keykeeperKemPublicKey = other;
          data.accountKeys.keykeeperKemPublicKey = other;
        },
      ],
    ] as const) {
      const data = await keyChange(who, next);
      change(data);
      const refused = await changeKey(who, data);
      expect(refused.status, `${what}: ${JSON.stringify(refused.body)}`).toBe(400);
      expect(await everything(api, who.member), what).toEqual(before);
    }
    // A legacy contact's key wrapped with RSA, to someone else's hybrid key,
    // or for another purpose (DESIGN.md, "Legacy contacts", "On the hybrid
    // wrap"): refused with the server's sentence, with nothing changed.
    const legacy = [who.legacyId, who.member.userId, who.contact.userId];
    const legacyRefusals: [string, () => string, string][] = [
      ["a legacy contact's key wrapped with RSA", () => encryptTo(who.contact.publicKey, next), RSA_WRAP],
      [
        "a legacy contact's key wrapped to someone else's key",
        () => wrapLegacyContactKey(who.owner, who.legacyId, who.member.userId, next),
        OTHER_KEY,
      ],
      [
        "a legacy contact's key wrapped as an organization key",
        () => wrapHybrid(who.contact.kem.publicKey, "organizationKey", legacy, next),
        OTHER_PURPOSE,
      ],
    ];
    for (const [what, wrap, message] of legacyRefusals) {
      const data = await keyChange(who, next);
      data.accountUnlockData.emergencyAccessUnlockData[0].keyEncrypted = wrap();
      const refused = await changeKey(who, data);
      expect([refused.status, refused.body.message], what).toEqual([400, message]);
      expect(await everything(api, who.member), what).toEqual(before);
    }
    const reloaded = await ok(api.call(who.member, "POST", "/api/keykeeper/reload-key/release", { tabId }));
    expect(reloaded.key).toBe(key);
    expect(await opens(who, next)).toEqual(all("old"));
  });

  // A save that reads her account, or something under its key, before the
  // change and writes after it puts nothing back, and nothing is saved under
  // the old key (DESIGN.md, "Saves from an old copy", "Writes from a session
  // that has ended"). From outside, a request can't be timed between its
  // sign-in check and its write, so the server's unit tests do that, on SQLite
  // and PostgreSQL. Here: her session from before the change, whose app still
  // has the old key, saves nothing, and the ordinary saves of every other
  // session, hers, the owner's, and the contact's, keep the new keys.
  test("a session from before a key change saves nothing, and every other session's saves keep the new keys", async () => {
    test.setTimeout(120_000);
    const who = await memberWithEverything("stale");
    const next = randomBytes(64);
    const old = who.member.userKey;
    const { body: vault } = await api.call(who.member, "GET", "/api/sync?excludeDomains=true");
    const [folderId, sendId] = [vault.folders[0].id, vault.sends[0].id];
    const changed = await changeKey(who, await keyChange(who, next));
    expect([changed.status, changed.body?.message]).toEqual([200, undefined]);

    const fresh = { token: await api.logIn(who.member.email, who.member.passwordHash) };
    const before = await everything(api, fresh);
    const underTheOldKey = {
      type: 2,
      organizationId: null,
      encryptedFor: who.member.userId,
      name: encrypt(old, "Stale"),
      secureNote: { type: 0 },
    };
    const writes: [string, "POST" | "PUT", string, unknown][] = [
      ["a new item", "POST", "/api/ciphers", underTheOldKey],
      ["an import", "POST", "/api/ciphers/import", { ciphers: [underTheOldKey], folders: [], folderRelationships: [] }],
      ["a new folder", "POST", "/api/folders", { name: encrypt(old, "Stale") }],
      ["a folder's new name", "PUT", `/api/folders/${folderId}`, { name: encrypt(old, "Stale") }],
      [
        "a new Send",
        "POST",
        "/api/sends",
        {
          type: 0,
          key: encrypt(old, randomBytes(16)),
          name: encString("stale"),
          notes: null,
          text: { text: encString("stale"), hidden: false },
          deletionDate: new Date(Date.now() + 7 * 86_400_000).toISOString(),
          disabled: false,
          hideEmail: false,
        },
      ],
      ["synced settings", "PUT", "/api/keykeeper/settings", { data: encrypt(old, "{}") }],
      ["a new name", "PUT", "/api/accounts/profile", { name: "Stale" }],
    ];
    for (const [what, method, path, body] of writes) {
      expect((await api.call(who.member, method, path, body)).status, what).toBe(401);
    }
    expect(await everything(api, fresh)).toEqual(before);

    // Her other session's ordinary saves, and the owner's: a new name, a
    // Send's password removed, a folder's name under the new key, and her
    // role changed, revoked, and restored. The contact asks for access in
    // `opens`.
    await ok(api.call(fresh, "PUT", "/api/accounts/profile", { name: "Mia" }));
    await ok(api.call(fresh, "PUT", `/api/sends/${sendId}/remove-password`));
    await ok(api.call(fresh, "PUT", `/api/folders/${folderId}`, { name: encrypt(next, "Bills") }));
    const membership = `/api/organizations/${who.org.id}/users/${who.membershipId}`;
    await ok(
      api.call(who.owner, "PUT", membership, { type: 1, collections: [], groups: [], accessAll: false, permissions: {} }),
    );
    await ok(api.call(who.owner, "PUT", `${membership}/revoke`));
    await ok(api.call(who.owner, "PUT", `${membership}/restore`));
    expect(await opens(who, next)).toEqual(all("new"));
  });
});

/**
 * Everything an app syncs, the revision date, and the synced settings, without the files' links, which change.
 * Lists come back in no set order (the server's queries have no ORDER BY, and PostgreSQL may pick
 * another plan between two reads), so lists of things with ids are sorted by id, and lists of ids too.
 */
async function everything(api: Api, who: { token: string }) {
  const vault = await ok(api.call(who, "GET", "/api/sync?excludeDomains=true"));
  for (const item of vault.ciphers) {
    for (const file of item.attachments ?? []) {
      delete file.url;
    }
  }
  return {
    vault: inIdOrder(vault),
    revision: await ok(api.call(who, "GET", "/api/accounts/revision-date")),
    settings: inIdOrder(await ok(api.call(who, "GET", "/api/keykeeper/settings"))),
  };
}

/** Sorts, at every depth, lists of strings and lists whose entries all have a string id. Other lists keep their order. */
function inIdOrder(value: any): any {
  if (Array.isArray(value)) {
    const each = value.map(inIdOrder);
    if (each.length > 0 && each.every((v) => typeof v === "string")) {
      return [...each].sort();
    }
    if (each.length > 0 && each.every((v) => v !== null && typeof v === "object" && typeof v.id === "string")) {
      return [...each].sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
    }
    return each;
  }
  if (value !== null && typeof value === "object") {
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, inIdOrder(v)]));
  }
  return value;
}

/** An item in an import: a login, or with `broken`, one without its login. */
const imported = (who: Account, name: string, { broken = false } = {}) => ({
  type: 1,
  organizationId: null,
  encryptedFor: who.userId,
  name: encString(name),
  notes: null,
  favorite: false,
  fields: [],
  login: broken ? undefined : { username: encString(`${name}-user`), password: encString(`${name}-password`), uris: [] },
});

test("a refused import leaves nothing behind, and trying again makes nothing twice", async ({ request }) => {
  const api = new Api(request);
  const ana = await api.account("ana");
  const bills = await ok(api.call(ana, "POST", "/api/folders", { name: encString("bills") }));
  const before = await everything(api, ana);
  const request3 = (broken: boolean) => ({
    ciphers: [imported(ana, "one"), imported(ana, "two"), imported(ana, "three", { broken })],
    folders: [
      { id: bills.id, name: encString("bills") },
      { id: null, name: encString("travel") },
    ],
    folderRelationships: [
      { key: 0, value: 0 },
      { key: 2, value: 1 },
    ],
  });

  const refused = await api.call(ana, "POST", "/api/ciphers/import", request3(true));
  expect([refused.status, refused.body.message]).toEqual([400, "Data missing"]);
  expect(await everything(api, ana)).toEqual(before);

  await ok(api.call(ana, "POST", "/api/ciphers/import", request3(false)));
  const { vault } = await everything(api, ana);
  const travel = vault.folders.find((f: any) => f.id !== bills.id);
  expect(vault.folders.map((f: any) => f.name).sort()).toEqual([encString("bills"), encString("travel")].sort());
  expect(Object.fromEntries(vault.ciphers.map((c: any) => [c.name, c.folderId]))).toEqual({
    [encString("one")]: bills.id,
    [encString("two")]: null,
    [encString("three")]: travel.id,
  });
  expect(vault.ciphers).toHaveLength(3);
});

test("a refused organization import leaves nothing behind, its new shared folder included", async ({ request }) => {
  const api = new Api(request);
  const owner = await api.account("owner");
  const orgId = await api.organization(owner, "Import Org");
  const team = await api.collection(owner, orgId);
  const state = async () => ({
    everything: await everything(api, owner),
    collections: inIdOrder((await ok(api.call(owner, "GET", `/api/organizations/${orgId}/collections`))).data),
    items: inIdOrder((await ok(api.call(owner, "GET", `/api/ciphers/organization-details?organizationId=${orgId}`))).data),
  });
  const before = await state();
  const path = `/api/ciphers/import-organization?organizationId=${orgId}`;
  const request3 = (broken: boolean) => ({
    ciphers: [imported(owner, "one"), imported(owner, "two"), imported(owner, "three", { broken })],
    collections: [
      { id: team, name: encString("team"), groups: [], users: [] },
      { id: null, name: encString("new"), groups: [], users: [] },
    ],
    collectionRelationships: [
      { key: 0, value: 0 },
      { key: 1, value: 1 },
      { key: 2, value: 0 },
      { key: 2, value: 1 },
    ],
  });

  const refused = await api.call(owner, "POST", path, request3(true));
  expect([refused.status, refused.body.message]).toEqual([400, "Data missing"]);
  expect(await state()).toEqual(before);

  await ok(api.call(owner, "POST", path, request3(false)));
  const after = await state();
  expect(after.collections).toHaveLength(before.collections.length + 1);
  const made = after.collections.find((c: any) => c.name === encString("new")).id;
  const folders = (name: string) => {
    const items = after.items.filter((c: any) => c.name === encString(name));
    expect(items, name).toHaveLength(1);
    return [...items[0].collectionIds].sort();
  };
  expect(folders("one")).toEqual([team]);
  expect(folders("two")).toEqual([made]);
  expect(folders("three")).toEqual([team, made].sort());
  expect(after.items).toHaveLength(before.items.length + 3);
});
