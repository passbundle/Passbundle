// A family's first week, the server's side (DESIGN.md, "New-device check",
// "A family's invite link"; family-week-invite.spec.ts and
// family-week-offline.spec.ts have what people see). Each test is something
// that went wrong for the Rivera family in a walk through their first week on
// the builds of December 21, 2026 (the meta branch family-week-tests), written
// as what should happen.
import { randomBytes, randomUUID } from "node:crypto";
import https from "node:https";

import { type APIRequestContext, expect, test } from "@playwright/test";

import { familyWeekNewDeviceServerPort, port } from "../../paths.mjs";
import { waitForMessage } from "../mail/mailbox";
import { FamilyWeekServer } from "../support/family-week";
import { standInHybridWrap } from "../support/vault-crypto";

import { type Account, Api, encString, publicKey, standInKemKeys } from "./support";

/** A family made with New organization, as the web vault makes it (stand-ins for its keys). */
async function newFamily(api: Api, owner: Account, name: string): Promise<string> {
  const made = await api.call(owner, "POST", "/api/keykeeper/organizations", {
    name,
    collectionName: encString(`collection-${name}`),
    preset: "family",
    ...(await api.orgCreation(owner, name)),
  });
  expect(made.status, JSON.stringify(made.body)).toBe(200);
  return made.body.id as string;
}

/**
 * Listens for a person's notifications as an open app does (the web vault's
 * and the extension's WebSocket, as tests/api/plans.spec.ts listens), and
 * counts the ones that tell it to sync: MessagePack maps whose `Type` is 5
 * (the vault) or 6 (organization keys, what a removal sends).
 */
async function listen(serverPort: string, token: string) {
  const notices = [5, 6].map((type) => Buffer.from([0xa4, 0x54, 0x79, 0x70, 0x65, type]));
  let syncs = 0;
  let waiting = Buffer.alloc(0);
  const socket = await new Promise<import("node:stream").Duplex>((resolve, reject) => {
    const request = https.request({
      host: "127.0.0.1",
      port: serverPort,
      path: `/notifications/hub?access_token=${token}`,
      rejectUnauthorized: false,
      headers: {
        Connection: "Upgrade",
        Upgrade: "websocket",
        "Sec-WebSocket-Version": "13",
        "Sec-WebSocket-Key": randomBytes(16).toString("base64"),
      },
    });
    request.on("upgrade", (_response, upgraded, head) => {
      upgraded.unshift(head);
      resolve(upgraded);
    });
    request.on("response", (response) => reject(new Error(`No notifications: ${response.statusCode}`)));
    request.on("error", reject);
    request.end();
  });
  socket.on("error", () => {});
  socket.on("data", (chunk: Buffer) => {
    waiting = Buffer.concat([waiting, chunk]);
    for (;;) {
      if (waiting.length < 2) return;
      let length = waiting[1] & 0x7f;
      let start = 2;
      if (length === 126) {
        if (waiting.length < 4) return;
        length = waiting.readUInt16BE(2);
        start = 4;
      } else if (length === 127) {
        if (waiting.length < 10) return;
        length = Number(waiting.readBigUInt64BE(2));
        start = 10;
      }
      if (waiting.length < start + length) return;
      const payload = waiting.subarray(start, start + length);
      if ((waiting[0] & 0x0f) === 2 && notices.some((n) => payload.includes(n))) syncs += 1;
      waiting = waiting.subarray(start + length);
    }
  });
  return { syncs: () => syncs, close: () => socket.destroy() };
}

test("Sofia leaves the family from her laptop's web vault; her extension, open on the same laptop, is told to sync, as when an owner removes someone", async ({
  request,
}) => {
  const api = new Api(request);
  const dan = await api.account("Dan");
  const sofia = await api.account("Sofia");
  const orgId = await newFamily(api, dan, "Rivera Family");
  await api.addMember(dan, orgId, sofia, "user");
  // Her extension: another sign-in of hers, listening as an open app does.
  const extension = await listen(port, await api.logIn(sofia.email, sofia.password));
  try {
    const left = await api.call(sofia, "POST", `/api/organizations/${orgId}/leave`);
    expect(left.status, JSON.stringify(left.body)).toBe(200);
    // Until it syncs, the extension still shows and fills the family's
    // passwords (seen in the walk: Netflix kept filling after she left).
    await expect.poll(() => extension.syncs(), { timeout: 10_000 }).toBeGreaterThan(0);
  } finally {
    extension.close();
  }
});

/** An account made as the web vault makes one (stand-ins for its keys), and sign-ins to it from devices. */
async function personOn(http: APIRequestContext, name: string) {
  const email = `${name.toLowerCase()}-${randomUUID().slice(0, 8)}@rivera-home.test`;
  let hash = Buffer.from(`hash-${email}`).toString("base64");
  const verify = await http.post("/identity/accounts/register/send-verification-email", {
    data: { email, name, receiveMarketingEmails: false },
    headers: { Accept: "application/json" },
  });
  expect(verify.status(), await verify.text()).toBe(200);
  const made = await http.post("/identity/accounts/register/finish", {
    data: {
      email,
      emailVerificationToken: await verify.json(),
      masterPasswordHash: hash,
      masterPasswordHint: null,
      userSymmetricKey: encString(`user-key-${email}`),
      userAsymmetricKeys: { publicKey: publicKey(email), encryptedPrivateKey: encString(`private-key-${email}`) },
      ...standInKemKeys(),
      kdf: 0,
      kdfIterations: 600000,
    },
  });
  expect(made.status(), await made.text()).toBe(200);
  const remembered = new Map<string, string>();
  return {
    email,
    get hash() {
      return hash;
    },
    set hash(h: string) {
      hash = h;
    },
    /** Signs in from a device, showing its known-device token if it has one; the raw answer. */
    async signIn(device: string, type: string) {
      const answer = await http.post("/identity/connect/token", {
        form: {
          grant_type: "password",
          username: email,
          password: hash,
          scope: "api offline_access",
          client_id: type === "0" ? "mobile" : "browser",
          deviceType: type,
          deviceIdentifier: device,
          deviceName: type === "0" ? "Pixel" : "chrome",
          ...(remembered.has(device) ? { twoFactorToken: remembered.get(device)!, twoFactorProvider: "5" } : {}),
        },
      });
      if (answer.status() === 200) {
        const body = await answer.json();
        if (body.TwoFactorToken) remembered.set(device, body.TwoFactorToken);
      }
      return answer;
    },
  };
}

/** A device's session: signs in twice, as a device the account then knows, and returns its access token. */
async function knownDevice(person: Awaited<ReturnType<typeof personOn>>, device: string, type = "2") {
  for (let i = 0; i < 2; i++) {
    const answer = await person.signIn(device, type);
    expect(answer.status(), await answer.text()).toBe(200);
    if (i === 1) return (await answer.json()).access_token as string;
  }
  throw new Error("unreachable");
}

/** What a sign-in from a device the account never used meets: the new-device check. */
async function heldCheck(answer: { status(): number; json(): Promise<any> }) {
  expect(answer.status(), "the new device waits on the new-device check").toBe(400);
  const check = (await answer.json()).KeykeeperNewDeviceCheck;
  expect(check, "the new-device check's answer").toBeTruthy();
  return check;
}

test.describe("on a server with the new-device check on, as shipped", () => {
  const server = new FamilyWeekServer(familyWeekNewDeviceServerPort);
  test.beforeAll(async () => {
    test.setTimeout(120_000);
    await server.start("open", { KK_NEW_DEVICE: "1" });
  });
  test.afterAll(() => server.remove());

  test("Sofia signs out everywhere when her phone is lost; a sign-in on a new device still meets the new-device check, with the code by email at once", async ({
    playwright,
  }) => {
    const http = await playwright.request.newContext({ baseURL: server.url, ignoreHTTPSErrors: true });
    const sofia = await personOn(http, "Sofia");
    const onLaptop = await knownDevice(sofia, randomUUID());

    // The phone is lost: from the laptop, Settings, My account, Deauthorize
    // sessions, which ends every session, the laptop's too.
    const out = await http.post("/api/accounts/security-stamp", {
      headers: { Authorization: `Bearer ${onLaptop}` },
      data: { masterPasswordHash: sofia.hash },
    });
    expect(out.status(), await out.text()).toBe(200);

    // Someone signs in on a device the account has never used: Sofia, or
    // whoever has her master password. It isn't the account's first sign-in,
    // so the check holds it (DESIGN.md, "New-device check"); and since every
    // device was just signed out, none can approve, so the code by email is
    // offered now.
    const check = await heldCheck(await sofia.signIn(randomUUID(), "0"));
    expect(check.approvers, "a signed-out device can't approve").toBe(false);
    expect(check.email).toBe("now");
    await http.dispose();
  });

  test("Maria takes over Dan's account as his legacy contact; signing in to it with the new master password doesn't wait a day for an approval none of his signed-out devices can give", async ({
    playwright,
  }) => {
    const http = await playwright.request.newContext({ baseURL: server.url, ignoreHTTPSErrors: true });
    const dan = await personOn(http, "Dan");
    const onDanLaptop = await knownDevice(dan, randomUUID());
    const maria = await personOn(http, "Maria");
    const onMariaLaptop = await knownDevice(maria, randomUUID());
    const call = (token: string, method: string, path: string, data?: object) =>
      http.fetch(path, { method, headers: { Authorization: `Bearer ${token}` }, ...(data ? { data } : {}) });

    // Dan makes Maria his legacy contact with takeover; she accepts from the email, he confirms.
    const invited = await call(onDanLaptop, "POST", "/api/emergency-access/invite", { email: maria.email, type: 1, waitTimeDays: 7 });
    expect(invited.status(), await invited.text()).toBe(200);
    const message = await waitForMessage(maria.email, /Emergency access for/);
    const address = /https?:\/\/\S*accept-emergency\S*/.exec(message.text)![0];
    const link = new URLSearchParams(address.slice(address.indexOf("?") + 1));
    const id = link.get("id")!;
    expect((await call(onMariaLaptop, "POST", `/api/emergency-access/${id}/accept`, { token: link.get("token") })).status()).toBe(200);
    // His web vault wraps his user key to Maria's hybrid key: a stand-in naming it, as the server checks.
    const trusted = await (await call(onDanLaptop, "GET", "/api/emergency-access/trusted")).json();
    const granteeId = trusted.data.find((e: { id: string }) => e.id === id).granteeId as string;
    const keys = await (await call(onDanLaptop, "GET", `/api/users/${granteeId}/public-key`)).json();
    const forMaria = standInHybridWrap(keys.keykeeperKemPublicKey, "legacyContact");
    expect((await call(onDanLaptop, "POST", `/api/emergency-access/${id}/confirm`, { key: forMaria })).status()).toBe(200);
    // Something happens to Dan: Maria asks, Dan's wait is cut short by his approval.
    expect((await call(onMariaLaptop, "POST", `/api/emergency-access/${id}/initiate`)).status()).toBe(200);
    expect((await call(onDanLaptop, "POST", `/api/emergency-access/${id}/approve`)).status()).toBe(200);
    // The takeover: a new master password for Dan's account.
    expect((await call(onMariaLaptop, "POST", `/api/emergency-access/${id}/takeover`)).status()).toBe(200);
    const newHash = Buffer.from(`taken-over-${dan.email}`).toString("base64");
    const reset = await call(onMariaLaptop, "POST", `/api/emergency-access/${id}/password`, {
      newMasterPasswordHash: newHash,
      key: encString(`dan-user-key-under-new-password`),
    });
    expect(reset.status(), await reset.text()).toBe(200);
    dan.hash = newHash;

    // "You can now sign in using the new password." On Maria's computer, a
    // device Dan's account never used, the check holds it; every device of
    // Dan's was signed out by the takeover, so none can approve, and the
    // code by email must be offered now, not after 24 hours.
    const check = await heldCheck(await dan.signIn(randomUUID(), "9"));
    expect(check.approvers, "Dan's signed-out devices can't approve").toBe(false);
    expect(check.email).toBe("now");
    await http.dispose();
  });
});
