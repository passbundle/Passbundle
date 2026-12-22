// When a login was last used (DESIGN.md, "When a login was last used"): each
// account's apps keep a map of item ids to the day each was last used,
// encrypted with the account's key, so the server keeps one ciphertext per
// account, shows it to nobody else, changes no item and makes no device sync
// when it's saved, and forgets it when the account's key changes. An
// organization's owners and admins see each of its items' latest use in its
// event log, and whose, with where the log starts; nobody else does. An app's
// date for an event is kept only within the last week and not ahead of the
// server's clock, and where the log starts is never an app's date.
import { expect, test } from "@playwright/test";

import { type MatrixRow, permissionMatrix } from "./matrix";
import { type Account, Api, encString, kemKeyChange, publicKey } from "./support";

const get = (api: Api, who: Account | null) => api.call(who, "GET", "/api/keykeeper/last-used");
const put = (api: Api, who: Account, data: string) =>
  api.call(who, "PUT", "/api/keykeeper/last-used", { data });
const orgLastUsed = (api: Api, who: Account | null, orgId: string) =>
  api.call(who, "GET", `/api/keykeeper/organizations/${orgId}/last-used`);

const DAY = 24 * 60 * 60 * 1000;
const daysAgo = (days: number) => new Date(Date.now() - days * DAY);
/** Within a second, as the server keeps times to the microsecond. */
const near = (iso: string, at: Date) => Math.abs(Date.parse(iso) - at.getTime()) < 1000;

test("each account keeps its own map of when its items were last used, only encrypted, up to 1 MB", async ({
  request,
}) => {
  const api = new Api(request);
  const [ana, ben] = await Promise.all([api.account("ana"), api.account("ben")]);

  const none = await get(api, ana);
  expect(none.status, JSON.stringify(none.body)).toBe(200);
  expect(none.body).toMatchObject({ object: "keykeeperLastUsed", data: null, revisionDate: null });

  for (const notEncrypted of [
    '{"type":"passbundle.last-used","items":{}}',
    "0.aXY=|Y3Q=",
    "2.only|two",
    "2.not base64!|YQ==|YQ==",
    // Past 1 MB.
    `2.YQ==|${"A".repeat(1024 * 1024)}|YQ==`,
  ]) {
    const refused = await put(api, ana, notEncrypted);
    expect(refused.status, notEncrypted.slice(0, 30)).toBe(400);
  }

  // Far more than the settings document takes (16 KB): a vault's worth.
  const big = `2.YQ==|${"A".repeat(600 * 1024)}|YQ==`;
  const kept = await put(api, ana, big);
  expect(kept.status, JSON.stringify(kept.body).slice(0, 200)).toBe(200);
  expect((await get(api, ana)).body.data).toBe(big);

  const data = encString("last-used-ana");
  const saved = await put(api, ana, data);
  expect(saved.status, JSON.stringify(saved.body)).toBe(200);
  expect(saved.body).toMatchObject({ object: "keykeeperLastUsed", data });
  expect(saved.body.revisionDate).toEqual(expect.any(String));
  expect((await get(api, ana)).body.data).toBe(data);

  // Nobody else's, either way.
  expect((await get(api, ben)).body.data).toBeNull();
  expect((await put(api, ben, encString("last-used-ben"))).status).toBe(200);
  expect((await get(api, ana)).body.data).toBe(data);
  expect((await get(api, null)).status).toBe(401);
  expect((await api.call(null, "PUT", "/api/keykeeper/last-used", { data })).status).toBe(401);
});

test("saving the map changes no item and makes none of the account's devices sync", async ({ request }) => {
  const api = new Api(request);
  const ana = await api.account("ana");
  const item = await api.personalItem(ana);
  const revision = async () => (await api.call(ana, "GET", "/api/accounts/revision-date")).body;
  const itemRevision = async () => (await api.call(ana, "GET", `/api/ciphers/${item}`)).body.revisionDate;
  const [before, itemBefore] = [await revision(), await itemRevision()];

  for (const day of ["first", "second", "third"]) {
    expect((await put(api, ana, encString(`last-used-${day}`))).status).toBe(200);
  }
  expect(await revision()).toBe(before);
  expect(await itemRevision()).toBe(itemBefore);
});

test("changing the account's key forgets its map, which nothing could read anymore", async ({ request }) => {
  const api = new Api(request);
  const ana = await api.account("ana");
  expect((await put(api, ana, encString("last-used-ana"))).status).toBe(200);

  const kem = kemKeyChange(ana.kemPublicKey);
  const rotated = await api.call(ana, "POST", "/api/accounts/key-management/rotate-user-account-keys", {
    oldMasterKeyAuthenticationHash: ana.password,
    accountUnlockData: {
      masterPasswordUnlockData: {
        kdfType: 0,
        kdfIterations: 600000,
        kdfParallelism: null,
        kdfMemory: null,
        email: ana.email,
        masterKeyAuthenticationHash: ana.password,
        masterKeyEncryptedUserKey: encString(`new-user-key-${ana.email}`),
      },
      emergencyAccessUnlockData: [],
      organizationAccountRecoveryUnlockData: [],
    },
    keykeeperKemPrivateKey: kem.keykeeperKemPrivateKey,
    accountKeys: {
      userKeyEncryptedAccountPrivateKey: encString(`new-private-key-${ana.email}`),
      accountPublicKey: publicKey(ana.email),
      ...kem,
    },
    accountData: { ciphers: [], folders: [], sends: [] },
  });
  expect(rotated.status, JSON.stringify(rotated.body)).toBe(200);

  // Rotating ends the sessions; a new one.
  const token = await api.logIn(ana.email, ana.password);
  const after = await get(api, { ...ana, token });
  expect(after.status).toBe(200);
  expect(after.body.data).toBeNull();
});

test("an organization's event log gives each item's latest use and whose, and where the log starts", async ({
  request,
}) => {
  const api = new Api(request);
  const before = new Date();
  const [owner, admin, ben] = await Promise.all([api.account("Owner"), api.account("Admin"), api.account("Ben")]);
  const orgId = await api.organization(owner, "Contoso");
  await api.addMember(owner, orgId, admin, "admin");
  await api.addMember(owner, orgId, ben, "user");
  const collection = await api.collection(owner, orgId);
  const members = await api.members(owner, orgId);
  const benId = members.find((m) => m.email === ben.email)!.id;
  const shared = await api.call(owner, "PUT", `/api/organizations/${orgId}/collections/${collection}`, {
    name: encString("shared"),
    groups: [],
    users: [{ id: benId, readOnly: false, hidePasswords: false, manage: false }],
  });
  expect(shared.status, JSON.stringify(shared.body)).toBe(200);
  const [bank, wifi, ahead, unused] = [
    await api.orgItem(owner, orgId, collection),
    await api.orgItem(owner, orgId, collection),
    await api.orgItem(owner, orgId, collection),
    await api.orgItem(owner, orgId, collection),
  ];
  const own = await api.personalItem(owner);

  // What the apps report, as they send it: the date is the app's own, kept
  // only within the last week and no later than the server's clock.
  const collect = async (who: Account, events: { type: number; cipherId: string; date: Date }[]) => {
    const sent = await api.call(
      who,
      "POST",
      "/events/collect",
      events.map((e) => ({ type: e.type, cipherId: e.cipherId, date: e.date.toISOString(), organizationId: null })),
    );
    expect(sent.status, JSON.stringify(sent.body)).toBe(200);
  };
  const [filled, copied] = [daysAgo(3), daysAgo(2)];
  const firstSent = new Date();
  await collect(owner, [
    // The bank login: filled by the owner three days ago.
    { type: 1114, cipherId: bank, date: filled },
    // The Wi-Fi login: viewed, by an app that says seven months ago: too far
    // back to keep, so it's dated when it arrived.
    { type: 1107, cipherId: wifi, date: daysAgo(200) },
    // The owner's own login: an organization's log never holds it.
    { type: 1111, cipherId: own, date: daysAgo(1) },
  ]);
  const firstArrived = new Date();
  // Ben copied the bank login's password two days ago; his app's clock says
  // 2099 for a fill of another: dated when it arrived.
  await collect(ben, [
    { type: 1111, cipherId: bank, date: copied },
    { type: 1114, cipherId: ahead, date: new Date("2099-12-31T23:59:59Z") },
  ]);
  const secondArrived = new Date();
  // Trashing and restoring the Wi-Fi login are its saves, not uses.
  expect((await api.call(owner, "PUT", `/api/ciphers/${wifi}/delete`)).status).toBe(200);
  expect((await api.call(owner, "PUT", `/api/ciphers/${wifi}/restore`)).status).toBe(200);

  /** Whether a time the server gave is between two of this test's, to the second. */
  const between = (iso: string, from: Date, to: Date) =>
    Date.parse(iso) >= from.getTime() - 1000 && Date.parse(iso) <= to.getTime() + 1000;
  for (const reader of [owner, admin]) {
    const seen = await orgLastUsed(api, reader, orgId);
    expect(seen.status, JSON.stringify(seen.body)).toBe(200);
    expect(seen.body).toMatchObject({ object: "keykeeperOrgLastUsed", on: true });
    // The log starts with the oldest thing the server dated itself: making
    // the organization's members and items, today. No app's date moves it.
    expect(between(seen.body.since, before, firstSent), seen.body.since).toBe(true);
    // The test server keeps events for as long as it runs.
    expect(seen.body.keptDays).toBeNull();
    const byItem = new Map(seen.body.data.map((row: { cipherId: string }) => [row.cipherId, row]));
    expect([...byItem.keys()].sort()).toEqual([bank, wifi, ahead].sort());
    const bankUse = byItem.get(bank) as { date: string; actingUserId: string };
    expect(bankUse.actingUserId).toBe(ben.userId);
    expect(near(bankUse.date, copied), bankUse.date).toBe(true);
    const wifiUse = byItem.get(wifi) as { date: string; actingUserId: string };
    expect(wifiUse.actingUserId).toBe(owner.userId);
    expect(between(wifiUse.date, firstSent, firstArrived), wifiUse.date).toBe(true);
    const aheadUse = byItem.get(ahead) as { date: string; actingUserId: string };
    expect(aheadUse.actingUserId).toBe(ben.userId);
    expect(between(aheadUse.date, firstArrived, secondArrived), aheadUse.date).toBe(true);
    expect(byItem.has(unused)).toBe(false);
    expect(byItem.has(own)).toBe(false);
    // An item's id, a time, and an account's id: nothing about what's in it.
    for (const row of seen.body.data) {
      expect(Object.keys(row).sort()).toEqual(["actingUserId", "cipherId", "date"]);
    }
  }

  // A personal map saved meanwhile adds nothing to the organization's log.
  const logged = (await orgLastUsed(api, owner, orgId)).body;
  expect((await put(api, owner, encString("last-used-owner"))).status).toBe(200);
  expect((await orgLastUsed(api, owner, orgId)).body).toEqual(logged);
});

test("an organization nobody has used an item of yet lists none", async ({ request }) => {
  const api = new Api(request);
  const owner = await api.account("Owner");
  const orgId = await api.organization(owner, "Fabrikam");
  const seen = await orgLastUsed(api, owner, orgId);
  expect(seen.status, JSON.stringify(seen.body)).toBe(200);
  expect(seen.body).toMatchObject({ object: "keykeeperOrgLastUsed", on: true, data: [] });
  // Making the organization and its first members are in its log, today.
  if (seen.body.since != null) {
    expect(Date.now() - Date.parse(seen.body.since)).toBeLessThan(DAY);
  }
});

test.describe("who sees an organization's last uses", () => {
  const ACTORS = ["owner", "admin", "manager", "user", "eventLogs", "otherOwner", "stranger", "anonymous"] as const;
  type Actor = (typeof ACTORS)[number];
  type Context = { api: Api; orgId: string };
  const rows: MatrixRow<Actor, Context>[] = [
    {
      name: "the organization's last uses: its owners and admins only",
      allowed: ["owner", "admin"],
      request: async (ctx) => ({
        method: "GET",
        path: `/api/keykeeper/organizations/${ctx.orgId}/last-used`,
      }),
    },
  ];
  permissionMatrix(
    ACTORS,
    async (api) => {
      const owner = await api.account("owner");
      const orgId = await api.organization(owner, "Last Used Org");
      const callers = { owner, anonymous: null } as Record<Actor, Account | null>;
      for (const [actor, type] of [
        ["admin", "admin"],
        ["manager", "manager"],
        ["user", "user"],
      ] as const) {
        callers[actor] = await api.account(actor);
        await api.addMember(owner, orgId, callers[actor]!, type);
      }
      // A custom role that reads the event log still isn't an owner or admin.
      callers.eventLogs = await api.account("eventLogs");
      await api.addCustomMember(owner, orgId, callers.eventLogs!, { accessEventLogs: true });
      callers.otherOwner = await api.account("otherOwner");
      await api.organization(callers.otherOwner!, "Other Org");
      callers.stranger = await api.account("stranger");
      return { ctx: { api, orgId }, callers };
    },
    rows,
  );
});
