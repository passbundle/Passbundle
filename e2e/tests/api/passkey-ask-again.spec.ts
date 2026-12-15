// Asking again before a passkey sign-in (DESIGN.md, "Passkeys", "Asking again
// before a passkey sign-in (D38)"): off by default (an unlocked vault counts as
// verified), on every site, or on chosen sites. A person's own setting, their
// sites encrypted with their account's key, and an organization's, which its
// owners, admins, and its MSP's admins change; each change takes the master
// password ("Confirming sensitive changes"). Members learn both in sync; an
// MSP sets it as a default policy whose option is its sites, and can require
// it.
import { expect, test } from "@playwright/test";

import { type Account, Api, encString, withMasterPassword } from "./support";

// Each change checks the master password as a sign-in does (600,000 rounds of
// PBKDF2, slow in the server's debug build).
test.describe.configure({ timeout: 120_000 });

const PASSKEY_ASK_AGAIN = 1004;
const STOPPED = 1685;
const EVERY_SITE = 1686;
const CHOSEN_SITES = 1687;

type Setting = { mode: string; sites?: string[] };

const orgPath = (orgId: string) => `/api/keykeeper/organizations/${orgId}/passkey-ask-again`;
const OWN = "/api/keykeeper/accounts/passkey-ask-again";

const wrong = (who: Account) => ({ masterPasswordHash: Buffer.from(`not-${who.password}`).toString("base64") });

const orgSetting = (api: Api, who: Account | null, orgId: string) => api.call(who, "GET", orgPath(orgId));
const setOrg = (api: Api, who: Account | null, orgId: string, setting: Setting, proof = true) =>
  api.call(who, "PUT", orgPath(orgId), proof && who ? withMasterPassword(who, setting) : setting);

/** What a member's apps learn in sync: the organization's, and their own. */
async function inSync(api: Api, who: Account, orgId?: string): Promise<unknown> {
  const profile = await api.call(who, "GET", "/api/accounts/profile");
  expect(profile.status, JSON.stringify(profile.body)).toBe(200);
  if (orgId == null) {
    return profile.body.keykeeperPasskeyAskAgain;
  }
  return profile.body.organizations.find((o: { id: string }) => o.id === orgId)?.keykeeperPasskeyAskAgain;
}

const range = () => {
  const now = Date.now();
  return `start=${new Date(now - 3_600_000).toISOString()}&end=${new Date(now + 3_600_000).toISOString()}`;
};

test("an organization's is off at first; only its owners and admins change it, with the master password, in sync and its event log", async ({
  request,
}) => {
  const api = new Api(request);
  const owner = await api.account("pa-owner");
  const admin = await api.account("pa-admin");
  const member = await api.account("pa-member");
  const manager = await api.account("pa-manager");
  const stranger = await api.account("pa-stranger");
  const outsider = await api.account("pa-outsider");
  const orgId = await api.organization(owner, "Passkey Ask Again Org");
  await api.addMember(owner, orgId, admin, "admin");
  await api.addMember(owner, orgId, member, "user");
  await api.addMember(owner, orgId, manager, "manager");
  // The outsider owns an organization of their own.
  await api.organization(outsider, "Another Org");

  expect((await orgSetting(api, owner, orgId)).body).toMatchObject({
    mode: "off",
    sites: [],
    msp: null,
    requiredByMsp: false,
  });
  expect(await inSync(api, member, orgId)).toEqual({ mode: "off", sites: [] });

  // Anyone but its owners and admins gets "not found", another
  // organization's owner included; no one signed in, "unauthorized".
  for (const who of [member, manager, stranger, outsider]) {
    expect((await orgSetting(api, who, orgId)).status).toBe(404);
    expect((await setOrg(api, who, orgId, { mode: "everySite" })).status).toBe(404);
  }
  expect((await orgSetting(api, null, orgId)).status).toBe(401);
  expect((await setOrg(api, null, orgId, { mode: "everySite" })).status).toBe(401);

  // A mode it doesn't know, a line that isn't a site, none, and no or a
  // wrong master password are each refused, and change nothing.
  const unknown = await setOrg(api, owner, orgId, { mode: "always" });
  expect(unknown.status).toBe(400);
  expect(unknown.body.message).toMatch(/off, everySite, or chosenSites/);
  const notASite = await setOrg(api, owner, orgId, { mode: "chosenSites", sites: ["bank.test", "not a site"] });
  expect(notASite.status).toBe(400);
  expect(notASite.body.message).toBe("Line 2 isn't a site, such as example.com.");
  const none = await setOrg(api, owner, orgId, { mode: "chosenSites", sites: ["", " "] });
  expect(none.status).toBe(400);
  expect(none.body.message).toBe("Add at least one site, such as example.com.");
  for (const [label, sent] of [
    ["none", await setOrg(api, owner, orgId, { mode: "everySite" }, false)],
    ["wrong", await api.call(owner, "PUT", orgPath(orgId), { mode: "everySite", ...wrong(owner) })],
  ] as const) {
    expect(sent.status, label).toBe(400);
    expect(String(sent.body?.message), label).toMatch(/Confirm this change with your master password|Invalid password/);
  }
  expect((await orgSetting(api, owner, orgId)).body.mode).toBe("off");

  // The admin turns it on for every site; the owner chooses sites, typed as
  // people type them; and back off.
  const every = await setOrg(api, admin, orgId, { mode: "everySite" });
  expect(every.status, JSON.stringify(every.body)).toBe(200);
  expect(await inSync(api, member, orgId)).toEqual({ mode: "everySite", sites: [] });
  // The same again changes nothing, and logs nothing more.
  expect((await setOrg(api, admin, orgId, { mode: "everySite" })).status).toBe(200);
  const chosen = await setOrg(api, owner, orgId, {
    mode: "chosenSites",
    sites: ["Bank.test", "", "https://mail.test/login", "bank.test"],
  });
  expect(chosen.status, JSON.stringify(chosen.body)).toBe(200);
  expect(chosen.body.sites).toEqual(["bank.test", "mail.test"]);
  expect(await inSync(api, member, orgId)).toEqual({ mode: "chosenSites", sites: ["bank.test", "mail.test"] });
  expect((await setOrg(api, owner, orgId, { mode: "off" })).status).toBe(200);
  expect(await inSync(api, member, orgId)).toEqual({ mode: "off", sites: [] });

  const events = await api.call(owner, "GET", `/api/organizations/${orgId}/events?${range()}`);
  expect(events.status, JSON.stringify(events.body)).toBe(200);
  const ours = (events.body.data as { type: number; actingUserId: string }[]).filter((e) =>
    [STOPPED, EVERY_SITE, CHOSEN_SITES].includes(e.type),
  );
  expect(ours.map((e) => [e.type, e.actingUserId]).sort()).toEqual(
    [
      [EVERY_SITE, admin.userId],
      [CHOSEN_SITES, owner.userId],
      [STOPPED, owner.userId],
    ].sort(),
  );
});

test("a person's own is theirs alone, changed with their master password, their sites kept only encrypted", async ({
  request,
}) => {
  const api = new Api(request);
  const ana = await api.account("pa-ana");
  const ben = await api.account("pa-ben");

  expect((await api.call(ana, "GET", OWN)).body).toEqual({ mode: "off", encryptedSites: null });
  expect(await inSync(api, ana)).toEqual({ mode: "off", encryptedSites: null });
  expect((await api.call(null, "GET", OWN)).status).toBe(401);
  expect((await api.call(null, "PUT", OWN, { mode: "everySite" })).status).toBe(401);

  // No or a wrong master password, a mode it doesn't know, and chosen
  // sites that aren't encrypted, are refused and change nothing.
  const sealed = encString("pa-ana-sites");
  for (const [label, body] of [
    ["none", { mode: "everySite" }],
    ["wrong", { mode: "everySite", ...wrong(ana) }],
    ["unknown", withMasterPassword(ana, { mode: "always" })],
    ["no sites", withMasterPassword(ana, { mode: "chosenSites" })],
    ["plain sites", withMasterPassword(ana, { mode: "chosenSites", encryptedSites: "bank.test" })],
  ] as const) {
    const refused = await api.call(ana, "PUT", OWN, body);
    expect(refused.status, `${label}: ${JSON.stringify(refused.body)}`).toBe(400);
  }
  expect((await api.call(ana, "GET", OWN)).body.mode).toBe("off");

  const revision = async (who: Account) =>
    (await api.call(who, "GET", "/api/accounts/revision-date")).body as number;
  const before = await revision(ana);
  const chosen = await api.call(ana, "PUT", OWN, withMasterPassword(ana, { mode: "chosenSites", encryptedSites: sealed }));
  expect(chosen.status, JSON.stringify(chosen.body)).toBe(200);
  expect(chosen.body).toEqual({ mode: "chosenSites", encryptedSites: sealed });
  expect(await inSync(api, ana)).toEqual({ mode: "chosenSites", encryptedSites: sealed });
  // Their apps sync it at the next unlock.
  expect(await revision(ana)).toBeGreaterThan(before);
  // Someone else's own is untouched.
  expect(await inSync(api, ben)).toEqual({ mode: "off", encryptedSites: null });

  // Every site keeps no sites.
  const every = await api.call(ana, "PUT", OWN, withMasterPassword(ana, { mode: "everySite", encryptedSites: sealed }));
  expect(every.body).toEqual({ mode: "everySite", encryptedSites: null });
  expect((await api.call(ana, "PUT", OWN, withMasterPassword(ana, { mode: "off" }))).status).toBe(200);
  expect(await inSync(api, ana)).toEqual({ mode: "off", encryptedSites: null });
});

test("an MSP's admins change it in a client, technicians don't, and an MSP asks again by default, on its sites, and can require it", async ({
  request,
}) => {
  const api = new Api(request);
  const mspAdmin = await api.account("pa-msp-admin");
  const technician = await api.account("pa-msp-tech");
  const member = await api.account("pa-client-member");
  const mspId = await api.msp(mspAdmin, "Passkey MSP");
  await api.addStaff(mspAdmin, mspId, technician, "technician");
  const clientId = await api.client(mspAdmin, mspId, "Harbor Dental");
  await api.addMember(mspAdmin, clientId, member, "user");

  expect((await orgSetting(api, mspAdmin, clientId)).body).toMatchObject({
    mode: "off",
    msp: { id: mspId, name: "Passkey MSP" },
    requiredByMsp: false,
  });
  const overview = await api.call(mspAdmin, "GET", `/api/keykeeper/msp/${mspId}/policies`);
  expect(overview.body.types).toContain(PASSKEY_ASK_AGAIN);
  const own = async () =>
    (
      (await api.call(mspAdmin, "GET", `/api/keykeeper/msp/${mspId}/policies`)).body.clients.find(
        (c: { id: string }) => c.id === clientId,
      ).own as { type: number }[]
    ).map((p) => p.type);
  expect(await own()).not.toContain(PASSKEY_ASK_AGAIN);
  expect((await orgSetting(api, technician, clientId)).status).toBe(404);
  expect((await setOrg(api, technician, clientId, { mode: "everySite" })).status).toBe(404);

  // An MSP admin turns it on in the client: its own setting from then on,
  // in the MSP's activity log.
  expect((await setOrg(api, mspAdmin, clientId, { mode: "everySite" })).status).toBe(200);
  expect(await inSync(api, member, clientId)).toEqual({ mode: "everySite", sites: [] });
  expect(await own()).toContain(PASSKEY_ASK_AGAIN);
  const activity = await api.call(mspAdmin, "GET", `/api/keykeeper/msp/${mspId}/events`);
  expect(
    (activity.body.data as { event: string; detail: string | null }[]).map((e) => `${e.event}:${e.detail}`),
  ).toContain("client_passkey_ask_again_set:everySite");

  // A default on chosen sites, checked, reaches the client that follows
  // (Use default first); a site that isn't one is refused.
  const back = await api.call(mspAdmin, "POST", `/api/keykeeper/msp/${mspId}/policies/${PASSKEY_ASK_AGAIN}/apply`, {
    clients: [clientId],
  });
  expect(back.status, JSON.stringify(back.body)).toBe(200);
  expect(await inSync(api, member, clientId)).toEqual({ mode: "off", sites: [] });
  const bad = await api.call(mspAdmin, "PUT", `/api/keykeeper/msp/${mspId}/policies/${PASSKEY_ASK_AGAIN}`, {
    enabled: true,
    data: { sites: ["bank.test", "not a site"] },
  });
  expect(bad.status).toBe(400);
  expect(bad.body.message).toBe("Line 2 isn't a site, such as example.com.");
  const byDefault = await api.call(mspAdmin, "PUT", `/api/keykeeper/msp/${mspId}/policies/${PASSKEY_ASK_AGAIN}`, {
    enabled: true,
    data: { sites: ["Bank.test", "https://mail.test/x"], surprise: 1 },
  });
  expect(byDefault.status, JSON.stringify(byDefault.body)).toBe(200);
  expect(byDefault.body.changed.map((c: { id: string }) => c.id)).toEqual([clientId]);
  expect(await inSync(api, member, clientId)).toEqual({ mode: "chosenSites", sites: ["bank.test", "mail.test"] });
  const saved = (await api.call(mspAdmin, "GET", `/api/keykeeper/msp/${mspId}/policies`)).body.defaults.find(
    (d: { type: number }) => d.type === PASSKEY_ASK_AGAIN,
  );
  expect(saved.data).toEqual({ sites: ["bank.test", "mail.test"] });
  expect(await own()).not.toContain(PASSKEY_ASK_AGAIN);

  // Required for every client: nobody changes it there.
  const required = await api.call(mspAdmin, "PUT", `/api/keykeeper/msp/${mspId}/policies/${PASSKEY_ASK_AGAIN}`, {
    enabled: true,
    data: { sites: ["bank.test", "mail.test"] },
    required: true,
  });
  expect(required.status, JSON.stringify(required.body)).toBe(200);
  const refused = await setOrg(api, mspAdmin, clientId, { mode: "off" });
  expect(refused.status).toBe(400);
  expect(refused.body.message).toMatch(/requires this policy for every client/);
  expect((await orgSetting(api, mspAdmin, clientId)).body).toMatchObject({
    mode: "chosenSites",
    requiredByMsp: true,
  });
});
