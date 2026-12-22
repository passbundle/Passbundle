// The browser extensions on an organization's computers (DESIGN.md, "Browser
// extension management"): each member's desktop app reports them per
// computer, only from a member's work account and only while an organization
// they've joined (not through an MSP) has "Browser extensions on computers"
// on; on by default for a business and an MSP's client. Only the
// organization's owners and admins, and its MSP's staff who manage it, see
// them. A flagged extension new to a computer is one event in each
// organization's log that sees it, never more than one per extension per
// computer, at most 20 a report, and the rest with the next. A report is for
// the organizations that saw it: when they change, it goes, and the next one
// is for those that see it then. A newer read is never replaced by an older
// one, and an incomplete one keeps the time of the last complete read.
import { randomUUID } from "node:crypto";

import { expect, test } from "@playwright/test";

import { type Account, Api, encString, hasTotp, nextTotp } from "./support";

const INVENTORY_ON = 1677;
const INVENTORY_OFF = 1678;
const FLAGGED = 1679;

const LASTPASS = "hdokiejnpimakedhajhdlcegeplioahd";
const DARK_READER = "eimadpbcbfnmbkopoojfekhnkhdbieeh";
const UBLOCK = "ddkjiahejlhfcafbddmgiahcphecmpfh";

type Session = { token: string };
type Extension = {
  id: string;
  name: string;
  version: string;
  source: string;
  enabled: boolean;
  permissions: string[];
  hosts: string[];
  flags: string[];
};
type Profile = { browser: string; work: boolean; name?: string | null; extensions: Extension[] };
type Computer = {
  memberId: string;
  email: string;
  name: string | null;
  deviceId: string;
  deviceType: number;
  computer: string | null;
  reportedAt: string;
  complete: boolean;
  completeAt: string | null;
  profiles: Profile[];
};

const ext = (id: string, name: string, flags: string[] = [], more: Partial<Extension> = {}): Extension => ({
  id,
  name,
  version: "1.0.0",
  source: "store",
  enabled: true,
  permissions: [],
  hosts: [],
  flags,
  ...more,
});
const lastPass = () =>
  ext(LASTPASS, "LastPass: Free Password Manager", ["passwordManager", "allSites"], {
    version: "4.150.0",
    permissions: ["scripting", "storage", "tabs"],
    hosts: ["<all_urls>"],
  });
const darkReader = () => ext(DARK_READER, "Dark Reader", ["allSites"], { hosts: ["<all_urls>"] });
const uBlock = () => ext(UBLOCK, "uBlock Origin Lite", [], { permissions: ["declarativeNetRequest"] });
const work = (extensions: Extension[], name = "Work", browser = "chrome"): Profile => ({
  browser,
  work: true,
  name,
  extensions,
});
const other = (extensions: Extension[], browser = "chrome"): Profile => ({ browser, work: false, extensions });

const setting = (orgId: string) => `/api/keykeeper/organizations/${orgId}/extension-inventory-setting`;
const viewPath = (orgId: string) => `/api/keykeeper/organizations/${orgId}/extension-inventory`;
const mspPath = (mspId: string) => `/api/keykeeper/msp/${mspId}/extension-inventory`;
/** Each read's count, as the app keeps it: always above the last. */
let reads = Date.now();
/**
 * A report, as the app sends it: a complete read with the next count, unless
 * the body says otherwise.
 */
const report = (api: Api, as: Session, body: unknown) =>
  api.call(as, "PUT", "/api/keykeeper/extension-inventory", {
    complete: true,
    revision: ++reads,
    ...(body as object),
  });

/**
 * A session of PassBundle's desktop app for someone, on a device of its own
 * (or the one given, as two accounts on one computer share it), signed in as
 * the app signs in.
 */
async function desktop(
  api: Api,
  who: Account,
  device: string = randomUUID(),
  deviceType = "6",
): Promise<Session> {
  const signIn = (extra: Record<string, string> = {}) =>
    api.signIn(who.email, who.password, {
      deviceType,
      deviceIdentifier: device,
      deviceName: "PassBundle on Windows",
      client_id: "desktop",
      ...extra,
    });
  let signedIn = await signIn();
  if (signedIn.status === 400 && hasTotp(who.email)) {
    signedIn = await signIn({ twoFactorProvider: "0", twoFactorToken: await nextTotp(who.email) });
  }
  expect(signedIn.status, JSON.stringify(signedIn.body)).toBe(200);
  return { token: signedIn.body.access_token as string };
}

async function turn(api: Api, who: Account, orgId: string, enabled: boolean) {
  const saved = await api.call(who, "PUT", setting(orgId), { enabled });
  expect(saved.status, JSON.stringify(saved.body)).toBe(200);
  expect(saved.body.enabled).toBe(enabled);
  return saved.body;
}

async function seenBy(api: Api, as: Session): Promise<string[]> {
  const seen = await api.call(as, "GET", "/api/keykeeper/extension-inventory/seen-by");
  expect(seen.status, JSON.stringify(seen.body)).toBe(200);
  return (seen.body.data as { id: string; name: string }[]).map((o) => o.name);
}

async function computersIn(api: Api, who: Account, orgId: string): Promise<Computer[]> {
  const seen = await api.call(who, "GET", viewPath(orgId));
  expect(seen.status, JSON.stringify(seen.body)).toBe(200);
  expect(seen.body.on).toBe(true);
  return seen.body.computers;
}

const range = () => {
  const now = Date.now();
  return `start=${new Date(now - 3_600_000).toISOString()}&end=${new Date(now + 3_600_000).toISOString()}`;
};

type LoggedEvent = {
  type: number;
  actingUserId: string | null;
  organizationUserId: string | null;
  keykeeperDetail: string | null;
};

/** Every event in the organization's log this hour, page by page, each once. */
async function orgEvents(api: Api, owner: Account, orgId: string): Promise<LoggedEvent[]> {
  const all = new Map<string, LoggedEvent>();
  let page = `/api/organizations/${orgId}/events?${range()}`;
  for (let i = 0; i < 20; i++) {
    const events = await api.call(owner, "GET", page);
    expect(events.status, JSON.stringify(events.body)).toBe(200);
    for (const event of events.body.data as (LoggedEvent & { id?: string; date: string })[]) {
      all.set(event.id ?? JSON.stringify(event), event);
    }
    const next = events.body.continuationToken as string | null;
    if (!next) {
      break;
    }
    page = `/api/organizations/${orgId}/events?${range()}&continuationToken=${encodeURIComponent(next)}`;
  }
  return [...all.values()];
}

/** A company's own organization with the Business preset; its owner gets an authenticator first. */
async function businessOrg(api: Api, owner: Account, name: string) {
  await api.giveAuthenticator(owner);
  const created = await api.call(owner, "POST", "/api/keykeeper/organizations", {
    name,
    collectionName: encString(`everyone-${name}`),
    adminsCollectionName: encString(`admins-${name}`),
    preset: "business",
    ...(await api.orgCreation(owner, name)),
  });
  expect(created.status, JSON.stringify(created.body)).toBe(200);
  return created.body.id as string;
}

test("on by default for a business and an MSP's client, off for a family; its owners, admins, and MSP admins change it, and nobody else sees it", async ({
  request,
}) => {
  test.setTimeout(180_000);
  const api = new Api(request);
  const [owner, admin, member, poc, outsider, bizOwner, mspAdmin, technician, clientOwner] = await Promise.all([
    api.account("Owner"),
    api.account("Admin"),
    api.account("Member"),
    api.account("Poc"),
    api.account("Outsider"),
    api.account("BizOwner"),
    api.account("MspAdmin"),
    api.account("Technician"),
    api.account("ClientOwner"),
  ]);

  // Made the upstream way (a family or a group): off.
  const family = await api.organization(owner, "Family");
  expect((await api.call(owner, "GET", setting(family))).body).toEqual({ enabled: false, msp: null });
  // A business made with the Business preset: on, with no row written for it.
  const business = await businessOrg(api, bizOwner, `Harbor Dental ${randomUUID().slice(0, 6)}`);
  expect((await api.call(bizOwner, "GET", setting(business))).body).toEqual({ enabled: true, msp: null });

  await api.addMember(owner, family, admin, "admin");
  await api.addMember(owner, family, member, "user");
  await api.addCustomMember(owner, family, poc, { manageUsers: true, managePolicies: true, accessReports: true });

  // The owner turns it on, an admin off; saving what's there changes nothing.
  await turn(api, owner, family, true);
  await turn(api, admin, family, false);
  await turn(api, admin, family, false);
  await turn(api, owner, family, true);

  // A member, a custom role, someone outside, and another organization's
  // owner get "not found", never 403; someone signed out, 401.
  for (const who of [member, poc, outsider, bizOwner]) {
    expect((await api.call(who, "GET", setting(family))).status, who.email).toBe(404);
    expect((await api.call(who, "PUT", setting(family), { enabled: false })).status, who.email).toBe(404);
  }
  expect((await api.call(null, "GET", setting(family))).status).toBe(401);
  expect((await api.call(owner, "GET", setting(family))).body.enabled).toBe(true);

  // Each change is in the organization's log, by who made it.
  const changes = (await orgEvents(api, owner, family))
    .filter((e) => [INVENTORY_ON, INVENTORY_OFF].includes(e.type))
    .map((e) => `${e.type}:${e.actingUserId}`)
    .sort();
  expect(changes).toEqual(
    [`${INVENTORY_ON}:${owner.userId}`, `${INVENTORY_ON}:${owner.userId}`, `${INVENTORY_OFF}:${admin.userId}`].sort(),
  );

  // An MSP's client is on by default, with or without the default policies,
  // and says which MSP manages it.
  const mspName = `Northwind IT ${randomUUID().slice(0, 6)}`;
  const mspId = await api.msp(mspAdmin, mspName);
  const dental = await api.client(mspAdmin, mspId, "Acme Dental", "business");
  const law = await api.client(mspAdmin, mspId, "Acme Law");
  for (const client of [dental, law]) {
    expect((await api.call(mspAdmin, "GET", setting(client))).body).toEqual({
      enabled: true,
      msp: { id: mspId, name: mspName },
    });
  }
  // A technician, an admin in each client, neither sees nor changes it.
  await api.addStaff(mspAdmin, mspId, technician, "technician");
  await api.confirmPending(mspAdmin, mspId);
  expect((await api.call(technician, "GET", setting(law))).status).toBe(404);
  expect((await api.call(technician, "PUT", setting(law), { enabled: false })).status).toBe(404);
  // The MSP's admin turns it off in one client, and the client's own owner
  // back on: both in the MSP's activity.
  await turn(api, mspAdmin, law, false);
  await api.giveAuthenticator(clientOwner);
  await api.addMember(mspAdmin, law, clientOwner, "owner");
  await turn(api, clientOwner, law, true);
  const activity = await api.call(mspAdmin, "GET", `/api/keykeeper/msp/${mspId}/events`);
  const recorded = (activity.body.data as { event: string; detail: string | null }[]).map(
    (e) => `${e.event}:${e.detail}`,
  );
  expect(recorded).toContain("client_extension_inventory_set:off");
  expect(recorded).toContain("client_extension_inventory_set:on");
});

test("only a member's work account reports, from PassBundle's desktop app, and only what the report names is kept", async ({
  request,
}) => {
  test.setTimeout(120_000);
  const api = new Api(request);
  const [owner, ana, solo, offOwner, ben] = await Promise.all([
    api.account("Owner"),
    api.account("Ana"),
    api.account("Solo"),
    api.account("OffOwner"),
    api.account("Ben"),
  ]);
  const name = `Contoso ${randomUUID().slice(0, 6)}`;
  const orgId = await api.organization(owner, name);
  await turn(api, owner, orgId, true);
  const anaId = await api.addMember(owner, orgId, ana, "user");
  // Ben is only in an organization that has it off.
  const offOrg = await api.organization(offOwner, "Off");
  await api.addMember(offOwner, offOrg, ben, "user");

  const device = randomUUID();
  const anaApp = await desktop(api, ana, device);
  expect(await seenBy(api, anaApp)).toEqual([name]);
  const body = {
    computer: "ANA-LAPTOP",
    profiles: [
      work([lastPass(), uBlock()]),
      // Another profile: no name. A field the server doesn't know is dropped.
      other([{ ...darkReader(), history: "https://history.example.test/" } as Extension]),
    ],
    history: ["https://history.example.test/visited"],
  };
  const kept = await report(api, anaApp, body);
  expect(kept.status, JSON.stringify(kept.body)).toBe(200);
  expect(kept.body).toMatchObject({
    object: "keykeeperExtensionInventory",
    kept: true,
    seenBy: [{ id: orgId, name }],
    alerts: 2,
  });

  // The owner sees the computer, the person, and only what the report named.
  const response = await api.call(owner, "GET", viewPath(orgId));
  expect(response.status).toBe(200);
  expect(JSON.stringify(response.body)).not.toContain("history.example.test");
  const computers = response.body.computers as Computer[];
  expect(computers).toHaveLength(1);
  const [computer] = computers;
  expect(computer).toMatchObject({
    memberId: anaId,
    email: ana.email,
    deviceId: device,
    deviceType: 6,
    computer: "ANA-LAPTOP",
  });
  expect(computer.reportedAt).toEqual(expect.any(String));
  expect(computer.profiles).toHaveLength(2);
  expect(computer.profiles[0]).toMatchObject({ browser: "chrome", work: true, name: "Work" });
  expect(computer.profiles[0].extensions.map((e) => e.id).sort()).toEqual([LASTPASS, UBLOCK].sort());
  expect(computer.profiles[0].extensions.find((e) => e.id === LASTPASS)).toEqual(lastPass());
  expect(computer.profiles[1]).toMatchObject({ browser: "chrome", work: false });
  expect(computer.profiles[1].name ?? null).toBeNull();
  expect(computer.profiles[1].extensions).toEqual([darkReader()]);

  // The web vault's session (and so a phone's, or the extension's) doesn't report.
  const fromWeb = await report(api, ana, body);
  expect(fromWeb.status).toBe(400);
  expect(JSON.stringify(fromWeb.body)).toContain("Only PassBundle's desktop app reports browser extensions.");

  // A personal account, and a member of an organization with it off: nothing kept.
  for (const who of [solo, ben]) {
    const app = await desktop(api, who);
    expect(await seenBy(api, app), who.email).toEqual([]);
    const ignored = await report(api, app, body);
    expect(ignored.status, JSON.stringify(ignored.body)).toBe(200);
    expect(ignored.body).toMatchObject({ kept: false, seenBy: [], alerts: 0 });
  }
  expect((await computersIn(api, owner, orgId)).map((c) => c.email)).toEqual([ana.email]);
  expect((await api.call(offOwner, "GET", viewPath(offOrg))).body).toMatchObject({ on: false, computers: [] });
});

test("a report that names another profile, or a field the server doesn't take, is refused in plain words", async ({
  request,
}) => {
  test.setTimeout(90_000);
  const api = new Api(request);
  const [owner, val, wes] = await Promise.all([api.account("Owner"), api.account("Val"), api.account("Wes")]);
  const orgId = await api.organization(owner, "Contoso");
  await turn(api, owner, orgId, true);
  await api.addMember(owner, orgId, val, "user");
  await api.addMember(owner, orgId, wes, "user");
  // Two people's apps: each account sends at most 10 reports at once.
  const apps = [await desktop(api, val), await desktop(api, wes)];

  const refused: [string, unknown, string?][] = [
    [
      "another profile with its name",
      { computer: "PC", profiles: [{ ...other([uBlock()]), name: "Personal stuff" }] },
      "Only a work profile is sent with its name.",
    ],
    ["a flag the server doesn't know", { computer: "PC", profiles: [work([ext(UBLOCK, "uBlock", ["somethingNew"])])] }],
    ["a browser it doesn't know", { computer: "PC", profiles: [work([uBlock()], "Work", "netscape")] }],
    ["a source it doesn't know", { computer: "PC", profiles: [work([ext(UBLOCK, "uBlock", [], { source: "magic" })])] }],
    ["more than 50 profiles", { computer: "PC", profiles: Array.from({ length: 51 }, () => other([uBlock()])) }],
    ["a computer name over 64 characters", { computer: "x".repeat(65), profiles: [work([uBlock()])] }],
    ["an extension without an id", { computer: "PC", profiles: [work([ext("", "Nothing")])] }],
    [
      "301 extensions in a profile",
      {
        computer: "PC",
        profiles: [work(Array.from({ length: 301 }, (_, i) => ext(`plain${String(i).padStart(3, "0")}`, "Plain")))],
      },
    ],
    [
      "201 hosts in an extension",
      {
        computer: "PC",
        profiles: [work([ext(UBLOCK, "uBlock", [], { hosts: Array.from({ length: 201 }, (_, i) => `https://h${i}.example.test/*`) })])],
      },
    ],
    ["no word on whether the read was complete", { computer: "PC", complete: null, profiles: [work([uBlock()])] }],
    ["no count of the read", { computer: "PC", revision: null, profiles: [work([uBlock()])] }],
    ["a count of 0", { computer: "PC", revision: 0, profiles: [work([uBlock()])] }],
  ];
  for (const [i, [what, body, words]] of refused.entries()) {
    const answer = await report(api, apps[i < 7 ? 0 : 1], body);
    expect(answer.status, `${what}: ${JSON.stringify(answer.body)}`).toBe(400);
    if (words) {
      expect(JSON.stringify(answer.body), what).toContain(words);
    }
  }
  // Nothing of them was kept.
  expect(await computersIn(api, owner, orgId)).toEqual([]);

  // The limits themselves are fine.
  const most = await report(api, apps[1], {
    computer: "x".repeat(64),
    profiles: [
      work([
        ...Array.from({ length: 299 }, (_, i) => ext(`plain${String(i).padStart(3, "0")}`, "Plain")),
        ext(UBLOCK, "uBlock", [], { hosts: Array.from({ length: 200 }, (_, i) => `https://h${i}.example.test/*`) }),
      ]),
    ],
  });
  expect(most.status, JSON.stringify(most.body)).toBe(200);
});

/**
 * Profiles that come to exactly `target` bytes of JSON, as the server keeps
 * them: extensions of 200 long hosts each, and the last host of the length
 * that's left.
 */
function profilesOf(target: number): Profile[] {
  let n = 0;
  const host = (length: number) => {
    const start = `https://${String(++n).padStart(7, "0")}.example.test/`;
    return start + "a".repeat(length - start.length);
  };
  const profile = other([]);
  let size = JSON.stringify([profile]).length;
  const add = (extension: Extension) => {
    size += JSON.stringify(extension).length + (profile.extensions.length > 0 ? 1 : 0);
    profile.extensions.push(extension);
    return extension;
  };
  const addHost = (extension: Extension, length: number) => {
    const h = host(length);
    size += h.length + 2 + (extension.hosts.length > 0 ? 1 : 0);
    extension.hosts.push(h);
  };
  const filler = () => ext(`filler${String(profile.extensions.length).padStart(5, "0")}`, "Filler");
  let last = add(filler());
  while (target - size > 259) {
    if (last.hosts.length === 199) {
      last = add(filler());
      continue;
    }
    addHost(last, target - size > 60_000 ? 250 : 200);
  }
  addHost(last, target - size - (last.hosts.length > 0 ? 3 : 2));
  expect(JSON.stringify([profile]).length).toBe(target);
  return [profile];
}

test("a report's profiles come to at most 4 MB, and one just past is refused in plain words, not as too large a request", async ({
  request,
}) => {
  test.setTimeout(120_000);
  const api = new Api(request);
  const [owner, val] = await Promise.all([api.account("Owner"), api.account("Val")]);
  const orgId = await api.organization(owner, "Contoso");
  await turn(api, owner, orgId, true);
  await api.addMember(owner, orgId, val, "user");
  const app = await desktop(api, val);
  const MOST = 4 * 1024 * 1024;

  const over = profilesOf(MOST + 1);
  const refused = await report(api, app, { computer: "PC", profiles: over });
  expect(refused.status, JSON.stringify(refused.body).slice(0, 300)).toBe(400);
  expect(JSON.stringify(refused.body)).toContain("A report's profiles come to at most 4 MB.");
  expect(await computersIn(api, owner, orgId)).toEqual([]);

  const most = profilesOf(MOST);
  const kept = await report(api, app, { computer: "PC", profiles: most });
  expect(kept.status, JSON.stringify(kept.body).slice(0, 300)).toBe(200);
  expect(kept.body.kept).toBe(true);
  const [computer] = await computersIn(api, owner, orgId);
  expect(computer.profiles[0].extensions).toHaveLength(most[0].extensions.length);
});

test("a newer read is never replaced by an older one, and an incomplete read keeps the last complete time", async ({
  request,
}) => {
  test.setTimeout(90_000);
  const api = new Api(request);
  const [owner, ana] = await Promise.all([api.account("Owner"), api.account("Ana")]);
  const orgId = await api.organization(owner, "Contoso");
  await turn(api, owner, orgId, true);
  await api.addMember(owner, orgId, ana, "user");
  const app = await desktop(api, ana);
  const send = async (body: object) => {
    const answer = await report(api, app, { computer: "ANA-PC", ...body });
    expect(answer.status, JSON.stringify(answer.body)).toBe(200);
    return answer.body;
  };

  const newer = reads + 1_000;
  expect(await send({ revision: newer, profiles: [work([lastPass()])] })).toMatchObject({ kept: true, newer: null });
  // One that took longer on the way: the newer read stays, and the answer says so.
  expect(await send({ revision: newer - 1, profiles: [work([])] })).toMatchObject({ kept: true, newer });
  let [computer] = await computersIn(api, owner, orgId);
  expect(computer.profiles[0].extensions.map((e) => e.id)).toEqual([LASTPASS]);
  expect(computer.complete).toBe(true);
  expect(computer.completeAt).toBe(computer.reportedAt);
  const whole = computer.completeAt;

  // A read that couldn't be finished: kept as incomplete, with the last
  // complete time, never as a computer with no extensions.
  await send({ revision: newer + 1, complete: false, profiles: [work([])] });
  [computer] = await computersIn(api, owner, orgId);
  expect(computer.complete).toBe(false);
  expect(computer.completeAt).toBe(whole);

  // Each of the desktop app's kinds of computer reports; a phone doesn't.
  for (const deviceType of ["6", "7", "8"]) {
    const kept = await report(api, await desktop(api, ana, randomUUID(), deviceType), {
      computer: `PC-${deviceType}`,
      profiles: [work([uBlock()])],
    });
    expect(kept.body.kept, deviceType).toBe(true);
  }
  const phone = await report(api, await desktop(api, ana, randomUUID(), "0"), {
    computer: "PHONE",
    profiles: [work([uBlock()])],
  });
  expect(phone.status).toBe(400);
});

test("a new organization seeing a computer never sees what was read before, and one that stops takes its read along", async ({
  request,
}) => {
  test.setTimeout(120_000);
  const api = new Api(request);
  const [acmeOwner, bakerOwner, ana] = await Promise.all([
    api.account("AcmeOwner"),
    api.account("BakerOwner"),
    api.account("Ana"),
  ]);
  const acme = await api.organization(acmeOwner, "Acme");
  const baker = await api.organization(bakerOwner, "Baker");
  await api.addMember(acmeOwner, acme, ana, "user");
  await api.addMember(bakerOwner, baker, ana, "user");
  await turn(api, acmeOwner, acme, true);
  const app = await desktop(api, ana);
  expect((await report(api, app, { computer: "ANA-PC", profiles: [work([lastPass()], "Acme")] })).body.kept).toBe(true);
  expect((await computersIn(api, acmeOwner, acme)).map((c) => c.computer)).toEqual(["ANA-PC"]);

  // Baker turns it on, then Acme off, while the computer is offline: Baker
  // sees nothing read for Acme.
  await turn(api, bakerOwner, baker, true);
  expect(await computersIn(api, bakerOwner, baker)).toEqual([]);
  await turn(api, acmeOwner, acme, false);
  expect(await computersIn(api, bakerOwner, baker)).toEqual([]);

  // It syncs: a fresh read, for Baker.
  const fresh = await report(api, app, { computer: "ANA-PC", profiles: [work([lastPass()])] });
  expect(fresh.body).toMatchObject({ kept: true, seenBy: [{ id: baker, name: "Baker" }] });
  expect((await computersIn(api, bakerOwner, baker)).map((c) => c.computer)).toEqual(["ANA-PC"]);
});

test("a report makes at most 20 events in each organization, and the rest go out once with the next, even if removed", async ({
  request,
}) => {
  test.setTimeout(180_000);
  const api = new Api(request);
  const [acmeOwner, bakerOwner, ana] = await Promise.all([
    api.account("AcmeOwner"),
    api.account("BakerOwner"),
    api.account("Ana"),
  ]);
  const acme = await api.organization(acmeOwner, "Acme");
  const baker = await api.organization(bakerOwner, "Baker");
  for (const [owner, orgId] of [
    [acmeOwner, acme],
    [bakerOwner, baker],
  ] as const) {
    await api.addMember(owner, orgId, ana, "user");
    await turn(api, owner, orgId, true);
  }
  const app = await desktop(api, ana);
  const flags = Array.from({ length: 21 }, (_, i) =>
    ext(`flagged${String(i).padStart(2, "0")}${"a".repeat(24)}`, `Flagged ${i}`, ["sideloaded"], {
      source: "sideloaded",
    }),
  );
  const first = await report(api, app, { computer: "ANA-PC", profiles: [work(flags)] });
  expect(first.body.alerts).toBe(40);
  const flaggedIn = async (owner: Account, orgId: string) =>
    (await orgEvents(api, owner, orgId)).filter((e) => e.type === FLAGGED).map((e) => e.keykeeperDetail ?? "");
  const told = await flaggedIn(acmeOwner, acme);
  expect(told).toHaveLength(20);
  const waiting = flags.find((f) => !told.some((d) => d.includes(f.id)))!;

  // Removed before the next report, which tells each organization of it, once.
  const rest = flags.filter((f) => f.id !== waiting.id);
  expect((await report(api, app, { computer: "ANA-PC", profiles: [work(rest)] })).body.alerts).toBe(2);
  expect((await report(api, app, { computer: "ANA-PC", profiles: [work(rest)] })).body.alerts).toBe(0);
  for (const [owner, orgId] of [
    [acmeOwner, acme],
    [bakerOwner, baker],
  ] as const) {
    const details = await flaggedIn(owner, orgId);
    expect(details).toHaveLength(21);
    expect(details.filter((d) => d.includes(waiting.id))).toHaveLength(1);
  }
});

test("only the organization's owners and admins see its computers, never its MSP's people's, and its MSP's staff who manage it see each client's numbers", async ({
  request,
}) => {
  test.setTimeout(180_000);
  const api = new Api(request);
  const [owner, admin, member, poc, outsider, otherOwner, mspAdmin, technician, otherMspAdmin, ana] =
    await Promise.all([
      api.account("Owner"),
      api.account("Admin"),
      api.account("Member"),
      api.account("Poc"),
      api.account("Outsider"),
      api.account("OtherOwner"),
      api.account("MspAdmin"),
      api.account("Technician"),
      api.account("OtherMspAdmin"),
      api.account("Ana"),
    ]);

  // An organization's own: owners and admins only.
  const orgId = await api.organization(owner, "Contoso");
  await turn(api, owner, orgId, true);
  await api.addMember(owner, orgId, admin, "admin");
  await api.addMember(owner, orgId, member, "user");
  await api.addCustomMember(owner, orgId, poc, { manageUsers: true, accessReports: true, accessEventLogs: true });
  await api.organization(otherOwner, "Fabrikam");
  expect((await report(api, await desktop(api, member), { computer: "MEMBER-PC", profiles: [work([lastPass()])] })).body.kept).toBe(
    true,
  );
  for (const who of [owner, admin]) {
    expect((await computersIn(api, who, orgId)).map((c) => c.computer), who.email).toEqual(["MEMBER-PC"]);
  }
  for (const who of [member, poc, outsider, otherOwner]) {
    const refused = await api.call(who, "GET", viewPath(orgId));
    expect(refused.status, who.email).toBe(404);
    expect(JSON.stringify(refused.body)).not.toContain("MEMBER-PC");
  }
  expect((await api.call(null, "GET", viewPath(orgId))).status).toBe(401);
  expect((await api.call(owner, "GET", viewPath(randomUUID()))).status).toBe(404);
  // Off: it says so, and lists nothing.
  await turn(api, owner, orgId, false);
  expect((await api.call(owner, "GET", viewPath(orgId))).body).toMatchObject({ on: false, computers: [] });

  // An MSP's client: its own member's two computers; the technician's own
  // computer is never the client's.
  const mspId = await api.msp(mspAdmin, `Northwind IT ${randomUUID().slice(0, 6)}`);
  const dental = await api.client(mspAdmin, mspId, "Acme Dental", "business");
  const law = await api.client(mspAdmin, mspId, "Acme Law");
  await api.addStaff(mspAdmin, mspId, technician, "technician");
  await api.confirmPending(mspAdmin, mspId);
  await api.addMember(mspAdmin, dental, ana, "user");
  const home = await desktop(api, ana);
  const laptop = await desktop(api, ana);
  expect((await report(api, home, { computer: "ANA-HOME", profiles: [work([lastPass(), darkReader()])] })).body.kept).toBe(true);
  expect((await report(api, laptop, { computer: "ANA-LAPTOP", profiles: [work([lastPass(), uBlock()])] })).body.kept).toBe(
    true,
  );
  const techApp = await desktop(api, technician);
  expect(await seenBy(api, techApp)).toEqual([]);
  expect((await report(api, techApp, { computer: "TECH-PC", profiles: [work([lastPass()])] })).body.kept).toBe(false);
  expect((await computersIn(api, mspAdmin, dental)).map((c) => c.computer).sort()).toEqual(["ANA-HOME", "ANA-LAPTOP"]);

  const summaryFor = async (who: Account) => {
    const seen = await api.call(who, "GET", mspPath(mspId));
    expect(seen.status, JSON.stringify(seen.body)).toBe(200);
    return seen.body.data as {
      organizationId: string;
      on: boolean;
      computers: number;
      incomplete: number;
      flagged: number;
      passwordManagers: number;
      computersWithPasswordManagers: number;
    }[];
  };
  for (const who of [mspAdmin, technician]) {
    const clients = await summaryFor(who);
    expect(clients.map((c) => c.organizationId).sort(), who.email).toEqual([dental, law].sort());
    expect(clients.find((c) => c.organizationId === dental)).toEqual({
      organizationId: dental,
      on: true,
      computers: 2,
      incomplete: 0,
      flagged: 2,
      passwordManagers: 1,
      computersWithPasswordManagers: 2,
    });
    expect(clients.find((c) => c.organizationId === law)).toMatchObject({ on: true, computers: 0, flagged: 0 });
  }
  // Nothing that names a computer, a person, or an extension.
  const text = JSON.stringify(await summaryFor(mspAdmin));
  for (const word of ["ANA-HOME", "ANA-LAPTOP", ana.email, LASTPASS]) {
    expect(text).not.toContain(word);
  }
  // Another MSP's staff, the client's own member, someone signed out, and an
  // MSP that doesn't exist: "not found", or signed out.
  const otherMsp = await api.msp(otherMspAdmin, `Litware IT ${randomUUID().slice(0, 6)}`);
  const theirOwn = await api.call(otherMspAdmin, "GET", mspPath(otherMsp));
  expect(theirOwn.status).toBe(200);
  expect(theirOwn.body.data).toEqual([]);
  for (const who of [otherMspAdmin, ana]) {
    expect((await api.call(who, "GET", mspPath(mspId))).status, who.email).toBe(404);
  }
  expect((await api.call(null, "GET", mspPath(mspId))).status).toBe(401);
  expect((await api.call(mspAdmin, "GET", mspPath(randomUUID()))).status).toBe(404);
});

test("a flagged extension new to a computer is one event in the log, never more than one per extension per computer", async ({
  request,
}) => {
  test.setTimeout(120_000);
  const api = new Api(request);
  const [owner, ana, ben, cy] = await Promise.all([
    api.account("Owner"),
    api.account("Ana"),
    api.account("Ben"),
    api.account("Cy"),
  ]);
  const orgId = await api.organization(owner, "Contoso");
  await turn(api, owner, orgId, true);
  const anaId = await api.addMember(owner, orgId, ana, "user");
  await api.addMember(owner, orgId, ben, "user");
  await api.addMember(owner, orgId, cy, "user");
  const flagged = async () => (await orgEvents(api, owner, orgId)).filter((e) => e.type === FLAGGED);
  const alertsFrom = async (as: Session, body: unknown) => {
    const answer = await report(api, as, body);
    expect(answer.status, JSON.stringify(answer.body)).toBe(200);
    expect(answer.body.kept).toBe(true);
    return answer.body.alerts as number;
  };

  // The computer's first report: each flagged extension, once.
  const shared = randomUUID();
  const anaOnShared = await desktop(api, ana, shared);
  expect(
    await alertsFrom(anaOnShared, { computer: "SHARED-PC", profiles: [work([lastPass(), darkReader(), uBlock()])] }),
  ).toBe(2);
  const first = await flagged();
  expect(first).toHaveLength(2);
  for (const event of first) {
    expect(event.organizationUserId).toBe(anaId);
    expect(event.actingUserId).toBe(ana.userId);
  }
  const details = first.map((e) => e.keykeeperDetail ?? "");
  const lastPassDetail = details.find((d) => d.includes(LASTPASS))!;
  expect(lastPassDetail).toContain("LastPass: Free Password Manager");
  expect(lastPassDetail).toContain("4.150.0");
  expect(lastPassDetail).toContain("Chrome");
  expect(lastPassDetail).toContain("SHARED-PC");
  expect(lastPassDetail).toContain("another password manager");
  expect(lastPassDetail).toContain("access to all sites");
  expect(details.find((d) => d.includes(DARK_READER))).toContain("access to all sites");

  // Again, in another profile and another browser, taken away and back, and
  // from another account on the same computer: no more.
  expect(await alertsFrom(anaOnShared, { computer: "SHARED-PC", profiles: [work([lastPass(), darkReader()])] })).toBe(0);
  expect(
    await alertsFrom(anaOnShared, {
      computer: "SHARED-PC",
      profiles: [work([uBlock()]), other([lastPass(), darkReader()], "edge")],
    }),
  ).toBe(0);
  expect(await alertsFrom(anaOnShared, { computer: "SHARED-PC", profiles: [work([lastPass(), darkReader()])] })).toBe(0);
  const benOnShared = await desktop(api, ben, shared);
  expect(await alertsFrom(benOnShared, { computer: "SHARED-PC", profiles: [work([lastPass()])] })).toBe(0);
  expect(await flagged()).toHaveLength(2);

  // Another computer: its own.
  const anaElsewhere = await desktop(api, ana);
  expect(await alertsFrom(anaElsewhere, { computer: "ANA-LAPTOP", profiles: [work([lastPass(), uBlock()])] })).toBe(1);
  expect(await flagged()).toHaveLength(3);

  // At most 20 a report; the rest wait and go out with the next.
  const many = Array.from({ length: 25 }, (_, i) =>
    ext(`flagged${String(i).padStart(2, "0")}${"a".repeat(24)}`, `Flagged ${i}`, ["cookies"]),
  );
  const cyApp = await desktop(api, cy);
  expect(await alertsFrom(cyApp, { computer: "CY-PC", profiles: [work(many)] })).toBe(20);
  expect(await alertsFrom(cyApp, { computer: "CY-PC", profiles: [work(many)] })).toBe(5);
  expect(await alertsFrom(cyApp, { computer: "CY-PC", profiles: [work(many)] })).toBe(0);
  expect(await flagged()).toHaveLength(28);
});

test("a report goes when an organization that saw it turns it off, the next is for those left, and an account sends at most 10 at once", async ({
  request,
}) => {
  test.setTimeout(120_000);
  const api = new Api(request);
  const [contosoOwner, fabrikamOwner, ana, dee] = await Promise.all([
    api.account("ContosoOwner"),
    api.account("FabrikamOwner"),
    api.account("Ana"),
    api.account("Dee"),
  ]);
  const contoso = await api.organization(contosoOwner, "Contoso");
  const fabrikam = await api.organization(fabrikamOwner, "Fabrikam");
  await api.addMember(contosoOwner, contoso, ana, "user");
  await api.addMember(fabrikamOwner, fabrikam, ana, "user");
  await turn(api, contosoOwner, contoso, true);
  await turn(api, fabrikamOwner, fabrikam, true);
  const app = await desktop(api, ana);
  expect(await seenBy(api, app)).toEqual(["Contoso", "Fabrikam"]);
  expect((await report(api, app, { computer: "ANA-PC", profiles: [work([uBlock()])] })).body.kept).toBe(true);

  // Contoso turns it off: the read made for both goes, and her app's next
  // report is for Fabrikam.
  await turn(api, contosoOwner, contoso, false);
  expect(await seenBy(api, app)).toEqual(["Fabrikam"]);
  expect(await computersIn(api, fabrikamOwner, fabrikam)).toEqual([]);
  expect((await report(api, app, { computer: "ANA-PC", profiles: [work([uBlock()])] })).body.kept).toBe(true);
  expect((await computersIn(api, fabrikamOwner, fabrikam)).map((c) => c.computer)).toEqual(["ANA-PC"]);
  // Fabrikam too: the report is gone, so turning it on again shows nothing
  // until her app reports.
  await turn(api, fabrikamOwner, fabrikam, false);
  expect(await seenBy(api, app)).toEqual([]);
  await turn(api, contosoOwner, contoso, true);
  expect(await computersIn(api, contosoOwner, contoso)).toEqual([]);

  // Ten reports at once, then not for a while.
  await api.addMember(contosoOwner, contoso, dee, "user");
  const deeApp = await desktop(api, dee);
  for (let i = 0; i < 10; i++) {
    const sent = await report(api, deeApp, { computer: "DEE-PC", profiles: [work([uBlock()])] });
    expect(sent.status, `report ${i + 1}: ${JSON.stringify(sent.body)}`).toBe(200);
  }
  const eleventh = await report(api, deeApp, { computer: "DEE-PC", profiles: [work([uBlock()])] });
  expect(eleventh.status, JSON.stringify(eleventh.body)).toBe(429);
});
