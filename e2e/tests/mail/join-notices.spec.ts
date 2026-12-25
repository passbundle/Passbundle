// Who may join a client with its install command, and who hears about it
// (DESIGN.md, "Onboarding through the RMM" and "Joining"). Limiting the
// command to email domains trusts an email only once it's verified, so these
// run on the server that sends email.
import { expect, test } from "@playwright/test";

import { type Account, Api, encString } from "../api/support";

import { joinByEmail, type Message, verifyEmail, waitForMessage } from "./mailbox";

/** Verifies an account's email the way a person does: the emailed link. */
async function setUp(api: Api, name: string) {
  const admin = await api.account("msp-admin");
  const mspId = await api.msp(admin, `${name} IT`);
  const orgId = await api.client(admin, mspId, name);
  const enrollment = await api.call(admin, "GET", `/api/keykeeper/msp/${mspId}/clients/${orgId}/enrollment`);
  expect(enrollment.body.domains).toEqual([]);
  return { admin, mspId, orgId, token: enrollment.body.token as string };
}

const join = (api: Api, person: Account, token: string) =>
  api.call(person, "POST", "/api/keykeeper/enrollment/join", { token });

/** Messages to this address so far, after giving the server a moment to send any. */
async function messagesTo(address: string): Promise<Message[]> {
  await new Promise((resolve) => setTimeout(resolve, 1500));
  const { mailHttpPort } = await import("../../paths.mjs");
  const response = await fetch(`http://127.0.0.1:${mailHttpPort}/messages?to=${encodeURIComponent(address)}`);
  return response.json();
}

test("an install command limited to email domains lets in only verified accounts there, and regular email invitations still work", async ({
  request,
}) => {
  test.setTimeout(60_000);
  const api = new Api(request);
  const { admin, mspId, orgId, token } = await setUp(api, "Domain Co");
  const domainsUrl = `/api/keykeeper/msp/${mspId}/clients/${orgId}/enrollment/domains`;

  // Only the MSP's admins set it, and it takes domains, however typed.
  const stranger = await api.account("stranger");
  expect((await api.call(stranger, "PUT", domainsUrl, { domains: ["api.example.test"] })).status).not.toBe(200);
  const bad = await api.call(admin, "PUT", domainsUrl, { domains: ["api.example.test", "acme"] });
  expect(bad.status).toBe(400);
  expect(bad.body.message).toBe('"acme" isn\'t an email domain, like example.com');
  const set = await api.call(admin, "PUT", domainsUrl, { domains: ["@API.example.test", " branch.example.test "] });
  expect(set.status, JSON.stringify(set.body)).toBe(200);
  expect(set.body.domains).toEqual(["api.example.test", "branch.example.test"]);

  // An account elsewhere is told why, before and at the join.
  const outsider = await api.account("outsider", `outsider-${Date.now()}@elsewhere.example.test`);
  await verifyEmail(api, outsider);
  const info = await api.call(outsider, "POST", "/api/keykeeper/enrollment/info", { token });
  expect(info.status).toBe(400);
  expect(info.body.message).toBe(
    `Domain Co's install link is for api.example.test or branch.example.test accounts, and you're signed in as ${outsider.email}. Ask its admins to invite you.`,
  );
  expect((await join(api, outsider, token)).status).toBe(400);

  // An account at the domain joins once its email is verified.
  const insider = await api.account("insider");
  const unverified = await join(api, insider, token);
  expect(unverified.status).toBe(400);
  expect(unverified.body.message).toContain("Verify your email address first");
  await verifyEmail(api, insider);
  expect((await join(api, insider, token)).status).toBe(200);
  const autoConfirm = async (email: string) =>
    (await api.call(admin, "GET", "/api/keykeeper/organizations/pending")).body.data.find(
      (p: { email: string }) => p.email === email,
    )?.autoConfirm;
  expect(await autoConfirm(insider.email)).toBe(true);

  // Someone the client's admins invited by email joins from any address.
  const guest = await api.account("guest", `guest-${Date.now()}@elsewhere.example.test`);
  const invited = await api.call(admin, "POST", `/api/organizations/${orgId}/users/invite`, {
    emails: [guest.email],
    type: 2,
    collections: [],
    groups: [],
    permissions: {},
  });
  expect(invited.status, JSON.stringify(invited.body)).toBe(200);
  // Once they've proved the address: otherwise registering an invited
  // address would be enough to take its invitation.
  const unproved = await join(api, guest, token);
  expect(unproved.status).toBe(400);
  expect(unproved.body.message).toContain("Verify your email address first");
  await verifyEmail(api, guest);
  expect((await join(api, guest, token)).status).toBe(200);

  // An invitation to be an admin is accepted only from its email.
  const wouldBeAdmin = await api.account("would-be-admin", `admin-${Date.now()}@elsewhere.example.test`);
  await verifyEmail(api, wouldBeAdmin);
  const adminInvite = await api.call(admin, "POST", `/api/organizations/${orgId}/users/invite`, {
    emails: [wouldBeAdmin.email],
    type: 1,
    collections: [],
    groups: [],
    permissions: {},
  });
  expect(adminInvite.status, JSON.stringify(adminInvite.body)).toBe(200);
  const refused = await join(api, wouldBeAdmin, token);
  expect(refused.status).toBe(400);
  expect(refused.body.message).toBe("Accept your emailed invitation to Domain Co instead.");

  // Without domains, anyone with the command can ask to join again, but an
  // owner or admin approves them: nobody's app confirms them on its own.
  const cleared = await api.call(admin, "PUT", domainsUrl, { domains: [] });
  expect(cleared.body.domains).toEqual([]);
  expect((await join(api, outsider, token)).status).toBe(200);
  expect(await autoConfirm(outsider.email)).toBe(false);

  const events = (await api.call(admin, "GET", `/api/keykeeper/msp/${mspId}/events`)).body.data
    .filter((e: { event: string }) => e.event === "install_domains_set")
    .map((e: { detail: string | null }) => e.detail ?? "");
  expect(events).toEqual(["", "api.example.test branch.example.test"]);
});

test("a client's own owners hear when someone joins with the install command, and the MSP doesn't", async ({
  request,
}) => {
  test.setTimeout(60_000);
  const api = new Api(request);
  const { admin, mspId, orgId, token } = await setUp(api, "Notice Co");
  // The client's own owner, invited by the MSP admin who set it up.
  const owner = await api.account("client-owner");
  await joinByEmail(api, admin, orgId, "Notice Co", owner, { type: 0 });

  // Without email domains, someone who joins waits for an owner or admin,
  // and the owner is told who it is.
  const person = await api.account("person");
  expect((await join(api, person, token)).status).toBe(200);
  const asked = await waitForMessage(owner.email, new RegExp(`^${person.email} is waiting to join Notice Co$`));
  expect(asked.text).toContain(`${person.email} asked to join Notice Co with your IT provider's install command.`);
  expect(asked.text).toContain("They get access once an admin approves them");
  expect(asked.html).toContain("Approve them");

  // Limited to the client's domains, a verified address there gets in with
  // nobody confirming, and the owner hears who it was.
  const domains = await api.call(admin, "PUT", `/api/keykeeper/msp/${mspId}/clients/${orgId}/enrollment/domains`, {
    domains: ["api.example.test"],
  });
  expect(domains.status, JSON.stringify(domains.body)).toBe(200);
  const insider = await api.account("insider");
  await verifyEmail(api, insider);
  expect((await join(api, insider, token)).status).toBe(200);
  const joined = await waitForMessage(owner.email, new RegExp(`^${insider.email} joined Notice Co$`));
  expect(joined.text).toContain(`${insider.email} joined Notice Co with your IT provider's install command.`);
  expect(joined.text).toContain("They get access once an owner or admin has PassBundle open in a browser. Nobody has to confirm them.");
  expect(joined.text).toContain(`/#/organizations/${orgId}/members`);
  expect(joined.html).toContain("Open the Members page");

  // Nobody at the MSP gets one per join, and the person isn't told about themselves.
  const toAdmin = (await messagesTo(admin.email)).filter((m) => m.subject.includes(insider.email));
  expect(toAdmin).toEqual([]);
  expect((await messagesTo(insider.email)).filter((m) => / join/.test(m.subject))).toEqual([]);

  // Where an admin approves every joiner, the email says so for them too.
  const approval = await api.call(admin, "PUT", `/api/keykeeper/organizations/${orgId}/joining`, {
    autoConfirm: false,
    inviteHours: 120,
  });
  expect(approval.status, JSON.stringify(approval.body)).toBe(200);
  const second = await api.account("second");
  await verifyEmail(api, second);
  expect((await join(api, second, token)).status).toBe(200);
  const waiting = await waitForMessage(owner.email, new RegExp(`^${second.email} is waiting to join Notice Co$`));
  expect(waiting.text).toContain(`${second.email} asked to join Notice Co with your IT provider's install command.`);
});

test("a company's owners hear when someone joins with their own install command, and can limit it to their domains", async ({
  request,
}) => {
  const api = new Api(request);
  const owner = await api.account("company-owner");
  const created = await api.call(owner, "POST", "/api/keykeeper/organizations", {
    name: "Own IT Co",
    collectionName: encString("everyone"),
    preset: "none",
    ...(await api.orgCreation(owner, "Own IT Co")),
  });
  expect(created.status, JSON.stringify(created.body)).toBe(200);
  const orgId = created.body.id;
  const command = `/api/keykeeper/organizations/${orgId}/enrollment`;
  const { token } = (await api.call(owner, "POST", command)).body;

  // Without domains, the owners approve whoever asks.
  const person = await api.account("person");
  expect((await join(api, person, token)).status).toBe(200);
  const asked = await waitForMessage(owner.email, new RegExp(`^${person.email} is waiting to join Own IT Co$`));
  expect(asked.text).toContain(`${person.email} asked to join Own IT Co with your install command.`);

  // This server sends email, so the command can be limited to the company's
  // domains, and then a verified address there gets in by itself.
  const limited = await api.call(owner, "PUT", `${command}/domains`, { domains: ["own-it.example.test"] });
  expect(limited.status, JSON.stringify(limited.body)).toBe(200);
  expect(limited.body.domains).toEqual(["own-it.example.test"]);
  const insider = await api.account("insider", `insider-${Date.now()}@own-it.example.test`);
  await verifyEmail(api, insider);
  expect((await join(api, insider, token)).status).toBe(200);
  const joined = await waitForMessage(owner.email, new RegExp(`^${insider.email} joined Own IT Co$`));
  expect(joined.text).toContain(`${insider.email} joined Own IT Co with your install command.`);
  const stranger = await api.account("stranger");
  const refused = await join(api, stranger, token);
  expect(refused.status).toBe(400);
  expect(refused.body.message).toContain("install link is for own-it.example.test accounts");
});

test("whoever sent an invitation hears the person joined, worded for whether an admin still has to approve them", async ({
  request,
}) => {
  const api = new Api(request);
  const owner = await api.account("org-owner");
  const automatic = await api.organization(owner, "Auto Join Co");
  const newcomer = await api.account("newcomer");
  await joinByEmail(api, owner, automatic, "Auto Join Co", newcomer, { type: 2 });
  const joined = await waitForMessage(owner.email, new RegExp(`^${newcomer.email} joined Auto Join Co$`));
  expect(joined.text).toContain(`${newcomer.email} accepted your invitation and joined Auto Join Co.`);
  expect(joined.text).toContain("They get access once an owner or admin has PassBundle open in a browser. Nobody has to confirm them.");

  const approved = await api.organization(owner, "Approve Co");
  const set = await api.call(owner, "PUT", `/api/keykeeper/organizations/${approved}/joining`, {
    autoConfirm: false,
    inviteHours: 120,
  });
  expect(set.status, JSON.stringify(set.body)).toBe(200);
  const later = await api.account("later");
  await joinByEmail(api, owner, approved, "Approve Co", later, { type: 2 });
  const accepted = await waitForMessage(owner.email, /^Invitation to Approve Co accepted$/);
  expect(accepted.text).toContain(`${later.email} has accepted your invitation to join Approve Co.`);
});

test("an organization's email domains reach its members' apps with each sync, and no one else's", async ({
  request,
}) => {
  // The desktop app takes a browser profile signed in at one of them for a
  // work profile when it offers to import passwords (DESIGN.md, "Which
  // browser profiles").
  const api = new Api(request);
  const { admin, mspId, orgId, token } = await setUp(api, "Sync Domains Co");
  // Confirmed members have them in `organizations`; anyone who joined, in
  // `organizationsNew` too, before the org key reaches them.
  const domainsOf = async (account: Account, org: string) => {
    const sync = await api.call(account, "GET", "/api/sync?excludeDomains=true");
    expect(sync.status, JSON.stringify(sync.body)).toBe(200);
    const { organizations, organizationsNew } = sync.body.profile;
    return [...organizations, ...organizationsNew].find((o: { id: string }) => o.id === org)?.keykeeperEmailDomains;
  };
  expect(await domainsOf(admin, orgId)).toEqual([]);

  const set = await api.call(admin, "PUT", `/api/keykeeper/msp/${mspId}/clients/${orgId}/enrollment/domains`, {
    domains: ["@Sync.example.test", "branch.sync.example.test"],
  });
  expect(set.status, JSON.stringify(set.body)).toBe(200);
  expect(await domainsOf(admin, orgId)).toEqual(["sync.example.test", "branch.sync.example.test"]);

  // A member who joined with the command gets them too.
  const member = await api.account("member", `member-${Date.now()}@sync.example.test`);
  await verifyEmail(api, member);
  expect((await join(api, member, token)).status).toBe(200);
  expect(await domainsOf(member, orgId)).toEqual(["sync.example.test", "branch.sync.example.test"]);

  // Another organization's people never see them; their own has none.
  const other = await setUp(api, "Other Sync Co");
  expect(await domainsOf(other.admin, orgId)).toBeUndefined();
  expect(await domainsOf(other.admin, other.orgId)).toEqual([]);

  // Cleared, they're gone from the next sync.
  const cleared = await api.call(admin, "PUT", `/api/keykeeper/msp/${mspId}/clients/${orgId}/enrollment/domains`, {
    domains: [],
  });
  expect(cleared.status).toBe(200);
  expect(await domainsOf(member, orgId)).toEqual([]);
});
