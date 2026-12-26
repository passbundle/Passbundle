// Two-step login for admins (DESIGN.md, "Two-step login for admins"): an
// organization that requires it (the Business preset and an MSP's clients, by
// default) requires its owners, admins, custom roles that manage members,
// groups, shared folders, policies, or account recovery, and everyone its MSP
// brings in to have an
// authenticator app, a security key or passkey, or Duo with the server's own
// Duo account; an MSP requires it of its whole staff. Someone it covers who
// signs in without one gets a setup session, which can only set one up,
// instead of a login, another device's approval for them is refused as it's
// given, and someone a change brings under it without one goes straight to
// setting one up in the web vault they have open, while their other sessions
// end at once.
import { randomBytes, randomUUID } from "node:crypto";

import { type APIRequestContext, expect, test } from "@playwright/test";

import { port } from "../../paths.mjs";
import { linkFromSession, redeem, settings, ssoOrg, ssoSignIn } from "../support/entra";
import { hybridKeyPair, wrapHybrid } from "../support/vault-crypto";

import { type MatrixRow, permissionMatrix } from "./matrix";
import { type Cert, httpsReceiver, throwawayCert, waitFor } from "./siem";
import { type Account, Api, type Result, encString, nextTotp, totp, withMasterPassword } from "./support";

// The master password these changes need is checked the way a sign-in is
// (600,000 rounds of PBKDF2 on the server, slow in its debug build), so tests
// that make several get more time.
test.describe.configure({ timeout: 120_000 });


const origin = `https://127.0.0.1:${port}`;
const ADMIN_TWO_STEP = 1000;

const orgSetting = (orgId: string) => `/api/keykeeper/organizations/${orgId}/admin-two-step`;
const mspSetting = (mspId: string) => `/api/keykeeper/msp/${mspId}/two-step`;

async function requireIt(api: Api, as: { token: string; password?: string }, orgId: string, required: boolean) {
  const saved = await api.call(as, "PUT", orgSetting(orgId), withMasterPassword(as, { required }));
  expect(saved.status, JSON.stringify(saved.body)).toBe(200);
  expect(saved.body.required).toBe(required);
  return saved.body;
}

/** A sign-in the rule held up: a setup session, and nothing that signs in. */
function expectSetup(result: Result, requiredBy?: string[]) {
  expect(result.status, JSON.stringify(result.body)).toBe(400);
  expect(result.body.KeykeeperTwoStepSetup, JSON.stringify(result.body)).toMatch(/^[A-Za-z0-9_-]{43}$/);
  expect(result.body.error).toBe("invalid_grant");
  expect(result.body.ErrorModel.Message).toMatch(/requires? two-step login\./);
  expect(result.body.ErrorModel.Message).toContain("an authenticator app, a security key or passkey, or Duo");
  expect(result.body).not.toHaveProperty("access_token");
  expect(result.body).not.toHaveProperty("refresh_token");
  expect(result.body).not.toHaveProperty("Key");
  if (requiredBy) {
    expect(result.body.KeykeeperTwoStepRequiredBy).toEqual(requiredBy);
  }
  return result.body.KeykeeperTwoStepSetup as string;
}

function expectSignedIn(result: Result) {
  expect(result.status, JSON.stringify(result.body)).toBe(200);
  expect(result.body.access_token).toBeTruthy();
  expect(result.body).not.toHaveProperty("KeykeeperTwoStepSetup");
}

/** Whether a session goes on as before: not ended, and not held back to setting up two-step login. */
async function works(api: Api, token: string) {
  return (await api.sessionState(token)) === "open";
}

/** What a session's access token says. */
const claims = (token: string) => JSON.parse(Buffer.from(token.split(".")[1], "base64url").toString("utf8"));

/** A password sign-in with the next code from the account's authenticator (Api.giveAuthenticator). */
async function signInWithCode(api: Api, who: Account, extra: Record<string, string> = {}) {
  return api.signIn(who.email, who.password, {
    twoFactorProvider: "0",
    twoFactorToken: await nextTotp(who.email),
    ...extra,
  });
}

async function businessOrg(api: Api, owner: Account, name: string) {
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

/**
 * Puts someone on an MSP's staff without an authenticator (Api.addStaff
 * gives one): they accept the invitation, and joining leads the web vault
 * they accept in straight to setting it up.
 */
async function inviteStaff(api: Api, admin: Account, mspId: string, member: Account, role: string, access?: unknown) {
  const invited = await api.call(admin, "POST", `/api/keykeeper/msp/${mspId}/staff`, {
    email: member.email,
    role,
    access,
  });
  expect(invited.status, JSON.stringify(invited.body)).toBe(200);
  const token = new URL(invited.body.inviteUrl).hash.split("invite=")[1];
  const accepted = await api.call(member, "POST", "/api/keykeeper/msp/invites/accept", { token });
  expect(accepted.status, JSON.stringify(accepted.body)).toBe(200);
}

async function refresh(request: APIRequestContext, refreshToken: string) {
  const response = await request.post("/identity/connect/token", {
    form: { grant_type: "refresh_token", client_id: "web", refresh_token: refreshToken },
  });
  return { status: response.status(), body: await response.json().catch(() => null) };
}

test("an organization's owners, admins, and custom roles that manage members, groups, shared folders, policies, or account recovery need it; nobody else does", async ({
  request,
}) => {
  test.setTimeout(120_000);
  const api = new Api(request);
  // The owner who changes things has an authenticator; a second owner doesn't.
  const owner = await api.account("rule-owner");
  await api.giveAuthenticator(owner);
  const orgName = `Acme Dental ${randomUUID().slice(0, 6)}`;
  const orgId = await api.organization(owner, orgName);
  const coOwner = await api.account("rule-co-owner");
  await api.addMember(owner, orgId, coOwner, "owner");

  const admin = await api.account("rule-admin");
  await api.addMember(owner, orgId, admin, "admin");
  const revoked = await api.account("rule-revoked");
  const revokedId = await api.addMember(owner, orgId, revoked, "admin");
  const revoke = await api.call(owner, "PUT", `/api/organizations/${orgId}/users/${revokedId}/revoke`);
  expect(revoke.status, JSON.stringify(revoke.body)).toBe(200);
  // One member whose role changes, to try each of the others.
  const member = await api.account("rule-member");
  const memberId = await api.addCustomMember(owner, orgId, member, { manageUsers: true });
  const giveRole = async (type: number, permissions: Record<string, boolean> = {}) => {
    const given = await api.call(owner, "PUT", `/api/organizations/${orgId}/users/${memberId}`, {
      type,
      permissions,
      collections: [],
      groups: [],
      accessAll: false,
    });
    expect(given.status, JSON.stringify(given.body)).toBe(200);
  };

  // An organization made the upstream way (a family, a group) doesn't
  // require it, so its owners and admins still sign in with a password alone.
  expect((await api.call(owner, "GET", orgSetting(orgId))).body.required).toBe(false);
  for (const person of [coOwner, admin]) {
    expectSignedIn(await api.signIn(person.email, person.password));
  }

  // Before it's on, the setting lists who it would hold up.
  const before = (await api.call(owner, "GET", orgSetting(orgId))).body;
  const listed = (before.notSetUp as { email: string; role: string }[]).map((p) => `${p.email}:${p.role}`).sort();
  expect(listed).toEqual([`${coOwner.email}:owner`, `${admin.email}:admin`, `${member.email}:custom`].sort());

  await requireIt(api, owner, orgId, true);
  for (const person of [coOwner, admin]) {
    expectSetup(await api.signIn(person.email, person.password), [orgName]);
  }
  // A revoked admin reaches nothing, so isn't covered.
  expectSignedIn(await api.signIn(revoked.email, revoked.password));
  // Custom roles that manage members, groups, shared folders, policies, or
  // account recovery are covered; members, managers, and custom roles that
  // only see the event log, reports, or import and export aren't.
  const CUSTOM = 4;
  for (const [type, permissions, covered] of [
    [CUSTOM, { manageUsers: true }, true],
    [CUSTOM, { managePolicies: true }, true],
    [CUSTOM, { manageResetPassword: true }, true],
    [CUSTOM, { manageGroups: true }, true],
    [CUSTOM, { keykeeperManageCollections: true }, true],
    [CUSTOM, { accessEventLogs: true }, false],
    [CUSTOM, { accessReports: true }, false],
    [CUSTOM, { accessImportExport: true }, false],
    [3, {}, false],
    [2, {}, false],
  ] as const) {
    await giveRole(type, permissions);
    const signIn = await api.signIn(member.email, member.password);
    if (covered) {
      expectSetup(signIn, [orgName]);
    } else {
      expectSignedIn(signIn);
    }
  }
  // A wrong password says nothing about it.
  const wrong = await api.signIn(admin.email, Buffer.from("wrong").toString("base64"));
  expect(wrong.status).toBe(400);
  expect(wrong.body).not.toHaveProperty("KeykeeperTwoStepSetup");
  expect(JSON.stringify(wrong.body)).not.toMatch(/two-step/i);
});

test("the Business preset and an MSP's clients have it on, an MSP needs it of its staff, and either can turn it off", async ({
  request,
}) => {
  test.setTimeout(180_000);
  const api = new Api(request);

  // A company's own organization with the Business preset. Its owner has no
  // method, so making it leads their web vault straight to setting one up.
  const bizOwner = await api.account("biz-owner");
  const bizName = `Fabrikam ${randomUUID().slice(0, 6)}`;
  await businessOrg(api, bizOwner, bizName);
  expect(await api.sessionState(bizOwner.token)).toBe("held");
  expectSetup(await api.signIn(bizOwner.email, bizOwner.password), [bizName]);

  // An MSP: its staff, and its clients' admins, by default. Its admin has an
  // authenticator (Api.msp).
  const mspAdmin = await api.account("msp-admin");
  const mspName = `Contoso IT ${randomUUID().slice(0, 6)}`;
  const mspId = await api.msp(mspAdmin, mspName);
  const defaults = await api.call(mspAdmin, "GET", `/api/keykeeper/msp/${mspId}/policies`);
  expect(defaults.body.types).toContain(ADMIN_TWO_STEP);
  expect(defaults.body.defaults).toContainEqual(
    expect.objectContaining({ type: ADMIN_TWO_STEP, enabled: true, data: null, required: false }),
  );
  const clientName = `Northwind ${randomUUID().slice(0, 6)}`;
  const clientId = await api.client(mspAdmin, mspId, clientName, "business");
  expect((await api.call(mspAdmin, "GET", orgSetting(clientId))).body).toMatchObject({
    required: true,
    msp: { id: mspId, name: mspName },
  });
  // A technician with an authenticator, and one without, whose web vault
  // joining leads to setting one up.
  const technician = await api.account("msp-technician");
  await api.addStaff(mspAdmin, mspId, technician, "technician");
  const newcomer = await api.account("msp-newcomer");
  await inviteStaff(api, mspAdmin, mspId, newcomer, "technician");
  expect(await api.sessionState(newcomer.token)).toBe("held");
  await api.confirmPending(mspAdmin, mspId);
  // The client's owner has an authenticator; its admin doesn't.
  const clientOwner = await api.account("client-owner");
  await api.giveAuthenticator(clientOwner);
  await api.addMember(mspAdmin, clientId, clientOwner, "owner");
  const clientAdmin = await api.account("client-admin");
  await api.addMember(mspAdmin, clientId, clientAdmin, "admin", { authenticator: false });
  expect(await api.sessionState(clientAdmin.token)).toBe("held");

  const view = (await api.call(mspAdmin, "GET", mspSetting(mspId))).body;
  expect(view.staffRequired).toBe(true);
  expect(view.staffNotSetUp.map((s: { email: string }) => s.email)).toEqual([newcomer.email]);
  const client = view.clients.find((c: { id: string }) => c.id === clientId);
  expect(client.required).toBe(true);
  // The client's own people; the MSP's staff are listed as staff.
  expect(client.notSetUp.map((p: { email: string }) => p.email)).toEqual([clientAdmin.email]);

  // A technician is an admin in every client, so both name them.
  expectSetup(await api.signIn(newcomer.email, newcomer.password), [mspName, clientName]);
  expectSetup(await api.signIn(clientAdmin.email, clientAdmin.password), [clientName]);

  // Turning off the staff rule leaves the client's own rule, which covers
  // everyone the MSP brings in.
  const technicianRefused = await api.call(
    technician,
    "PUT",
    mspSetting(mspId),
    withMasterPassword(technician, { staffRequired: false }),
  );
  expect(technicianRefused.status).toBe(403);
  const off = await api.call(mspAdmin, "PUT", mspSetting(mspId), withMasterPassword(mspAdmin, { staffRequired: false }));
  expect(off.status, JSON.stringify(off.body)).toBe(200);
  expect(off.body.staffRequired).toBe(false);
  expectSetup(await api.signIn(newcomer.email, newcomer.password), [clientName]);
  // And the client's owner turns the client's off: its own setting.
  await requireIt(api, clientOwner, clientId, false);
  expectSignedIn(await api.signIn(newcomer.email, newcomer.password));
  expectSignedIn(await api.signIn(clientAdmin.email, clientAdmin.password));
  const own = await api.call(mspAdmin, "GET", `/api/keykeeper/msp/${mspId}/policies`);
  const ownClient = own.body.clients.find((c: { id: string }) => c.id === clientId);
  expect(ownClient.own).toContainEqual({ type: ADMIN_TWO_STEP, enabled: false, data: null });

  // Both changes are in the MSP's activity log.
  const events = await api.call(mspAdmin, "GET", `/api/keykeeper/msp/${mspId}/events`);
  const recorded = (events.body.data as { event: string; detail: string | null; orgId?: string }[]).map(
    (e) => `${e.event}:${e.detail}`,
  );
  expect(recorded).toContain("staff_two_step_set:off");
  expect(recorded).toContain("client_admin_two_step_set:off");

  // Use default puts the client back on the MSP's default, and its admins
  // need it again.
  const back = await api.call(mspAdmin, "POST", `/api/keykeeper/msp/${mspId}/policies/${ADMIN_TWO_STEP}/apply`, {
    clients: [clientId],
  });
  expect(back.status, JSON.stringify(back.body)).toBe(200);
  expect(back.body.changed.map((c: { id: string }) => c.id)).toEqual([clientId]);
  expectSetup(await api.signIn(clientAdmin.email, clientAdmin.password), [clientName]);

  // A default the MSP turns off reaches the clients that follow it.
  const changed = await api.call(mspAdmin, "PUT", `/api/keykeeper/msp/${mspId}/policies/${ADMIN_TWO_STEP}`, {
    enabled: false,
    data: null,
  });
  expect(changed.status, JSON.stringify(changed.body)).toBe(200);
  expect(changed.body.changed.map((c: { id: string }) => c.id)).toEqual([clientId]);
  expect((await api.call(clientOwner, "GET", orgSetting(clientId))).body.required).toBe(false);
  expectSignedIn(await api.signIn(clientAdmin.email, clientAdmin.password));
});

test("everyone an MSP brings into a client is covered by the client's setting, whatever their role there", async ({
  request,
}) => {
  test.setTimeout(120_000);
  const api = new Api(request);
  const mspAdmin = await api.account("reach-msp-admin");
  const mspId = await api.msp(mspAdmin, `Reach IT ${randomUUID().slice(0, 6)}`);
  const clientName = `Reach Client ${randomUUID().slice(0, 6)}`;
  const clientId = await api.client(mspAdmin, mspId, clientName, "business");
  // Only the client's rule, not the MSP's.
  const off = await api.call(mspAdmin, "PUT", mspSetting(mspId), withMasterPassword(mspAdmin, { staffRequired: false }));
  expect(off.status, JSON.stringify(off.body)).toBe(200);

  // A technician whose custom role reaches every vault item and exports
  // them, but manages no members, policies, or account recovery.
  const reader = { permissions: { accessImportExport: true }, vaultItems: true };
  const technician = await api.account("reach-technician");
  await inviteStaff(api, mspAdmin, mspId, technician, "technician", {
    allClients: true,
    clients: [],
    custom: reader,
    installCommands: false,
  });
  await api.confirmPending(mspAdmin, mspId);
  expectSetup(await api.signIn(technician.email, technician.password), [clientName]);

  // The client's own member with that role isn't covered.
  const member = await api.account("reach-member");
  await api.addCustomMember(mspAdmin, clientId, member, { accessImportExport: true });
  expectSignedIn(await api.signIn(member.email, member.password));
});

test("a setup session can only set up two-step login, setting it up ends the session with a new recovery code, and then the person signs in as usual", async ({
  request,
}) => {
  test.setTimeout(120_000);
  const api = new Api(request);
  const owner = await api.account("setup-owner");
  // A recovery code from earlier two-step login, turned off again.
  await api.turnOnAuthenticator(owner, owner.password);
  const earlier = (await api.call(owner, "POST", "/api/two-factor/get-recover", { masterPasswordHash: owner.password }))
    .body.code as string;
  expect(earlier).toMatch(/^[A-Z2-7]{32}$/);
  const turnedOff = await api.turnOffAuthenticator(owner, owner.password);
  expect(turnedOff.status, JSON.stringify(turnedOff.body)).toBe(200);
  const orgName = `Tailspin ${randomUUID().slice(0, 6)}`;
  const orgId = await businessOrg(api, owner, orgName);

  // One at a time: a second sign-in's session replaces the first's.
  const first = expectSetup(await api.signIn(owner.email, owner.password));
  const token = expectSetup(await api.signIn(owner.email, owner.password));
  expect((await api.call({ token: first }, "GET", "/api/keykeeper/two-step-setup")).status).toBe(401);

  const setup = { token };
  const info = await api.call(setup, "GET", "/api/keykeeper/two-step-setup");
  expect(info.status, JSON.stringify(info.body)).toBe(200);
  expect(info.body).toMatchObject({
    email: owner.email,
    requiredBy: [orgName],
    qualifying: false,
    hasMasterPassword: true,
    // Duo counts only with the server's own Duo account, which this test
    // server doesn't have.
    methods: { authenticator: true, duo: false },
  });

  // Nothing else takes it: not the vault, the account, the organization,
  // other two-step settings, single sign-on's linking, or an API key.
  for (const [method, path, data] of [
    ["GET", "/api/sync", undefined],
    ["GET", "/api/accounts/profile", undefined],
    ["GET", "/api/two-factor", undefined],
    ["POST", "/api/two-factor/get-recover", { masterPasswordHash: owner.password }],
    ["DELETE", "/api/two-factor/authenticator", { key: "none", userVerificationToken: "none" }],
    ["DELETE", "/api/two-factor/webauthn", { id: 1, userVerificationToken: "none" }],
    ["POST", "/api/two-factor/get-email", { masterPasswordHash: owner.password }],
    ["POST", "/api/accounts/api-key", { masterPasswordHash: owner.password }],
    ["POST", "/api/accounts/sso/user-identifier", { masterPasswordHash: owner.password }],
    ["GET", `/api/organizations/${orgId}/users`, undefined],
    ["GET", orgSetting(orgId), undefined],
    ["PUT", orgSetting(orgId), { required: false }],
    ["GET", "/api/ciphers", undefined],
  ] as const) {
    const refused = await api.call(setup, method, path, data);
    expect(refused.status, `${method} ${path}: ${JSON.stringify(refused.body)}`).toBe(401);
  }
  // It isn't a refresh token either.
  expect((await refresh(request, token)).status).toBe(400);

  // The other methods' setup endpoints take it too: Duo's, and the security
  // key's (which this test server, at an IP address, can't offer).
  const duo = await api.call(setup, "POST", "/api/two-factor/get-duo", { masterPasswordHash: owner.password });
  expect(duo.status, JSON.stringify(duo.body)).toBe(200);
  const webAuthn = await api.call(setup, "POST", "/api/two-factor/get-webauthn", {
    masterPasswordHash: owner.password,
  });
  expect(webAuthn.status, JSON.stringify(webAuthn.body)).toBe(400);
  expect(webAuthn.body.message).toMatch(/not compatible with Webauthn/);
  // But it sets up no Duo that doesn't count: someone's own Duo application,
  // or the server's, which this one doesn't have.
  for (const [keys, refusal] of [
    [{ clientId: "DIXXXXXXXXXXXXXXXXXX", clientSecret: "secret", host: "api-1.duosecurity.com" }, /only with this server's own Duo account/],
    [{ clientId: "", clientSecret: "", host: "" }, /no Duo account of its own/],
  ] as const) {
    const ownDuo = await api.call(setup, "PUT", "/api/two-factor/duo", {
      ...keys,
      userVerificationToken: duo.body.userVerificationToken,
    });
    expect(ownDuo.status, JSON.stringify(ownDuo.body)).toBe(400);
    expect(ownDuo.body.message).toMatch(refusal);
  }

  // Upstream's setup endpoints still want the master password.
  const wrong = await api.call(setup, "POST", "/api/two-factor/get-authenticator", {
    masterPasswordHash: Buffer.from("wrong").toString("base64"),
  });
  expect(wrong.status).toBe(400);
  const started = await api.call(setup, "POST", "/api/two-factor/get-authenticator", {
    masterPasswordHash: owner.password,
  });
  expect(started.status, JSON.stringify(started.body)).toBe(200);
  const key = started.body.authenticator.key as string;
  const on = await api.call(setup, "POST", "/api/two-factor/authenticator", {
    key,
    token: totp(key),
    userVerificationToken: started.body.userVerificationToken,
  });
  expect(on.status, JSON.stringify(on.body)).toBe(200);
  expect(on.body.authenticator.enabled).toBe(true);
  // A new recovery code comes with it, since the session ends here: the
  // earlier one stops working.
  const recoveryCode = on.body.keykeeperRecoveryCode as string;
  expect(recoveryCode).toMatch(/^[A-Z2-7]{32}$/);
  expect(recoveryCode).not.toBe(earlier);

  // Set up: the session is gone.
  expect((await api.call(setup, "GET", "/api/keykeeper/two-step-setup")).status).toBe(401);
  expect((await api.call(setup, "POST", "/api/two-factor/get-authenticator", { masterPasswordHash: owner.password })).status).toBe(401);

  // And the person signs in as usual, with their authenticator.
  const asked = await api.signIn(owner.email, owner.password);
  expect(asked.status).toBe(400);
  expect(asked.body.TwoFactorProviders).toEqual(["0"]);
  const earlierRefused = await api.signIn(owner.email, owner.password, { twoFactorProvider: "8", twoFactorToken: earlier });
  expect(earlierRefused.status).toBe(400);
  expect(earlierRefused.body).not.toHaveProperty("access_token");
  const signedIn = await api.signIn(owner.email, owner.password, {
    twoFactorProvider: "0",
    twoFactorToken: totp(key, Date.now() + 30_000),
  });
  expectSignedIn(signedIn);
  const session = { token: signedIn.body.access_token as string };
  // A signed-in session asks whether its methods count, as the web vault
  // does before someone takes on a role that needs them.
  const counted = await api.call(session, "GET", "/api/keykeeper/two-step-setup");
  expect(counted.status, JSON.stringify(counted.body)).toBe(200);
  expect(counted.body).toMatchObject({ qualifying: true, requiredBy: [] });
  expect((await api.call(session, "GET", orgSetting(orgId))).body.required).toBe(true);
  // The recovery code the setup answer carried is the account's. The server
  // keeps only its hash and never shows it again, so the way to tell is to
  // use it: it turns two-step login off, so this sign-in sets up a method
  // again (two-step-recovery-code.spec.ts has the rest).
  expectSetup(await api.signIn(owner.email, owner.password, { twoFactorProvider: "8", twoFactorToken: recoveryCode }));
});

test("the two-step recovery code leads straight to setting up a new method, and the person's other sessions end once it's saved", async ({
  request,
}) => {
  const api = new Api(request);
  const owner = await api.account("recovery-owner");
  const orgId = await api.organization(owner, `Recovery Co ${randomUUID().slice(0, 6)}`);
  await api.turnOnAuthenticator(owner, owner.password);
  await requireIt(api, owner, orgId, true);
  const code = (await api.call(owner, "POST", "/api/two-factor/get-recover", { masterPasswordHash: owner.password }))
    .body.code as string;
  expect(await works(api, owner.token)).toBe(true);

  // The code starts a session to set up a new method, and nothing changes yet:
  // the person's open session goes on.
  const token = expectSetup(
    await api.signIn(owner.email, owner.password, { twoFactorProvider: "8", twoFactorToken: code }),
  );
  expect(await works(api, owner.token)).toBe(true);
  // Saved, every other session ends.
  const on = await api.turnOnAuthenticator({ token }, owner.password);
  expect(on).toMatch(/^[A-Z2-7]+$/);
  expect(await api.sessionState(owner.token)).toBe("ended");
});

test("single sign-on meets the rule for its own organization's admins, never for its owners or another organization", async ({
  request,
}) => {
  test.setTimeout(180_000);
  const api = new Api(request);
  const { owner, orgId, tenant, identifier } = await ssoOrg(api, "admin2fa");
  await api.giveAuthenticator(owner);
  const xName = (await api.call(owner, "GET", `/api/organizations/${orgId}`)).body.name as string;

  // An admin and a second owner, linked to its single sign-on before the
  // organization requires two-step login, which then holds back the web vault
  // they have open with their password.
  const admin = await api.account("sso-admin");
  await api.addMember(owner, orgId, admin, "admin");
  const person = await tenant.person(admin.email, true, "SSO Admin");
  await tenant.next(person);
  const linked = await linkFromSession(request, origin, admin, identifier);
  expect(linked.status, JSON.stringify(linked.body)).toBe(200);
  const coOwner = await api.account("sso-co-owner");
  await api.addMember(owner, orgId, coOwner, "owner");
  const ownerPerson = await tenant.person(coOwner.email, true, "SSO Owner");
  await tenant.next(ownerPerson);
  const ownerLinked = await linkFromSession(request, origin, coOwner, identifier);
  expect(ownerLinked.status, JSON.stringify(ownerLinked.body)).toBe(200);
  await requireIt(api, owner, orgId, true);
  expect(await api.sessionState(admin.token)).toBe("held");

  // Its single sign-on meets the rule for the admin; their password doesn't.
  await tenant.next(person);
  const viaSso = await ssoSignIn(request, origin, identifier);
  expectSignedIn(viaSso.token!);
  // The session says which organization's single sign-on counted.
  expect(claims(viaSso.token!.body.access_token).kk_sso_org).toBe(orgId);
  expectSetup(await api.signIn(admin.email, admin.password), [xName]);
  // Their single sign-on session refreshes while it's all they need, and
  // keeps saying so.
  const refreshed = await refresh(request, viaSso.token!.body.refresh_token);
  expect(refreshed.status).toBe(200);
  expect(claims(refreshed.body.access_token).kk_sso_org).toBe(orgId);

  // Not when the ID token says the sign-in had no MFA; when it says it had,
  // it does.
  await tenant.next(person, { claims: { amr: ["pwd"] } });
  const withoutMfa = await ssoSignIn(request, origin, identifier);
  expectSetup(withoutMfa.token!, [xName]);
  // That code made the setup session, and makes nothing more: not another,
  // and not a login once two-step login is set up.
  const reused = await redeem(request, withoutMfa.code!, withoutMfa.verifier!, `${origin}/sso-connector.html`);
  expect(reused.status, JSON.stringify(reused.body)).toBe(400);
  expect(reused.body.KeykeeperTwoStepSetup).toBeUndefined();
  expect(JSON.stringify(reused.body)).toMatch(/expired or was already used/);
  await tenant.next(person, { claims: { amr: ["pwd", "mfa"] } });
  expectSignedIn((await ssoSignIn(request, origin, identifier)).token!);

  // Owners can always sign in with a password, so single sign-on doesn't
  // stand in for two-step login for them.
  await tenant.next(ownerPerson);
  expectSetup((await ssoSignIn(request, origin, identifier)).token!, [xName]);

  // An admin of another organization that requires it, too: this
  // organization's single sign-on doesn't meet that one. Joining it holds
  // back the web vault they signed in to with it.
  const otherOwner = await api.account("other-owner");
  await api.giveAuthenticator(otherOwner);
  const yName = `Other Org ${randomUUID().slice(0, 6)}`;
  const otherId = await api.organization(otherOwner, yName);
  await requireIt(api, otherOwner, otherId, true);
  await tenant.next(person);
  const beforeJoining = await ssoSignIn(request, origin, identifier);
  expectSignedIn(beforeJoining.token!);
  // (They accept the role with the session they have, since this test
  // server's invitation joined them without asking; until then nobody lets
  // them in.)
  const otherMemberId = await api.addMember(otherOwner, otherId, admin, "admin", {
    authenticator: false,
    accept: false,
    confirm: false,
  });
  expect(await works(api, beforeJoining.token!.body.access_token)).toBe(true);
  await api.acceptRole({ token: beforeJoining.token!.body.access_token }, otherId);
  expect(await api.sessionState(beforeJoining.token!.body.access_token)).toBe("held");
  await tenant.next(person);
  expectSetup((await ssoSignIn(request, origin, identifier)).token!, [yName]);
  const removed = await api.call(otherOwner, "DELETE", `/api/organizations/${otherId}/users/${otherMemberId}`);
  expect(removed.status, JSON.stringify(removed.body)).toBe(200);

  // Only someone who meets the rule turns it off: once the organization's
  // single sign-on is off, the session it started is over at once, so it
  // turns nothing off; with it on again, a sign-in with it does.
  await tenant.next(person);
  const signedIn = await ssoSignIn(request, origin, identifier);
  expectSignedIn(signedIn.token!);
  const session = { token: signedIn.token!.body.access_token as string };
  const ssoPath = `/api/keykeeper/organizations/${orgId}/sso`;
  const ssoOff = await api.call(owner, "PUT", ssoPath, withMasterPassword(owner, settings(tenant, identifier, false, false)));
  expect(ssoOff.status, JSON.stringify(ssoOff.body)).toBe(200);
  const refused = await api.call(session, "PUT", orgSetting(orgId), { required: false });
  expect(refused.status, "the session single sign-on started ended with it").toBe(401);
  expect((await api.call(owner, "GET", orgSetting(orgId))).body.required).toBe(true);
  const ssoOn = await api.call(owner, "PUT", ssoPath, withMasterPassword(owner, settings(tenant, identifier, true, false)));
  expect(ssoOn.status, JSON.stringify(ssoOn.body)).toBe(200);
  await tenant.next(person);
  const again = await ssoSignIn(request, origin, identifier);
  expectSignedIn(again.token!);
  // (The web vault asks for the master password before the change.)
  await requireIt(api, { token: again.token!.body.access_token as string, password: admin.password }, orgId, false);
});

test("as its person comes under the rule with no method that counts, a web vault can only set one up at once and every other app's session ends; with one, they go on", async ({
  request,
}) => {
  test.setTimeout(120_000);
  const api = new Api(request);
  const owner = await api.account("ends-owner");
  await api.giveAuthenticator(owner);
  const orgId = await api.organization(owner, `Ends Co ${randomUUID().slice(0, 6)}`);
  await requireIt(api, owner, orgId, true);

  // An admin with a method that counts.
  const admin = await api.account("ends-admin");
  await api.giveAuthenticator(admin);
  const adminId = await api.addMember(owner, orgId, admin, "admin");
  const session = await signInWithCode(api, admin);
  expectSignedIn(session);
  expect((await refresh(request, session.body.refresh_token)).status).toBe(200);
  // Promoted again, with a method that counts: nothing ends.
  const toOwner = await api.call(owner, "PUT", `/api/organizations/${orgId}/users/${adminId}`, {
    type: 0,
    collections: [],
    groups: [],
    accessAll: true,
    permissions: {},
  });
  expect(toOwner.status, JSON.stringify(toOwner.body)).toBe(200);
  expect(await works(api, session.body.access_token)).toBe(true);
  // Their last method can't be turned off while the rule covers them, so the
  // session goes on.
  const off = await api.turnOffAuthenticator({ token: session.body.access_token }, admin.password);
  expect(off.status, JSON.stringify(off.body)).toBe(400);
  expect(off.body.message).toMatch(/requires two-step login, so this can't be turned off yet\./);
  expect(await works(api, session.body.access_token)).toBe(true);

  // A member who's made an admin.
  const member = await api.account("ends-member");
  const memberId = await api.addMember(owner, orgId, member, "user");
  // In the web vault, the extension, the Android app, the Windows app, and
  // the command line.
  const memberSession = await api.signIn(member.email, member.password);
  expectSignedIn(memberSession);
  // Their web vault in another browser, too.
  const elsewhere = await api.signIn(member.email, member.password);
  expectSignedIn(elsewhere);
  const others = [];
  for (const deviceType of ["2", "0", "6", "8"]) {
    const other = await api.signIn(member.email, member.password, { deviceType });
    expectSignedIn(other);
    others.push(other);
  }
  const promoted = await api.call(owner, "PUT", `/api/organizations/${orgId}/users/${memberId}`, {
    type: 1,
    collections: [],
    groups: [],
    accessAll: false,
    permissions: {},
  });
  expect(promoted.status, JSON.stringify(promoted.body)).toBe(200);
  for (const other of others) {
    expect(await api.sessionState(other.body.access_token)).toBe("ended");
    const ended = await refresh(request, other.body.refresh_token);
    expect(ended.status).toBe(400);
    expect(ended.body.error).toBe("invalid_grant");
  }
  // The web vault stays, refreshed too, only to set one up. Then the one they
  // set it up in goes on, and the other ends.
  expect(await api.sessionState(memberSession.body.access_token)).toBe("held");
  const stays = await refresh(request, memberSession.body.refresh_token);
  expect(stays.status, JSON.stringify(stays.body)).toBe(200);
  expect(await api.sessionState(stays.body.access_token)).toBe("held");
  expect(await api.sessionState(elsewhere.body.access_token)).toBe("held");
  expectSetup(await api.signIn(member.email, member.password));
  await api.turnOnAuthenticator({ token: stays.body.access_token }, member.password);
  expect(await api.sessionState(stays.body.access_token)).toBe("open");
  expect(await api.sessionState(elsewhere.body.access_token)).toBe("ended");
  expect((await refresh(request, elsewhere.body.refresh_token)).status).toBe(400);

  // An admin whose organization turns it on.
  const later = await api.account("ends-later");
  const otherOwner = await api.account("ends-other-owner");
  await api.giveAuthenticator(otherOwner);
  const otherId = await api.organization(otherOwner, `Later Co ${randomUUID().slice(0, 6)}`);
  await api.addMember(otherOwner, otherId, later, "admin");
  const laterSession = await api.signIn(later.email, later.password);
  expectSignedIn(laterSession);
  await requireIt(api, otherOwner, otherId, true);
  expect(await api.sessionState(laterSession.body.access_token)).toBe("held");
  // The owner who turned it on has a method that counts, and goes on.
  expect(await works(api, otherOwner.token)).toBe(true);

  // Someone the MSP makes staff, which requires it.
  const mspAdmin = await api.account("ends-msp-admin");
  const mspId = await api.msp(mspAdmin, `Ends IT ${randomUUID().slice(0, 6)}`);
  const joiner = await api.account("ends-joiner");
  const joinerSession = await api.signIn(joiner.email, joiner.password);
  expectSignedIn(joinerSession);
  await inviteStaff(api, mspAdmin, mspId, joiner, "admin");
  expect(await api.sessionState(joinerSession.body.access_token)).toBe("held");
});

test("devices remembered for two-step login are forgotten when someone comes under the rule", async ({ request }) => {
  const api = new Api(request);
  const owner = await api.account("remember-owner");
  await api.giveAuthenticator(owner);
  const orgId = await api.organization(owner, `Remember Co ${randomUUID().slice(0, 6)}`);
  await requireIt(api, owner, orgId, true);
  const member = await api.account("remember-member");
  await api.giveAuthenticator(member);
  const memberId = await api.addMember(owner, orgId, member, "user");

  // A member whose device remembers their two-step login.
  const deviceIdentifier = randomUUID();
  const first = await signInWithCode(api, member, { twoFactorRemember: "1", deviceIdentifier });
  expectSignedIn(first);
  const remembered = await api.signIn(member.email, member.password, {
    twoFactorProvider: "5",
    twoFactorToken: first.body.TwoFactorToken,
    twoFactorRemember: "1",
    deviceIdentifier,
  });
  expectSignedIn(remembered);
  expect(remembered.body.TwoFactorToken).toBeTruthy();

  // Made an admin: their method counts, so their sessions go on, but the
  // device asks for it again, since it may have been remembered with a code
  // that doesn't count.
  const promoted = await api.call(owner, "PUT", `/api/organizations/${orgId}/users/${memberId}`, {
    type: 1,
    collections: [],
    groups: [],
    accessAll: false,
    permissions: {},
  });
  expect(promoted.status, JSON.stringify(promoted.body)).toBe(200);
  expect(await works(api, remembered.body.access_token)).toBe(true);
  const forgotten = await api.signIn(member.email, member.password, {
    twoFactorProvider: "5",
    twoFactorToken: remembered.body.TwoFactorToken,
    deviceIdentifier,
  });
  expect(forgotten.status, JSON.stringify(forgotten.body)).toBe(400);
  expect(forgotten.body.TwoFactorProviders).toEqual(["0"]);
});

test("turning it on or off is in the organization's event log, and high for its security tools", async ({
  request,
}) => {
  test.setTimeout(60_000);
  const api = new Api(request);
  const cert: Cert = throwawayCert();
  const receiver = await httpsReceiver(cert);
  try {
    const owner = await api.account("logged-owner");
    await api.giveAuthenticator(owner);
    const orgId = await api.organization(owner, `Logged Co ${randomUUID().slice(0, 6)}`);
    const destination = await api.call(
      owner,
      "POST",
      `/api/keykeeper/organizations/${orgId}/event-streaming`,
      withMasterPassword(owner, {
        name: "SIEM",
        kind: "webhook",
        webhook: { url: receiver.url("/events"), caCertificate: cert.cert },
      }),
    );
    expect(destination.status, JSON.stringify(destination.body)).toBe(200);
    await requireIt(api, owner, orgId, true);
    await requireIt(api, owner, orgId, false);
    // Saving what's already there isn't a change, and isn't logged.
    await requireIt(api, owner, orgId, false);

    const start = new Date(Date.now() - 3_600_000).toISOString();
    const end = new Date(Date.now() + 3_600_000).toISOString();
    const log = await api.call(owner, "GET", `/api/organizations/${orgId}/events?start=${start}&end=${end}`);
    const ours = (log.body.data as { type: number; actingUserId: string }[]).filter((e) =>
      [1695, 1696].includes(e.type),
    );
    expect(ours.map((e) => e.type).sort()).toEqual([1695, 1696]);
    for (const e of ours) {
      expect(e.actingUserId).toBe(owner.userId);
    }

    const sent = await waitFor(
      receiver.received,
      (all) => {
        const events = all.flatMap((r) => {
          const body = JSON.parse(r.body);
          return Array.isArray(body) ? body : [body];
        });
        const found = events.filter((e: { type: number }) => [1695, 1696].includes(e.type));
        return found.length >= 2 ? found : undefined;
      },
      "both changes, at the security tool",
    );
    expect(sent.find((e: { type: number }) => e.type === 1696)).toMatchObject({
      name: "Turned off two-step login for admins",
      severity: "high",
      category: "organization",
      actor: { email: owner.email },
    });
    expect(sent.find((e: { type: number }) => e.type === 1695)).toMatchObject({ severity: "high" });
  } finally {
    await receiver.close();
  }
});

test("an API key doesn't sign in someone the rule covers until they set it up, and then reads their vault but does no admin work", async ({
  request,
}) => {
  test.setTimeout(60_000);
  const api = new Api(request);
  const owner = await api.account("key-owner");
  await api.giveAuthenticator(owner);
  const orgId = await api.organization(owner, `Key Co ${randomUUID().slice(0, 6)}`);
  const admin = await api.account("key-admin");
  await api.addMember(owner, orgId, admin, "admin");
  const apiKey = await api.call(admin, "POST", "/api/accounts/api-key", { masterPasswordHash: admin.password });
  expect(apiKey.status, JSON.stringify(apiKey.body)).toBe(200);
  const keyLogin = async () => {
    const response = await request.post("/identity/connect/token", {
      form: {
        grant_type: "client_credentials",
        client_id: `user.${admin.userId}`,
        client_secret: apiKey.body.apiKey,
        scope: "api",
        deviceType: "8",
        deviceIdentifier: randomUUID(),
        deviceName: "admin-cli",
      },
    });
    return { status: response.status(), body: await response.json() };
  };
  // Before the rule covers them, an API key does what their role does.
  const before = await keyLogin();
  expect(before.status).toBe(200);
  const usersPath = `/api/organizations/${orgId}/users`;
  expect((await api.call({ token: before.body.access_token }, "GET", usersPath)).status).toBe(200);

  await requireIt(api, owner, orgId, true);
  const refused = await keyLogin();
  expect(refused.status).toBe(400);
  expect(refused.body.message).toMatch(/requires two-step login\. An API key can't sign in until you set it up/);
  expect(refused.body).not.toHaveProperty("access_token");
  const setup = expectSetup(await api.signIn(admin.email, admin.password));
  await api.turnOnAuthenticator({ token: setup }, admin.password);

  // Set up, the API key signs in again: it reads and changes their own
  // vault, as the CLI and scripts do, but it skips two-step login, so it
  // does no admin work.
  const after = await keyLogin();
  expect(after.status, JSON.stringify(after.body)).toBe(200);
  const key = { token: after.body.access_token as string };
  expect((await api.call(key, "GET", "/api/sync")).status).toBe(200);
  const folder = await api.call(key, "POST", "/api/folders", { name: encString("scripts") });
  expect(folder.status, JSON.stringify(folder.body)).toBe(200);
  for (const [method, path, data] of [
    ["GET", usersPath, undefined],
    ["GET", `/api/organizations/${orgId}/policies`, undefined],
    ["GET", orgSetting(orgId), undefined],
    ["PUT", orgSetting(orgId), { required: false }],
  ] as const) {
    const blocked = await api.call(key, method, path, data);
    expect(blocked.status, `${method} ${path}: ${JSON.stringify(blocked.body)}`).toBe(401);
  }
  // However the address is written: an empty segment, or a letter
  // percent-encoded, reaches the same endpoint (the owner's session gets
  // it), and the API key's token is refused there the same way.
  for (const path of [
    `/api//keykeeper/organizations/${orgId}/admin-two-step`,
    `/api/keykeeper/%6Frganizations/${orgId}/admin-two-step`,
    `/api/keykeeper//msp`,
  ]) {
    expect((await api.call(owner, "GET", path)).status, path).toBe(200);
    expect((await api.call(key, "GET", path)).status, path).toBe(401);
  }
  for (const path of [
    `/api//keykeeper/organizations/${orgId}/admin-two-step`,
    `/api/keykeeper/%6Frganizations/${orgId}/admin-two-step`,
  ]) {
    const off = await api.call(key, "PUT", path, { required: false });
    expect(off.status, `${path}: ${JSON.stringify(off.body)}`).toBe(401);
  }
  expect((await api.call(owner, "GET", orgSetting(orgId))).body.required).toBe(true);
});

test("on a server without email, an invitation signs nobody out: a role counts once its person accepts it", async ({
  request,
}) => {
  test.setTimeout(60_000);
  const api = new Api(request);
  const owner = await api.account("unasked-owner");
  await api.giveAuthenticator(owner);
  const orgName = `Unasked Co ${randomUUID().slice(0, 6)}`;
  const orgId = await api.organization(owner, orgName);
  await requireIt(api, owner, orgId, true);

  // This test server sends no email, so an invitation joins an account at
  // once, without asking. Invited as an admin, someone without two-step
  // login keeps their session and signs in as before, and nobody lets them
  // in until they accept the role: they'd hold it without two-step login.
  const person = await api.account("unasked-admin");
  const personId = await api.addMember(owner, orgId, person, "admin", {
    authenticator: false,
    accept: false,
    confirm: false,
  });
  expect(await works(api, person.token)).toBe(true);
  expectSignedIn(await api.signIn(person.email, person.password));
  const confirm = async () =>
    api.call(owner, "POST", `/api/organizations/${orgId}/users/${personId}/confirm`, {
      key: await api.orgKeyFor(owner, person),
    });
  const early = await confirm();
  expect(early.status).toBe(400);
  expect(early.body.message).toMatch(/hasn't accepted their role yet/);
  const waiting = await api.call(owner, "GET", "/api/keykeeper/organizations/pending");
  expect(waiting.body.data.find((p: { email: string }) => p.email === person.email)).toMatchObject({
    autoConfirm: false,
  });
  // Nor is a member let in before, who hasn't accepted their place, made an
  // owner: they'd be invited in that role instead.
  const other = await api.account("unasked-owner-made");
  const otherId = await api.addMember(owner, orgId, other, "user", { accept: false });
  const promoted = await api.call(owner, "PUT", `/api/organizations/${orgId}/users/${otherId}`, {
    type: 0,
    collections: [],
    groups: [],
    accessAll: true,
    permissions: {},
  });
  expect(promoted.status).toBe(400);
  expect(promoted.body.message).toMatch(/hasn't accepted their place here yet/);
  expect(await works(api, other.token)).toBe(true);
  expectSignedIn(await api.signIn(other.email, other.password));
  const listed = (await api.call(owner, "GET", orgSetting(orgId))).body.notSetUp as { email: string }[];
  expect(listed.map((p) => p.email)).toEqual([]);

  // Their vault asks them to accept the role. Accepting takes it on, and the
  // rule with it: without two-step login, the web vault they accept in goes
  // straight to setting it up, and so does signing in again.
  const asked = await api.call(person, "GET", "/api/keykeeper/organizations/unaccepted");
  expect(asked.status, JSON.stringify(asked.body)).toBe(200);
  expect(asked.body.data).toEqual([{ organizationId: orgId, name: orgName, role: "admin", revoked: false }]);
  await api.acceptRole(person, orgId);
  expect(await api.sessionState(person.token)).toBe("held");
  expectSetup(await api.signIn(person.email, person.password), [orgName]);
  const after = (await api.call(owner, "GET", orgSetting(orgId))).body.notSetUp as { email: string }[];
  expect(after.map((p) => p.email)).toEqual([person.email]);
  // Accepted, they're let in as anyone is.
  expect((await confirm()).status).toBe(200);
  // The other one hasn't accepted, and still signs in as before.
  expectSignedIn(await api.signIn(other.email, other.password));
});

test("on a server without email, an admin confirmed before the setting was turned on is revoked until they accept the role, and accepting brings them back", async ({
  request,
}) => {
  test.setTimeout(90_000);
  const api = new Api(request);
  const owner = await api.account("held-owner");
  await api.giveAuthenticator(owner);
  const orgName = `Held Co ${randomUUID().slice(0, 6)}`;
  const orgId = await api.organization(owner, orgName);
  // Invited as an admin while the organization doesn't require it, and
  // confirmed: the server accepted the role for them (this server sends no
  // email), and they never did.
  const person = await api.account("held-admin");
  const personId = await api.addMember(owner, orgId, person, "admin", { authenticator: false, accept: false });
  const statusOf = async (id: string) => (await api.members(owner, orgId)).find((m) => m.id === id)!.status;
  expect(await statusOf(personId)).toBe(2);
  // And another, whom an owner will revoke on purpose while they're on hold.
  const revoked = await api.account("held-revoked");
  const revokedId = await api.addMember(owner, orgId, revoked, "admin", { authenticator: false, accept: false });
  // Another admin who never accepted turns it on, and so accepts their own role.
  const turner = await api.account("held-turner");
  await api.giveAuthenticator(turner);
  const turnerId = await api.addMember(owner, orgId, turner, "admin", { accept: false });
  await requireIt(api, turner, orgId, true);
  expect(await statusOf(turnerId)).toBe(2);
  expect(await works(api, turner.token)).toBe(true);

  // The first admin is revoked until they accept it, without being signed out.
  expect(await statusOf(personId)).toBe(-1);
  expect(await works(api, person.token)).toBe(true);
  // In the event log as revoked (1511) by whoever turned it on.
  const start = new Date(Date.now() - 3_600_000).toISOString();
  const end = new Date(Date.now() + 60_000).toISOString();
  const log = async () =>
    (await api.call(owner, "GET", `/api/organizations/${orgId}/events?start=${start}&end=${end}`)).body.data as {
      type: number;
      organizationUserId: string;
      actingUserId: string;
    }[];
  expect(
    (await log()).filter((e) => e.organizationUserId === personId && e.type === 1511).map((e) => e.actingUserId),
  ).toEqual([turner.userId]);
  // An owner's restore waits for them, and says so.
  const restore = await api.call(owner, "PUT", `/api/organizations/${orgId}/users/${personId}/restore`);
  expect(restore.status, JSON.stringify(restore.body)).toBe(400);
  expect(restore.body.message).toMatch(/come back as soon as they accept it/);
  expect(await statusOf(personId)).toBe(-1);
  // Their vault asks them to accept, saying their access is on hold.
  const asked = await api.call(person, "GET", "/api/keykeeper/organizations/unaccepted");
  expect(asked.status, JSON.stringify(asked.body)).toBe(200);
  expect(asked.body.data).toEqual([{ organizationId: orgId, name: orgName, role: "admin", revoked: true }]);

  // An owner who revokes someone on hold (here with upstream's bulk revoke)
  // makes it an ordinary revoke: their vault stops offering the role, and
  // accepting it doesn't bring them back.
  expect(await statusOf(revokedId)).toBe(-1);
  const bulk = await api.call(owner, "PUT", `/api/organizations/${orgId}/users/revoke`, { ids: [revokedId] });
  expect(bulk.status, JSON.stringify(bulk.body)).toBe(200);
  expect(bulk.body.data).toEqual([expect.objectContaining({ id: revokedId, error: "" })]);
  expect(
    (await log())
      .filter((e) => e.organizationUserId === revokedId && e.type === 1511)
      .map((e) => e.actingUserId)
      .sort(),
  ).toEqual([turner.userId, owner.userId].sort());
  expect((await api.call(revoked, "GET", "/api/keykeeper/organizations/unaccepted")).body.data).toEqual([]);
  await api.acceptRole(revoked, orgId);
  expect(await statusOf(revokedId)).toBe(-1);
  expect(await api.orgsOf(revoked)).toEqual([]);

  // Accepting brings them back as they were, and the rule with it: without
  // two-step login, the web vault they accept in goes straight to setting it up.
  await api.acceptRole(person, orgId);
  expect(await statusOf(personId)).toBe(2);
  // Restored (1512) by themselves.
  expect(
    (await log()).filter((e) => e.organizationUserId === personId && e.type === 1512).map((e) => e.actingUserId),
  ).toEqual([person.userId]);
  expect(await api.sessionState(person.token)).toBe("held");
  expectSetup(await api.signIn(person.email, person.password), [orgName]);
  const after = (await api.call(owner, "GET", orgSetting(orgId))).body.notSetUp as { email: string }[];
  expect(after.map((p) => p.email)).toEqual([person.email]);
});

// Signing in with another device's approval (DESIGN.md, "Approving a sign-in
// from another device"), as its own tests do it: the web vault in Chrome, a
// real quantum-safe public key, and the user key wrapped to it with the hybrid
// wrap, purpose 4 ("Quantum-safe requests").
const WEB = "9";

async function signInOn(
  api: Api,
  who: Account,
  deviceIdentifier: string,
  authRequest?: { id: string; code: string },
  extra: Record<string, string> = {},
) {
  return api.signIn(who.email, authRequest ? authRequest.code : who.password, {
    deviceType: WEB,
    deviceIdentifier,
    ...(authRequest ? { authRequest: authRequest.id } : {}),
    ...extra,
  });
}

type SignInRequest = { id: string; code: string; key: Buffer; email: string };

/** A known device asks to sign in with another device's approval. */
async function askToSignIn(request: APIRequestContext, who: Account, device: string): Promise<SignInRequest> {
  const key = hybridKeyPair().publicKey;
  const code = randomBytes(32).toString("base64").replace(/[^A-Za-z0-9]/g, "").slice(0, 25);
  const asked = await request.post("/api/auth-requests", {
    headers: { "Device-Type": WEB },
    data: { email: who.email, deviceIdentifier: device, publicKey: key.toString("base64"), accessCode: code, type: 0 },
  });
  expect(asked.status(), await asked.text()).toBe(200);
  return { id: (await asked.json()).id as string, code, key, email: who.email };
}

/** A user key (here 64 random bytes) wrapped to the request's public key: purpose 4, for its id and the email. */
const wrappedFor = (a: SignInRequest) =>
  wrapHybrid(a.key, "signInApproval", [a.id, a.email.toLowerCase()], randomBytes(64));

/** Approves a request from a session, as an approving app sends it. */
const approve = (api: Api, approver: string, a: SignInRequest, key = wrappedFor(a)) =>
  api.call({ token: approver }, "PUT", `/api/auth-requests/${a.id}`, {
    deviceIdentifier: claims(approver).device,
    key,
    masterPasswordHash: null,
    requestApproved: true,
  });

/** What the device that asked reads, with its access code. */
async function answerOf(request: APIRequestContext, a: SignInRequest) {
  const read = await request.get(`/api/auth-requests/${a.id}/response?code=${a.code}`, {
    headers: { "Device-Type": WEB },
  });
  expect(read.status(), await read.text()).toBe(200);
  return read.json();
}

/** A known device asks to sign in, and a session that signed in with the master password approves it. */
async function approvedRequest(api: Api, request: APIRequestContext, who: Account, approver: string, device: string) {
  const a = await askToSignIn(request, who, device);
  const approved = await approve(api, approver, a);
  expect(approved.status, JSON.stringify(approved.body)).toBe(200);
  return { id: a.id, code: a.code };
}

test("a sign-in another device approved doesn't start setup, and a session one began ends when its person comes under the rule", async ({
  request,
}) => {
  test.setTimeout(60_000);
  const api = new Api(request);
  const owner = await api.account("approved-owner");
  await api.giveAuthenticator(owner);
  const orgId = await api.organization(owner, `Approved Co ${randomUUID().slice(0, 6)}`);

  // An admin approves a sign-in before the rule is on, and the device that
  // asked (one that's signed in before) signs in with it after.
  const admin = await api.account("approved-admin");
  await api.addMember(owner, orgId, admin, "admin");
  const approver = await signInOn(api, admin, randomUUID());
  expectSignedIn(approver);
  const asking = randomUUID();
  expectSignedIn(await signInOn(api, admin, asking));
  const approval = await approvedRequest(api, request, admin, approver.body.access_token, asking);
  // Once the rule is on, the approval they gave before it signs nothing in,
  // and says to set it up.
  await requireIt(api, owner, orgId, true);
  const viaApproval = await signInOn(api, admin, asking, approval);
  expect(viaApproval.status, JSON.stringify(viaApproval.body)).toBe(400);
  expect(viaApproval.body).not.toHaveProperty("KeykeeperTwoStepSetup");
  expect(viaApproval.body).not.toHaveProperty("access_token");
  expect(viaApproval.body.message).toMatch(
    / requires two-step login\. Sign in with your master password in the web vault at .+ to set it up\.$/,
  );

  // A member signs in with an approval, and that session refreshes, until
  // they're made an admin.
  const member = await api.account("approved-member");
  const memberId = await api.addMember(owner, orgId, member, "user");
  const memberApprover = await signInOn(api, member, randomUUID());
  expectSignedIn(memberApprover);
  const memberDevice = randomUUID();
  expectSignedIn(await signInOn(api, member, memberDevice));
  const memberApproval = await approvedRequest(api, request, member, memberApprover.body.access_token, memberDevice);
  const approvedSession = await signInOn(api, member, memberDevice, memberApproval);
  expectSignedIn(approvedSession);
  expect(claims(approvedSession.body.access_token).keykeeper_signin).toBe("authrequest");
  const refreshed = await refresh(request, approvedSession.body.refresh_token);
  expect(refreshed.status, JSON.stringify(refreshed.body)).toBe(200);
  const promoted = await api.call(owner, "PUT", `/api/organizations/${orgId}/users/${memberId}`, {
    type: 1,
    collections: [],
    groups: [],
    accessAll: false,
    permissions: {},
  });
  expect(promoted.status, JSON.stringify(promoted.body)).toBe(200);
  // The one they approved it from signed in itself, so it stays to set it up.
  expect(await api.sessionState(memberApprover.body.access_token)).toBe("held");
  expect(await api.sessionState(refreshed.body.access_token)).toBe("ended");
  const stopped = await refresh(request, refreshed.body.refresh_token);
  expect(stopped.status).toBe(400);
  expect(stopped.body.error).toBe("invalid_grant");
});

/** What the person approving is told when the rule would refuse the sign-in their approval is for. */
const approvalRefused = (orgName: string) =>
  `${orgName} requires two-step login. Until you set it up, an approval can't sign that device in. ` +
  `Set up an authenticator app, a security key or passkey, or Duo in the web vault at ${origin} ` +
  "(Settings, Security, Two-step login), then approve again.";

test("an admin signed in with single sign-on approving their other device is refused as it's given until they set up two-step login, then the device signs in", async ({
  request,
}) => {
  test.setTimeout(180_000);
  const api = new Api(request);
  const { owner, orgId, tenant, identifier } = await ssoOrg(api, "approve2fa");
  await api.giveAuthenticator(owner);
  const orgName = (await api.call(owner, "GET", `/api/organizations/${orgId}`)).body.name as string;

  // An admin linked to its single sign-on, who signed in on a phone before
  // the organization required two-step login, so the account knows it.
  const admin = await api.account("approve2fa-admin");
  await api.addMember(owner, orgId, admin, "admin");
  const person = await tenant.person(admin.email, true, "Approving Admin");
  await tenant.next(person);
  const linked = await linkFromSession(request, origin, admin, identifier);
  expect(linked.status, JSON.stringify(linked.body)).toBe(200);
  const phone = randomUUID();
  expectSignedIn(await signInOn(api, admin, phone));
  await requireIt(api, owner, orgId, true);

  // The organization's single sign-on meets the rule for them, so it signs
  // them in on their laptop.
  await tenant.next(person);
  const viaSso = await ssoSignIn(request, origin, identifier);
  expectSignedIn(viaSso.token!);
  const laptop = viaSso.token!.body.access_token as string;
  expect(claims(laptop)).toMatchObject({ keykeeper_signin: "sso", kk_sso_org: orgId });

  // The phone asks. Its sign-in would be refused (no single sign-on there,
  // and no method that counts), so the laptop's approval is refused as it's
  // given, saying who requires it and what to do, and no key is kept: the
  // request still waits, with no key, for the phone and for the laptop.
  const a = await askToSignIn(request, admin, phone);
  const refused = await approve(api, laptop, a);
  expect(refused.status, JSON.stringify(refused.body)).toBe(400);
  expect(refused.body.message).toBe(approvalRefused(orgName));
  expect(await answerOf(request, a)).toMatchObject({ key: null, requestApproved: null });
  const seen = await api.call({ token: laptop }, "GET", `/api/auth-requests/${a.id}`);
  expect(seen.status, JSON.stringify(seen.body)).toBe(200);
  expect(seen.body).toMatchObject({ key: null, requestApproved: null });
  const waiting = await api.call({ token: laptop }, "GET", "/api/auth-requests/pending");
  expect((waiting.body.data as { id: string }[]).map((r) => r.id)).toEqual([a.id]);
  expect((await signInOn(api, admin, phone, a)).body).not.toHaveProperty("access_token");

  // They set up an authenticator app in the web vault where single sign-on
  // signed them in (Settings asks for the master password), which keeps
  // that session, and approve again: it's taken, with the key.
  const key = await api.turnOnAuthenticator({ token: laptop }, admin.password);
  expect(await works(api, laptop)).toBe(true);
  const userKey = wrappedFor(a);
  const approved = await approve(api, laptop, a, userKey);
  expect(approved.status, JSON.stringify(approved.body)).toBe(200);
  expect(await answerOf(request, a)).toMatchObject({ key: userKey, requestApproved: true });

  // The phone signs in with it, answering two-step login as after a
  // password, as a session from an approval.
  const asked = await signInOn(api, admin, phone, a);
  expect(asked.status, JSON.stringify(asked.body)).toBe(400);
  expect(asked.body.TwoFactorProviders).toEqual(["0"]);
  const signedIn = await signInOn(api, admin, phone, a, {
    twoFactorProvider: "0",
    twoFactorToken: totp(key, Date.now() + 30_000),
  });
  expectSignedIn(signedIn);
  expect(claims(signedIn.body.access_token).keykeeper_signin).toBe("authrequest");
});

// Who reads and changes the settings. Anyone else gets "not found" (never 403
// for an organization's, which upstream's web vault signs out on).
type Actor =
  | "owner"
  | "admin"
  | "manageUsers"
  | "member"
  | "mspAdmin"
  | "technician"
  | "otherOrgOwner"
  | "otherMspAdmin"
  | "anonymous";
const ACTORS: readonly Actor[] = [
  "owner",
  "admin",
  "manageUsers",
  "member",
  "mspAdmin",
  "technician",
  "otherOrgOwner",
  "otherMspAdmin",
  "anonymous",
];
type Ctx = { api: Api; orgId: string; mspId: string; mspAdmin: Account };

const rows: MatrixRow<Actor, Ctx>[] = [
  {
    name: "read a client's setting and who hasn't set it up",
    allowed: ["owner", "admin", "mspAdmin"],
    request: async ({ orgId }) => ({ method: "GET", path: orgSetting(orgId) }),
  },
  {
    name: "change a client's setting",
    allowed: ["owner", "admin", "mspAdmin"],
    request: async (ctx, _, account) => {
      await ctx.api.call(ctx.mspAdmin, "PUT", orgSetting(ctx.orgId), withMasterPassword(ctx.mspAdmin, { required: true }));
      return {
        method: "PUT",
        path: orgSetting(ctx.orgId),
        data: withMasterPassword(account, { required: false }),
        check: async (allowed) => {
          const now = await ctx.api.call(ctx.mspAdmin, "GET", orgSetting(ctx.orgId));
          expect(now.body.required).toBe(!allowed);
        },
      };
    },
  },
  {
    name: "read the MSP's setting for its staff",
    allowed: ["mspAdmin", "technician"],
    request: async ({ mspId }) => ({ method: "GET", path: mspSetting(mspId) }),
  },
  {
    name: "change the MSP's setting for its staff",
    allowed: ["mspAdmin"],
    request: async (ctx, _, account) => {
      await ctx.api.call(ctx.mspAdmin, "PUT", mspSetting(ctx.mspId), withMasterPassword(ctx.mspAdmin, { staffRequired: true }));
      return {
        method: "PUT",
        path: mspSetting(ctx.mspId),
        data: withMasterPassword(account, { staffRequired: false }),
        check: async (allowed) => {
          const now = await ctx.api.call(ctx.mspAdmin, "GET", mspSetting(ctx.mspId));
          expect(now.body.staffRequired).toBe(!allowed);
        },
      };
    },
  },
];

test.describe("Two-step login for admins: who reads and changes the settings", () => {
  permissionMatrix(
    ACTORS,
    async (api) => {
      // Everyone the rule may cover here has an authenticator (the MSP's
      // staff from Api.msp and Api.addStaff), so turning it on in a row
      // doesn't end their sessions.
      const mspAdmin = await api.account("matrix-msp-admin");
      const mspId = await api.msp(mspAdmin, "Matrix MSP");
      const orgId = await api.client(mspAdmin, mspId, "Matrix Client");
      const technician = await api.account("matrix-technician");
      await api.addStaff(mspAdmin, mspId, technician, "technician");
      await api.confirmPending(mspAdmin, mspId);
      const owner = await api.account("matrix-owner");
      await api.giveAuthenticator(owner);
      await api.addMember(mspAdmin, orgId, owner, "owner");
      const admin = await api.account("matrix-admin");
      await api.giveAuthenticator(admin);
      await api.addMember(mspAdmin, orgId, admin, "admin");
      const manageUsers = await api.account("matrix-manage-users");
      await api.giveAuthenticator(manageUsers);
      await api.addCustomMember(mspAdmin, orgId, manageUsers, { manageUsers: true });
      const member = await api.account("matrix-member");
      await api.addMember(mspAdmin, orgId, member, "user");
      const otherOrgOwner = await api.account("matrix-other-owner");
      await api.organization(otherOrgOwner, "Matrix Other");
      const otherMspAdmin = await api.account("matrix-other-msp");
      await api.msp(otherMspAdmin, "Other Matrix MSP");
      return {
        ctx: { api, orgId, mspId, mspAdmin },
        callers: {
          owner,
          admin,
          manageUsers,
          member,
          mspAdmin,
          technician,
          otherOrgOwner,
          otherMspAdmin,
          anonymous: null,
        },
      };
    },
    rows,
  );
});
