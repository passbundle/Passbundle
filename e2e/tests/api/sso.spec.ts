// Sign in with Microsoft Entra ID, per organization (DESIGN.md, "Sign in with
// Microsoft Entra ID"), against the local stand-in for Entra
// (e2e/entra-standin.mjs), signing in step by step as the web vault does:
// the settings, domain verification, how accounts link (by tenant id and
// object id, never by the email Entra sends), the ID token checks, single-use
// states and codes, "Require single sign-on", and the event log.
import { createHmac, randomUUID } from "node:crypto";

import { expect, test, type APIRequestContext } from "@playwright/test";

import { entraPort, port } from "../../paths.mjs";
import {
  confirmCli,
  confirmLink,
  linkFromSession,
  message,
  newDomain,
  newIdentifier,
  phoneRedirect,
  pkce,
  redeem,
  settings,
  setTxt,
  ssoOrg,
  ssoSignIn,
  Tenant,
  tokenRequests,
  verifyDomain,
} from "../support/entra";

import {
  Api,
  encString,
  nextTotp,
  publicKey,
  serverDatabase,
  standInKemKeys,
  withMasterPassword,
  type Account,
} from "./support";

// The master password these changes need is checked the way a sign-in is
// (600,000 rounds of PBKDF2 on the server, slow in its debug build), so tests
// that make several get more time.
test.describe.configure({ timeout: 120_000 });

const origin = `https://127.0.0.1:${port}`;
const CONFIRMED = 2;

async function events(api: Api, owner: Account, orgId: string) {
  const start = new Date(Date.now() - 3_600_000).toISOString();
  const end = new Date(Date.now() + 3_600_000).toISOString();
  const listed = await api.call(owner, "GET", `/api/organizations/${orgId}/events?start=${start}&end=${end}`);
  expect(listed.status, JSON.stringify(listed.body)).toBe(200);
  return listed.body.data as {
    type: number;
    organizationUserId: string | null;
    actingUserId: string | null;
    domainName: string | null;
    keykeeperDetail: string | null;
  }[];
}

/** Who a token belongs to. */
async function whoIs(api: Api, token: string) {
  const profile = await api.call({ token }, "GET", "/api/accounts/profile");
  expect(profile.status).toBe(200);
  return profile.body.email as string;
}

async function setPolicy(api: Api, owner: Account, orgId: string, type: number, enabled: boolean) {
  return api.call(owner, "PUT", `/api/organizations/${orgId}/policies/${type}`, {
    policy: { enabled, data: null },
  });
}

async function passwordLogin(request: APIRequestContext, who: Account, extra: Record<string, string> = {}) {
  const response = await request.post("/identity/connect/token", {
    form: {
      grant_type: "password",
      username: who.email,
      password: who.password,
      scope: "api offline_access",
      client_id: "web",
      deviceType: "10",
      deviceIdentifier: randomUUID(),
      deviceName: "api-test",
      ...extra,
    },
  });
  return { status: response.status(), body: await response.json() };
}

/** The current code for an authenticator key (RFC 6238: SHA-1, 30 seconds, 6 digits). */
function totp(base32Key: string, now = Date.now()): string {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const c of base32Key.replace(/=+$/, "").toUpperCase()) {
    bits += alphabet.indexOf(c).toString(2).padStart(5, "0");
  }
  const key = Buffer.from(bits.match(/.{8}/g)!.map((b) => parseInt(b, 2)));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(now / 30_000)));
  const hmac = createHmac("sha1", key).update(counter).digest();
  const offset = hmac[hmac.length - 1] & 0xf;
  const code = (hmac.readUInt32BE(offset) & 0x7fffffff) % 1_000_000;
  return code.toString().padStart(6, "0");
}

/** Turns on an authenticator app for someone; returns its key. */
async function turnOnAuthenticator(api: Api, person: Account) {
  const started = await api.call(person, "POST", "/api/two-factor/get-authenticator", {
    masterPasswordHash: person.password,
  });
  expect(started.status, JSON.stringify(started.body)).toBe(200);
  const key = started.body.authenticator.key as string;
  const on = await api.call(person, "POST", "/api/two-factor/authenticator", {
    key,
    token: totp(key),
    userVerificationToken: started.body.userVerificationToken,
  });
  expect(on.status, JSON.stringify(on.body)).toBe(200);
  return key;
}

test("owners and admins set it up; the secret never comes back; the tenant must exist", async ({ request }) => {
  const api = new Api(request);
  const owner = await api.account("sso-setup-owner");
  const orgId = await api.organization(owner, `SSO Setup ${Date.now()}`);
  const url = `/api/keykeeper/organizations/${orgId}/sso`;

  const empty = await api.call(owner, "GET", url);
  expect(empty.status).toBe(200);
  expect(empty.body).toMatchObject({
    enabled: false,
    identifier: null,
    secretReadable: null,
    callbackUrl: `${origin}/identity/connect/oidc-signin`,
  });

  const tenant = new Tenant();
  const identifier = newIdentifier("setup");
  for (const [bad, why] of [
    [{ identifier: "A B" }, /SSO identifier/],
    [{ tenantId: "contoso.onmicrosoft.com" }, /tenant ID/],
    [{ tenantId: "9188040d-6c67-4c5b-b112-36a304b66dad" }, /personal Microsoft accounts/],
    [{ clientId: "not-a-guid" }, /client ID/],
  ] as const) {
    const refused = await api.call(owner, "PUT", url, withMasterPassword(owner, { ...settings(tenant, identifier), ...bad }));
    expect(refused.status, JSON.stringify(bad)).toBe(400);
    expect(message(refused.body)).toMatch(why);
  }
  // On needs a secret, and a tenant Microsoft knows.
  const noSecret = await api.call(owner, "PUT", url, withMasterPassword(owner, settings(tenant, identifier, true, false)));
  expect(message(noSecret.body)).toMatch(/client secret/);
  const unknown = await api.call(owner, "PUT", url, withMasterPassword(owner, settings(tenant, identifier)));
  expect(unknown.status).toBe(400);
  expect(message(unknown.body)).toMatch(/didn't recognize the tenant/);

  await tenant.register();
  const saved = await api.call(owner, "PUT", url, withMasterPassword(owner, settings(tenant, identifier)));
  expect(saved.status, JSON.stringify(saved.body)).toBe(200);
  expect(saved.body).toMatchObject({
    enabled: true,
    identifier,
    tenantId: tenant.tenantId,
    clientId: tenant.clientId,
    signInUrl: `${origin}/#/sso?identifier=${identifier}`,
  });
  expect(saved.body.secretSavedAt).toBeTruthy();
  expect(saved.body.secretReadable).toBe(true);
  expect(JSON.stringify(saved.body)).not.toContain(tenant.clientSecret);
  expect(JSON.stringify((await api.call(owner, "GET", url)).body)).not.toContain(tenant.clientSecret);
  // The database keeps it sealed, never as typed (on SQLite, where the test can look).
  const db = await serverDatabase();
  if (db) {
    expect(db("SELECT COUNT(*) FROM keykeeper_sso WHERE org_uuid = ? AND client_secret LIKE 'v2.%'", orgId)).toBe(1);
    expect(db("SELECT COUNT(*) FROM keykeeper_sso WHERE instr(client_secret, ?) > 0", tenant.clientSecret)).toBe(0);
  }

  // Saving again without a secret keeps it.
  const kept = await api.call(owner, "PUT", url, withMasterPassword(owner, settings(tenant, identifier, true, false)));
  expect(kept.status, JSON.stringify(kept.body)).toBe(200);
  expect(kept.body.secretReadable).toBe(true);

  // An identifier belongs to one organization.
  const other = await api.account("sso-setup-other");
  const otherOrg = await api.organization(other, `SSO Other ${Date.now()}`);
  const taken = await api.call(
    other,
    "PUT",
    `/api/keykeeper/organizations/${otherOrg}/sso`,
    withMasterPassword(other, settings(tenant, identifier)),
  );
  expect(message(taken.body)).toMatch(/Another organization uses that SSO identifier/);

  // Members and outsiders get "not found", never 403 (the web vault signs out on 403).
  const member = await api.account("sso-setup-member");
  await api.addMember(owner, orgId, member, "user");
  const admin = await api.account("sso-setup-admin");
  await api.addMember(owner, orgId, admin, "admin");
  for (const who of [member, other]) {
    expect((await api.call(who, "GET", url)).status).toBe(404);
    expect((await api.call(who, "PUT", url, withMasterPassword(who, settings(tenant, identifier)))).status).toBe(404);
  }
  expect((await api.call(null, "GET", url)).status).toBe(401);
  expect((await api.call(admin, "GET", url)).status).toBe(200);

  // Every change is in the event log: on (high severity), and what changed.
  const log = await events(api, owner, orgId);
  expect(log.some((e) => e.type === 1604)).toBe(true);
  expect(log.some((e) => e.type === 1694 && e.keykeeperDetail === "identifier, tenant, app, client secret")).toBe(true);
});

test("a domain is verified by its DNS TXT record, belongs to one organization, and lets an email find the sign-in", async ({
  request,
}) => {
  const api = new Api(request);
  const { owner, orgId, identifier } = await ssoOrg(api, "domains", { domain: false });
  const domain = newDomain();
  const base = `/api/keykeeper/organizations/${orgId}/sso/domains`;

  for (const bad of ["", "com", "192.168.1.1", "acme..test"]) {
    expect((await api.call(owner, "POST", base, { domain: bad })).status, bad).toBe(400);
  }
  const added = await api.call(owner, "POST", base, { domain: `Someone@${domain.toUpperCase()}` });
  expect(added.status, JSON.stringify(added.body)).toBe(200);
  const row = added.body.domains[0];
  expect(row).toMatchObject({ domain, txtName: domain, verifiedAt: null });
  // Members' apps learn the organization's verified domains with each sync,
  // for the desktop app's import from browsers ("Which browser profiles"):
  // never one that isn't verified, which anyone can add.
  const syncedDomains = async () =>
    (await api.call(owner, "GET", "/api/sync?excludeDomains=true")).body.profile.organizations.find(
      (o: { id: string }) => o.id === orgId,
    ).keykeeperEmailDomains;
  expect(await syncedDomains()).toEqual([]);
  expect(row.txtValue).toMatch(/^passbundle-verification=[A-Za-z0-9_-]{43}$/);
  expect((await api.call(owner, "POST", base, { domain })).status).toBe(400);

  // Not found yet, then a wrong value, then the right one.
  const discover = () => request.post("/api/organizations/domain/sso/verified", { data: { email: `ana@${domain}` } });
  const notYet = await api.call(owner, "POST", `${base}/${row.id}/verify`);
  expect(notYet.body.check.found).toBe(false);
  expect((await (await discover()).json()).data).toEqual([]);
  await setTxt(domain, ["v=spf1 -all", "passbundle-verification=not-the-token"]);
  expect((await api.call(owner, "POST", `${base}/${row.id}/verify`)).body.check.found).toBe(false);
  await setTxt(domain, ["v=spf1 -all", row.txtValue]);
  const verified = await api.call(owner, "POST", `${base}/${row.id}/verify`);
  expect(verified.body.check.found).toBe(true);
  expect(verified.body.domains[0].verifiedAt).toBeTruthy();
  expect(await syncedDomains()).toEqual([domain]);

  // Typing an email at the domain finds the organization's sign-in.
  const found = await (await discover()).json();
  // Only the identifier: anyone can ask, so the answer doesn't name the organization.
  expect(found.data).toEqual([{ organizationIdentifier: identifier }]);
  const elsewhere = await (await request.post("/api/organizations/domain/sso/verified", { data: { email: "ana@elsewhere.example.test" } })).json();
  expect(elsewhere.data).toEqual([]);

  // Another organization can't add or verify it.
  const other = await api.account("domains-other");
  const otherOrg = await api.organization(other, `Domains Other ${Date.now()}`);
  const otherAdd = await api.call(other, "POST", `/api/keykeeper/organizations/${otherOrg}/sso/domains`, { domain });
  expect(otherAdd.status).toBe(400);
  expect(message(otherAdd.body)).toMatch(/Another organization verified/);

  // The event log names the domain.
  const log = await events(api, owner, orgId);
  expect(log.filter((e) => e.domainName === domain).map((e) => e.type)).toEqual(expect.arrayContaining([2000, 2002, 2003]));

  // Removing it stops discovery, and it's gone from the next sync.
  expect((await api.call(owner, "DELETE", `${base}/${row.id}`)).status).toBe(200);
  expect((await (await discover()).json()).data).toEqual([]);
  expect(await syncedDomains()).toEqual([]);
  expect((await events(api, owner, orgId)).some((e) => e.type === 2001 && e.domainName === domain)).toBe(true);
});

/**
 * A member with an account (keys), linked the only way such an account links:
 * from their own signed-in session (Link SSO).
 */
async function linkedMember(
  api: Api,
  request: APIRequestContext,
  sso: { owner: Account; orgId: string; tenant: Tenant; identifier: string; domain: string },
  name: string,
  role: "user" | "admin" = "user",
) {
  const account = await api.account(name, `${name}-${randomUUID().slice(0, 8)}@${sso.domain}`);
  const memberId = await api.addMember(sso.owner, sso.orgId, account, role);
  const person = await sso.tenant.person(account.email);
  await sso.tenant.next(person);
  const linked = await linkFromSession(request, origin, account, sso.identifier);
  expect(linked.status, JSON.stringify(linked.body)).toBe(200);
  return { account, memberId, person };
}

test("an account with keys links only from its own signed-in session, then signs in with Microsoft and unlocks with its master password", async ({
  request,
}) => {
  const api = new Api(request);
  const sso = await ssoOrg(api, "link");
  const { owner, orgId, tenant, identifier, domain } = sso;
  const member = await api.account("link-member", `ana-${randomUUID().slice(0, 8)}@${domain}`);
  const memberId = await api.addMember(owner, orgId, member, "user");
  const ana = await tenant.person(member.email);

  // The web vault checks the identifier first.
  expect((await request.get(`/identity/sso/prevalidate?domainHint=${identifier}`)).status()).toBe(200);
  expect((await request.get("/identity/sso/prevalidate?domainHint=no-such-org")).status()).toBe(400);

  // Her email is vouched for (a verified domain), but her account has keys:
  // an email never links it. She's told how to link it herself.
  await tenant.next(ana);
  const byEmail = await ssoSignIn(request, origin, identifier);
  expect(byEmail.token?.status).toBe(400);
  expect(message(byEmail.token!.body)).toMatch(/already has a PassBundle account\. Sign in with your email and master password, then link/);

  // From her signed-in session: Link SSO. A ticket needs her master password
  // (or a one-time code); an API key's token can't get one at all.
  const ticketPath = "/api/accounts/sso/user-identifier";
  expect((await api.call(member, "POST", ticketPath, {})).status).toBe(400);
  expect((await api.call(member, "POST", ticketPath, { masterPasswordHash: "wrong" })).status).toBe(400);
  // A one-time code (which only proves the mailbox) doesn't do for an
  // account that has a master password, even with the password too.
  for (const proof of [{ otp: "123456" }, { masterPasswordHash: member.password, otp: "123456" }]) {
    const byCode = await api.call(member, "POST", ticketPath, proof);
    expect(byCode.status, JSON.stringify(proof)).toBe(400);
    expect(message(byCode.body)).toMatch(/Enter your master password to link single sign-on/);
  }
  const apiKey = await api.call(member, "POST", "/api/accounts/api-key", { masterPasswordHash: member.password });
  expect(apiKey.status, JSON.stringify(apiKey.body)).toBe(200);
  const keyLogin = await request.post("/identity/connect/token", {
    form: {
      grant_type: "client_credentials",
      client_id: `user.${member.userId}`,
      client_secret: apiKey.body.apiKey,
      scope: "api",
      deviceType: "8",
      deviceIdentifier: randomUUID(),
      deviceName: "sso-cli",
    },
  });
  expect(keyLogin.status(), await keyLogin.text()).toBe(200);
  const keyToken = (await keyLogin.json()).access_token;
  expect((await api.call({ token: keyToken }, "POST", ticketPath, { masterPasswordHash: member.password })).status).toBe(401);

  // Microsoft is asked to let her pick her account, and the link waits for
  // her session to confirm it, showing which Microsoft account it is.
  await tenant.next(ana);
  const linked = await linkFromSession(request, origin, member, identifier);
  expect(linked.status, JSON.stringify(linked.body)).toBe(200);
  expect(linked.atMicrosoft?.searchParams.get("prompt")).toBe("select_account");
  expect(linked.pending?.body).toMatchObject({ microsoftEmail: member.email, accountEmail: member.email, identifier });
  const profile = await api.call(member, "GET", "/api/accounts/profile");
  const org = profile.body.organizations.find((o: { id: string }) => o.id === orgId);
  expect(org).toMatchObject({ useSso: true, identifier, ssoBound: true });
  // A plain sign-in isn't asked to pick an account.
  const plain = await request.get(
    `${origin}/identity/connect/authorize?client_id=web&redirect_uri=${encodeURIComponent(`${origin}/sso-connector.html`)}&response_type=code&state=p_identifier=${identifier}&code_challenge=${"c".repeat(43)}&code_challenge_method=S256&domain_hint=${identifier}`,
    { maxRedirects: 0 },
  );
  expect(new URL(plain.headers()["location"]).searchParams.get("prompt")).toBeNull();
  // A ticket works once.
  const ticket = (await api.call(member, "POST", ticketPath, { masterPasswordHash: member.password })).body as string;
  expect(typeof ticket).toBe("string");
  const once = `${origin}/identity/connect/authorize?client_id=web&redirect_uri=${encodeURIComponent(`${origin}/sso-connector.html`)}&response_type=code&state=s_identifier=${identifier}&code_challenge=${"c".repeat(43)}&code_challenge_method=S256&domain_hint=${identifier}&user_identifier=${encodeURIComponent(ticket)}`;
  expect((await request.get(once, { maxRedirects: 0 })).status()).toBe(307);
  expect((await request.get(once, { maxRedirects: 0 })).status()).toBe(400);

  // Now Microsoft signs her in, and her master password still unlocks: the
  // answer carries what a password sign-in's does.
  await tenant.next(ana);
  const first = await ssoSignIn(request, origin, identifier);
  expect(first.token?.status, JSON.stringify(first.token?.body)).toBe(200);
  expect(first.token!.body.UserDecryptionOptions.HasMasterPassword).toBe(true);
  expect(first.token!.body.Key).toBe(encString(`user-key-${member.email}`));
  expect(first.token!.body.UserDecryptionOptions.MasterPasswordUnlock.Salt).toBe(member.email);
  expect(await whoIs(api, first.token!.body.access_token)).toBe(member.email);

  // The server redeemed Microsoft's code with the app's secret and its own PKCE verifier.
  const sent = (await tokenRequests()).filter((r) => r.tenantId === tenant.tenantId);
  expect(sent.at(-1)).toMatchObject({ secretOk: true, verifierOk: true, codeKnown: true, redirectUri: `${origin}/identity/connect/oidc-signin` });

  // Her Entra account now claims the owner's email, vouched for and at the
  // verified domain: she still signs in as herself, never as the owner.
  await tenant.next(ana, { claims: { email: owner.email, xms_edov: true } });
  const spoofed = await ssoSignIn(request, origin, identifier);
  expect(spoofed.token?.status, JSON.stringify(spoofed.token?.body)).toBe(200);
  expect(await whoIs(api, spoofed.token!.body.access_token)).toBe(member.email);

  // Someone else in the tenant with the owner's email gets nothing: the
  // owner's account has keys.
  const impostor = await tenant.person(owner.email, true);
  await tenant.next(impostor);
  const owners = await ssoSignIn(request, origin, identifier);
  expect(owners.token?.status).toBe(400);
  expect(message(owners.token!.body)).toMatch(/already has a PassBundle account/);
  // Nor with Ana's email: she's linked to her own Microsoft account.
  const another = await tenant.person(member.email, true);
  await tenant.next(another);
  expect(message((await ssoSignIn(request, origin, identifier)).token!.body)).toMatch(/already linked to a different Microsoft account/);
  // And a session can't take a Microsoft account linked to someone else.
  await tenant.next(ana);
  const taken = await linkFromSession(request, origin, owner, identifier);
  expect(taken.status).toBe(400);
  expect(message(taken.body)).toMatch(/That Microsoft account is already linked to another PassBundle account/);

  // The settings page lists the link. Unlinking signs her out everywhere: her
  // single sign-on session stops at once and no longer refreshes.
  const view = await api.call(owner, "GET", `/api/keykeeper/organizations/${orgId}/sso`);
  expect(view.body.links).toEqual([expect.objectContaining({ email: member.email, memberId })]);
  const refreshable = await request.post("/identity/connect/token", {
    form: { grant_type: "refresh_token", refresh_token: first.token!.body.refresh_token, client_id: "web" },
  });
  expect(refreshable.status(), await refreshable.text()).toBe(200);
  const unlinked = await api.call(owner, "DELETE", `/api/keykeeper/organizations/${orgId}/sso/links/${member.userId}`);
  expect(unlinked.status, JSON.stringify(unlinked.body)).toBe(200);
  expect(unlinked.body.links).toEqual([]);
  const revision = (token: string) => api.call({ token }, "GET", "/api/accounts/revision-date");
  expect((await revision(spoofed.token!.body.access_token)).status).toBe(401);
  const after = await request.post("/identity/connect/token", {
    form: { grant_type: "refresh_token", refresh_token: spoofed.token!.body.refresh_token, client_id: "web" },
  });
  expect(after.status()).toBe(400);
  // She can link again herself, and unlink herself.
  const session = await passwordLogin(request, member);
  await tenant.next(ana);
  expect((await linkFromSession(request, origin, { token: session.body.access_token, password: member.password }, identifier)).status).toBe(200);
  const self = await api.call({ token: session.body.access_token }, "DELETE", `/api/accounts/sso/${orgId}`);
  expect(self.status, JSON.stringify(self.body)).toBe(200);
  expect((await revision(session.body.access_token)).status).toBe(401);
  expect((await api.call(owner, "GET", `/api/keykeeper/organizations/${orgId}/sso`)).body.links).toEqual([]);

  const log = await events(api, owner, orgId);
  expect(log.some((e) => e.type === 1510 && e.organizationUserId === memberId)).toBe(true);
  expect(log.some((e) => e.type === 1590 && e.organizationUserId === memberId && e.actingUserId === member.userId)).toBe(true);
  expect(log.some((e) => e.type === 1505 && e.organizationUserId === memberId)).toBe(true);
  expect(log.some((e) => e.type === 1591 && /links from a signed-in session/.test(e.keykeeperDetail ?? ""))).toBe(true);
});

test("a link ticket works only in the browser it was issued to, and only the session that asked confirms the link", async ({
  request,
  playwright,
}) => {
  const api = new Api(request);
  const { owner, orgId, tenant, identifier, domain } = await ssoOrg(api, "bind");
  const member = await api.account("bind-member", `bo-${randomUUID().slice(0, 8)}@${domain}`);
  await api.addMember(owner, orgId, member, "user");
  const bo = await tenant.person(member.email);
  const coworker = await tenant.person(`co-${randomUUID().slice(0, 8)}@${domain}`);
  const links = async () => (await api.call(owner, "GET", `/api/keykeeper/organizations/${orgId}/sso`)).body.links;

  // Bo's ticket, finished in a coworker's browser (where Microsoft would sign
  // the coworker in), links nothing: the ticket needs Bo's browser's cookie,
  // and it's gone once tried.
  const coworkersBrowser = await playwright.request.newContext({ baseURL: origin, ignoreHTTPSErrors: true });
  try {
    await tenant.next(coworker);
    const elsewhere = await linkFromSession(request, origin, member, identifier, { browser: coworkersBrowser });
    expect(elsewhere.status).toBe(400);
    expect(message(elsewhere.body)).toMatch(/started in another browser/);
    expect(await links()).toEqual([]);
  } finally {
    await coworkersBrowser.dispose();
  }

  // A pending link waits for the session that asked: not another account's,
  // and not another session of Bo's own.
  const other = await api.account("bind-other", `other-${randomUUID().slice(0, 8)}@${domain}`);
  const sessions = [async () => other.token, async () => api.logIn(member.email, member.password)];
  for (const sessionOf of sessions) {
    const confirmAs = await sessionOf();
    await tenant.next(bo);
    const refused = await linkFromSession(request, origin, member, identifier, { confirmAs });
    expect(refused.pending?.status).toBe(400);
    expect(refused.status).toBe(400);
    expect(message(refused.body)).toMatch(/expired, or was started somewhere else/);
    // Their attempts don't use up the code: Bo's session still confirms it.
    const mine = await confirmLink(request, origin, member.token, refused.code!);
    expect(mine.status, JSON.stringify(mine.body)).toBe(200);
    expect(await links()).toEqual([expect.objectContaining({ email: member.email })]);
    // A code works once.
    expect((await confirmLink(request, origin, member.token, refused.code!)).status).toBe(400);
    expect((await api.call(owner, "DELETE", `/api/keykeeper/organizations/${orgId}/sso/links/${member.userId}`)).status).toBe(200);
    // Unlinked, Bo's sessions end, this one's included: Bo signs in again.
    member.token = await api.logIn(member.email, member.password);
  }

  // A link's code is never redeemed as a sign-in.
  await tenant.next(bo);
  const held = await linkFromSession(request, origin, member, identifier, { confirm: false });
  const asSignIn = await redeem(request, held.code!, pkce().verifier, `${origin}/sso-connector.html`);
  expect(asSignIn.status).toBe(400);
  expect(await links()).toEqual([]);
});

test("an invitation links by email only when the email is vouched for: xms_edov, or a verified domain for a member of the tenant", async ({
  request,
}) => {
  const api = new Api(request);
  const { owner, orgId, tenant, identifier, domain } = await ssoOrg(api, "vouch");
  const invite = async (email: string) => {
    const invited = await api.call(owner, "POST", `/api/organizations/${orgId}/users/invite`, {
      emails: [email],
      type: 2,
      collections: [],
      groups: [],
      permissions: {},
    });
    expect(invited.status, JSON.stringify(invited.body)).toBe(200);
  };

  // xms_edov false wins over the verified domain.
  const ann = `ann-${randomUUID().slice(0, 8)}@${domain}`;
  await invite(ann);
  await tenant.next(await tenant.person(ann, false));
  expect(message((await ssoSignIn(request, origin, identifier)).token!.body)).toMatch(/didn't confirm that .* is yours/);

  // A guest in the tenant (acct 1, or signed in elsewhere): the verified
  // domain says nothing about them, unless xms_edov does.
  const gil = `gil-${randomUUID().slice(0, 8)}@${domain}`;
  await invite(gil);
  const guest = await tenant.person(gil);
  await tenant.next(guest, { claims: { acct: 1 } });
  expect(message((await ssoSignIn(request, origin, identifier)).token!.body)).toMatch(/didn't confirm/);
  await tenant.next(guest, { claims: { idp: "live.com" } });
  expect(message((await ssoSignIn(request, origin, identifier)).token!.body)).toMatch(/didn't confirm/);
  await tenant.next(guest, { claims: { acct: 1, xms_edov: true } });
  expect((await ssoSignIn(request, origin, identifier)).token?.status).toBe(200);

  // A member of the tenant at the verified domain, with no xms_edov: vouched.
  const hal = `hal-${randomUUID().slice(0, 8)}@${domain}`;
  await invite(hal);
  await tenant.next(await tenant.person(hal));
  expect((await ssoSignIn(request, origin, identifier)).token?.status).toBe(200);

  // An email that isn't plain ASCII never matches (U+212A lowercases to k).
  const kim = `kim-${randomUUID().slice(0, 8)}@${domain}`;
  await invite(kim);
  await tenant.next(await tenant.person(`K${kim.slice(1)}`, true));
  expect(message((await ssoSignIn(request, origin, identifier)).token!.body)).toMatch(/no email address/);

  // The links are emailed nowhere here (no mail on this server), but logged.
  const log = await events(api, owner, orgId);
  expect(log.filter((e) => e.type === 1510).length).toBe(2);
});

test("linking is refused for non-members, unvouched emails, and people with no account", async ({ request }) => {
  const api = new Api(request);
  const { owner, orgId, tenant, identifier, domain } = await ssoOrg(api, "refuse");

  // A vouched email at the verified domain whose account belongs to another organization.
  const elsewhere = await api.account("refuse-elsewhere", `bob-${randomUUID().slice(0, 8)}@${domain}`);
  await api.organization(elsewhere, `Bob's Side Business ${Date.now()}`);
  await tenant.next(await tenant.person(elsewhere.email, true));
  const notMember = await ssoSignIn(request, origin, identifier);
  expect(notMember.token?.status).toBe(400);
  expect(message(notMember.token!.body)).toMatch(/isn't a member of/);
  // Nor from that account's own session.
  await tenant.next(await tenant.person(elsewhere.email, true));
  const fromSession = await linkFromSession(request, origin, elsewhere, identifier);
  expect(fromSession.status).toBe(400);
  expect(message(fromSession.body)).toMatch(/isn't a member of/);

  // A member's email nobody vouches for: not at a verified domain, no xms_edov.
  const outside = await api.account("refuse-outside");
  await api.addMember(owner, orgId, outside, "user");
  await tenant.next(await tenant.person(outside.email));
  const unvouched = await ssoSignIn(request, origin, identifier);
  expect(unvouched.token?.status).toBe(400);
  expect(message(unvouched.token!.body)).toMatch(/didn't confirm that .* is yours/);

  // Nobody is made an account.
  await tenant.next(await tenant.person(`new-${randomUUID().slice(0, 8)}@${domain}`, true));
  const none = await ssoSignIn(request, origin, identifier);
  expect(message(none.token!.body)).toMatch(/no PassBundle account or invitation/);

  // An account at the verified domain in no organization at all links from
  // its own session (its own vault only), never by email.
  const solo = await api.account("refuse-solo", `solo-${randomUUID().slice(0, 8)}@${domain}`);
  const soloPerson = await tenant.person(solo.email);
  await tenant.next(soloPerson);
  expect(message((await ssoSignIn(request, origin, identifier)).token!.body)).toMatch(/already has a PassBundle account/);
  await tenant.next(soloPerson);
  expect((await linkFromSession(request, origin, solo, identifier)).status).toBe(200);
  await tenant.next(soloPerson);
  expect((await ssoSignIn(request, origin, identifier)).token?.status).toBe(200);
  expect(await api.orgsOf(solo)).toEqual([]);

  // No email at all.
  await tenant.next(await tenant.person(undefined));
  expect(message((await ssoSignIn(request, origin, identifier)).token!.body)).toMatch(/no email address/);

  const log = await events(api, owner, orgId);
  expect(log.filter((e) => e.type === 1591).map((e) => e.keykeeperDetail)).toEqual(
    expect.arrayContaining([`${elsewhere.email} isn't a member`, "no email in the Microsoft account"]),
  );
  expect(log.some((e) => e.type === 1591 && (e.keykeeperDetail ?? "").startsWith(`${outside.email} not vouched for`))).toBe(true);
});

test("MSP staff are never signed in by a client's single sign-on; the managing MSP's staff aren't required to use it, other MSPs' are", async ({
  request,
}) => {
  const api = new Api(request);
  const domain = newDomain();
  const mspAdmin = await api.account("staff-msp-admin", `admin-${randomUUID().slice(0, 8)}@${domain}`);
  const tech = await api.account("staff-tech", `tech-${randomUUID().slice(0, 8)}@${domain}`);
  const mspId = await api.msp(mspAdmin, `Staff IT ${Date.now()}`);
  const orgId = await api.client(mspAdmin, mspId, `Staff Client ${Date.now()}`, "business");
  await api.addStaff(mspAdmin, mspId, tech, "technician");
  await api.confirmPending(mspAdmin, mspId);

  // The client's single sign-on, set up by the MSP's admin (who may), with
  // the staff's own domain verified and their emails vouched for.
  const tenant = await new Tenant().register();
  const identifier = newIdentifier("staff");
  const saved = await api.call(
    mspAdmin,
    "PUT",
    `/api/keykeeper/organizations/${orgId}/sso`,
    withMasterPassword(mspAdmin, settings(tenant, identifier)),
  );
  expect(saved.status, JSON.stringify(saved.body)).toBe(200);
  await verifyDomain(api, mspAdmin, orgId, domain);
  // A technician (an admin in the client through the MSP) can't open the settings.
  expect((await api.call(tech, "GET", `/api/keykeeper/organizations/${orgId}/sso`)).status).toBe(404);

  for (const staff of [tech, mspAdmin]) {
    const person = await tenant.person(staff.email, true);
    await tenant.next(person);
    const refused = await ssoSignIn(request, origin, identifier);
    expect(refused.token?.status).toBe(400);
    expect(message(refused.token!.body)).toMatch(/IT provider staff sign in with their email and master password/);
    await tenant.next(person);
    const fromSession = await linkFromSession(request, origin, staff, identifier);
    expect(message(fromSession.body)).toMatch(/IT provider staff/);
  }

  // A regular member of the client who's on another MSP's staff.
  const moonlighter = await api.account("staff-moonlighter", `moon-${randomUUID().slice(0, 8)}@${domain}`);
  await api.addMember(mspAdmin, orgId, moonlighter, "user");
  const otherMspAdmin = await api.account("staff-other-msp");
  const otherMsp = await api.msp(otherMspAdmin, `Other IT ${Date.now()}`);
  await api.addStaff(otherMspAdmin, otherMsp, moonlighter, "technician", undefined, { authenticator: false });

  // Require single sign-on (the Business preset has Single organization on):
  // the managing MSP's staff still sign in with their passwords; staff of
  // another MSP don't get out of it. (MSP staff sign in with two-step login
  // too, with the authenticator Api.msp and Api.addStaff gave them:
  // DESIGN.md, "Two-step login for admins".)
  const required = await setPolicy(api, mspAdmin, orgId, 4, true);
  expect(required.status, JSON.stringify(required.body)).toBe(200);
  for (const staff of [tech, mspAdmin]) {
    const signedIn = await passwordLogin(request, staff, {
      twoFactorProvider: "0",
      twoFactorToken: await nextTotp(staff.email),
    });
    expect(signedIn.status, JSON.stringify(signedIn.body)).toBe(200);
  }
  const moon = await passwordLogin(request, moonlighter);
  expect(moon.status).toBe(400);
  expect(moon.body.SsoOrganizationIdentifier).toBe(identifier);
});

test("each ID token check refuses the sign-in: issuer, tenant, audience, expiry, signature, nonce, version", async ({ request }) => {
  const api = new Api(request);
  const sso = await ssoOrg(api, "tokens");
  const { owner, orgId, tenant, identifier } = sso;
  const { person: cy } = await linkedMember(api, request, sso, "cy");
  const other = new Tenant();
  const now = Math.floor(Date.now() / 1000);

  for (const [tweak, why] of [
    [{ claims: { iss: `http://127.0.0.1:1/${tenant.tenantId}/v2.0` } }, "another issuer"],
    [{ claims: { iss: `http://127.0.0.1:${entraPort}/${other.tenantId}/v2.0` } }, "another issuer"],
    [{ claims: { tid: other.tenantId } }, "another tenant"],
    [{ claims: { aud: other.clientId } }, "another app"],
    [{ claims: { aud: [tenant.clientId, other.clientId] } }, "another app"],
    [{ claims: { exp: now - 3600, nbf: now - 7200, iat: now - 7200 } }, "expired"],
    [{ claims: { nbf: now + 3600 } }, "wasn't valid yet"],
    [{ claims: { iat: now + 3600 } }, "issue time"],
    [{ signWith: "other" as const }, "signature"],
    [{ kid: "a-key-nobody-published" }, "key the tenant doesn't publish"],
    [{ claims: { nonce: null } }, "nonce"],
    [{ claims: { nonce: "someone-elses-sign-in" } }, "nonce"],
    [{ claims: { ver: "1.0" } }, "v2.0"],
    [{ claims: { oid: null } }, "object id"],
  ] as const) {
    await tenant.next(cy, tweak);
    const refused = await ssoSignIn(request, origin, identifier);
    expect(refused.token?.status, `${JSON.stringify(tweak)}: ${JSON.stringify(refused.token?.body)}`).toBe(400);
    expect(message(refused.token!.body), JSON.stringify(tweak)).toContain(why);
    expect(message(refused.token!.body)).toMatch(/didn't check out/);
  }
  // Microsoft's own refusal is passed on, and nobody is signed in.
  await tenant.next(cy, undefined, { error: "access_denied", error_description: "AADSTS50105: The signed in user isn't assigned to a role for the application." });
  const denied = await ssoSignIn(request, origin, identifier);
  expect(message(denied.token!.body)).toMatch(/Microsoft didn't sign you in \(access_denied\)\. AADSTS50105/);
  // Whoever starts a sign-in can make up what the browser brings back, so
  // the log keeps only an error code that fits OAuth's grammar, and never
  // the description.
  await tenant.next(cy, undefined, { error: 'made "up"', error_description: "Call 555-0100 to restore access" });
  const madeUp = await ssoSignIn(request, origin, identifier);
  expect(message(madeUp.token!.body)).toMatch(/Microsoft didn't sign you in \(unrecognized_error\)/);

  // After all that, the real thing still works, and the log has each refusal.
  await tenant.next(cy);
  expect((await ssoSignIn(request, origin, identifier)).token?.status).toBe(200);
  const refusals = (await events(api, owner, orgId)).filter((e) => e.type === 1591);
  expect(refusals.length).toBeGreaterThanOrEqual(16);
  const details = refusals.map((e) => e.keykeeperDetail ?? "");
  expect(details).toContain("Microsoft refused, as the browser reported it: access_denied");
  expect(details).toContain("Microsoft refused, as the browser reported it: unrecognized_error");
  expect(details.filter((d) => /AADSTS|555/.test(d))).toEqual([]);
});

test("a sign-in's state and code work once, only with the app's PKCE verifier, redirect URI, and browser", async ({
  request,
  playwright,
}) => {
  const api = new Api(request);
  const sso = await ssoOrg(api, "replay");
  const { tenant, identifier } = sso;
  const { person: dee } = await linkedMember(api, request, sso, "dee");

  // Replayed state: Microsoft's answer is taken once.
  await tenant.next(dee);
  const done = await ssoSignIn(request, origin, identifier);
  expect(done.token?.status).toBe(200);
  const replayed = await request.get(done.callbackUrl!, { maxRedirects: 0 });
  expect(replayed.status()).toBe(400);
  expect(message(await replayed.json())).toMatch(/expired or was already used/);
  // And the code this server gave the app works once.
  const again = await redeem(request, done.code!, done.verifier, `${origin}/sso-connector.html`);
  expect(again.status).toBe(400);

  // The wrong PKCE verifier ends the sign-in; the right one can't use it after.
  await tenant.next(dee);
  const wrongVerifier = await ssoSignIn(request, origin, identifier, { redeemWith: "x".repeat(64) });
  expect(message(wrongVerifier.token!.body)).toMatch(/didn't come from the app that started it/);
  expect((await redeem(request, wrongVerifier.code!, wrongVerifier.verifier, `${origin}/sso-connector.html`)).status).toBe(400);

  // Another redirect URI or client.
  await tenant.next(dee);
  const otherRedirect = await ssoSignIn(request, origin, identifier, { redirectUri: `${origin}/other.html` });
  expect(otherRedirect.token?.status).toBe(400);
  await tenant.next(dee);
  const otherClient = await ssoSignIn(request, origin, identifier);
  expect((await redeem(request, otherClient.code!, otherClient.verifier, `${origin}/sso-connector.html`, "browser")).status).toBe(400);

  // The web vault's clients get only its connector page, and the native
  // apps nothing there (they have tests of their own below).
  expect((await request.get(`/identity/connect/authorize?client_id=web&redirect_uri=${encodeURIComponent("https://evil.example.test/cb")}&response_type=code&state=s_identifier=${identifier}&code_challenge=${"a".repeat(43)}&code_challenge_method=S256&domain_hint=${identifier}`, { maxRedirects: 0 })).status()).toBe(400);
  expect((await request.get(`/identity/connect/authorize?client_id=web&redirect_uri=${encodeURIComponent(`${origin}/sso-connector.html`)}&response_type=code&state=s_identifier=${identifier}&code_challenge=${"a".repeat(43)}&code_challenge_method=plain&domain_hint=${identifier}`, { maxRedirects: 0 })).status()).toBe(400);
  expect((await ssoSignIn(request, origin, identifier, { clientId: "desktop" })).authorize).toBe(400);

  // Microsoft's answer in another browser (no binding cookie) is refused, and
  // the sign-in can't be finished in the first one after that.
  await tenant.next(dee);
  const started = await request.get(
    `${origin}/identity/connect/authorize?client_id=web&redirect_uri=${encodeURIComponent(`${origin}/sso-connector.html`)}&response_type=code&scope=api%20offline_access&state=s1_identifier=${identifier}&code_challenge=${"b".repeat(43)}&code_challenge_method=S256&response_mode=query&domain_hint=${identifier}`,
    { maxRedirects: 0 },
  );
  expect(started.status()).toBe(307);
  // The binding cookie is Secure because the server's own address is HTTPS.
  expect(started.headers()["set-cookie"]).toMatch(/PB_SSO_BINDING=.*Secure/);
  const atEntra = await request.get(started.headers()["location"], { maxRedirects: 0 });
  const callbackUrl = atEntra.headers()["location"];
  const otherBrowser = await playwright.request.newContext({ ignoreHTTPSErrors: true });
  const elsewhere = await otherBrowser.get(callbackUrl, { maxRedirects: 0 });
  expect(elsewhere.status()).toBe(400);
  expect(message(await elsewhere.json())).toMatch(/started in another browser/);
  await otherBrowser.dispose();
  expect((await request.get(callbackUrl, { maxRedirects: 0 })).status()).toBe(400);
});

test("the command-line tool signs in with single sign-on at its own listener on the computer, and only there", async ({
  request,
  playwright,
}) => {
  const api = new Api(request);
  const sso = await ssoOrg(api, "cli");
  const { tenant, identifier } = sso;
  const { account, person: dee } = await linkedMember(api, request, sso, "dee");

  // As upstream's tool asks: client "cli", answered at http://localhost on
  // the first free port of 8065 to 8070 (RFC 8252's loopback redirect).
  for (const listenerPort of [8065, 8070]) {
    await tenant.next(dee);
    const listener = `http://localhost:${listenerPort}`;
    const signedIn = await ssoSignIn(request, origin, identifier, { clientId: "cli", listener });
    expect(signedIn.returned?.origin).toBe(listener);
    expect(signedIn.token?.status, JSON.stringify(signedIn.token?.body)).toBe(200);
    expect(await whoIs(api, signedIn.token!.body.access_token)).toBe(account.email);
  }

  // A link alone never reaches Microsoft: authorize answers with the
  // server's own page, which asks, with a cookie only its own pages send.
  const authorizeUrl = (challenge: string) =>
    `${origin}/identity/connect/authorize?client_id=cli&redirect_uri=${encodeURIComponent("http://localhost:8065")}` +
    `&response_type=code&scope=api%20offline_access&state=s_identifier=${identifier}` +
    `&code_challenge=${challenge}&code_challenge_method=S256&response_mode=query&domain_hint=${identifier}`;
  const asked = await request.get(authorizeUrl(pkce().challenge), { maxRedirects: 0 });
  expect(asked.status()).toBe(200);
  expect(asked.headers()["location"]).toBeUndefined();
  const page = await asked.text();
  expect(page).toContain("Sign in to the PassBundle command-line tool?");
  expect(page).toContain("http://localhost:8065");
  expect(page).not.toContain(`127.0.0.1:${entraPort}`);
  expect(asked.headers()["set-cookie"]).toMatch(/PB_SSO_APP_CONFIRM=.*SameSite=Strict/);
  expect(asked.headers()["set-cookie"]).toMatch(/HttpOnly/);
  // Its Continue may go on to the tenant's sign-in and back to the native
  // apps' listeners and scheme, and nowhere else.
  expect(asked.headers()["content-security-policy"]).toContain(appsFormAction);

  // Its Continue only from the page itself: never from another site, never
  // without the browser's cookie, and once.
  for (const headers of [
    { Origin: "https://evil.example.test" },
    { Origin: origin, "Sec-Fetch-Site": "cross-site" },
    {} as Record<string, string>,
  ]) {
    const page = await (await request.get(authorizeUrl(pkce().challenge), { maxRedirects: 0 })).text();
    expect((await confirmCli(request, origin, page, headers)).status()).toBe(400);
    // The token is gone, whatever happened.
    expect((await confirmCli(request, origin, page)).status()).toBe(400);
  }
  const otherBrowser = await playwright.request.newContext({ ignoreHTTPSErrors: true });
  const notTheBrowser = await (await request.get(authorizeUrl(pkce().challenge), { maxRedirects: 0 })).text();
  expect((await confirmCli(otherBrowser, origin, notTheBrowser)).status()).toBe(400);
  await otherBrowser.dispose();
  const madeUp = await request.post(`${origin}/identity/connect/authorize/confirm`, {
    form: { token: "made-up" },
    headers: { Origin: origin },
    maxRedirects: 0,
  });
  expect(madeUp.status()).toBe(400);

  // The tool's code is the tool's, for that listener only.
  await tenant.next(dee);
  const asWeb = await ssoSignIn(request, origin, identifier, { clientId: "cli", listener: "http://localhost:8066", redeemClientId: "web" });
  expect(asWeb.token?.status).toBe(400);
  await tenant.next(dee);
  const elsewhere = await ssoSignIn(request, origin, identifier, { clientId: "cli", listener: "http://localhost:8066", redirectUri: "http://localhost:8067" });
  expect(elsewhere.token?.status).toBe(400);

  // Nowhere else: not another port or host, not the web vault's page for the
  // tool, and not the tool's listener for the web vault.
  for (const [clientId, listener] of [
    ["cli", `${origin}/sso-connector.html`],
    ["cli", "http://localhost:8064"],
    ["cli", "http://localhost:8071"],
    ["cli", "http://localhost:8065/callback"],
    ["cli", "http://127.0.0.1:8065"],
    ["cli", "https://evil.example.test"],
    ["web", "http://localhost:8065"],
    ["browser", "http://localhost:8065"],
  ]) {
    const refused = await ssoSignIn(request, origin, identifier, { clientId, listener });
    expect(refused.authorize, `${clientId} ${listener}`).toBe(400);
  }
});

/** Where the native apps' page may send its form on: the tenant's sign-in,
 * the tool's listeners, the desktop app's on any port, and the phones' scheme. */
const appsFormAction = `form-action 'self' http://127.0.0.1:${entraPort} ${[8065, 8066, 8067, 8068, 8069, 8070]
  .map((p) => `http://localhost:${p}`)
  .join(" ")} http://127.0.0.1:* com.passbundle.app:;`;

test("PassBundle's desktop and phone apps sign in with single sign-on at their own listener or scheme, after the server's page asks, and only there", async ({
  request,
  playwright,
}) => {
  const api = new Api(request);
  const sso = await ssoOrg(api, "apps");
  const { tenant, identifier } = sso;
  const { account, person: dee } = await linkedMember(api, request, sso, "dee");

  // The desktop app: its own listener on 127.0.0.1, on whatever port the OS
  // gave it (RFC 8252, 7.3), from 1024 to 65535.
  for (const listenerPort of [1024, 51004, 65535]) {
    await tenant.next(dee);
    const listener = `http://127.0.0.1:${listenerPort}/sso`;
    const signedIn = await ssoSignIn(request, origin, identifier, { clientId: "desktop", listener });
    expect(signedIn.confirm, listener).toBe(303);
    expect(signedIn.returned?.origin).toBe(`http://127.0.0.1:${listenerPort}`);
    expect(signedIn.returned?.pathname).toBe("/sso");
    expect(signedIn.token?.status, JSON.stringify(signedIn.token?.body)).toBe(200);
    expect(await whoIs(api, signedIn.token!.body.access_token)).toBe(account.email);
    // Single sign-on signs in; the master password unlocks.
    expect(signedIn.token!.body.UserDecryptionOptions.HasMasterPassword).toBe(true);
    expect(signedIn.token!.body.UserDecryptionOptions.MasterPasswordUnlock.Salt).toBe(account.email);
    expect(signedIn.token!.body.Key).toBeTruthy();
  }

  // The phones: their private-use scheme, exactly.
  await tenant.next(dee);
  const onPhone = await ssoSignIn(request, origin, identifier, { clientId: "mobile", listener: phoneRedirect });
  expect(onPhone.confirm).toBe(303);
  expect(onPhone.returned?.protocol).toBe("com.passbundle.app:");
  expect(onPhone.returned?.pathname).toBe("/sso");
  expect(onPhone.token?.status, JSON.stringify(onPhone.token?.body)).toBe(200);
  expect(await whoIs(api, onPhone.token!.body.access_token)).toBe(account.email);

  // A link alone never reaches Microsoft: authorize answers each app with
  // the server's own page, which says which app it signs in.
  const authorizeUrl = (clientId: string, redirect: string) =>
    `${origin}/identity/connect/authorize?client_id=${clientId}&redirect_uri=${encodeURIComponent(redirect)}` +
    `&response_type=code&scope=api%20offline_access&state=s_identifier=${identifier}` +
    `&code_challenge=${pkce().challenge}&code_challenge_method=S256&response_mode=query&domain_hint=${identifier}`;
  for (const [clientId, redirect, words] of [
    ["desktop", "http://127.0.0.1:51004/sso", "on the computer this browser runs on"],
    ["mobile", phoneRedirect, "on this phone or tablet"],
  ]) {
    const asked = await request.get(authorizeUrl(clientId, redirect), { maxRedirects: 0 });
    expect(asked.status(), clientId).toBe(200);
    expect(asked.headers()["location"]).toBeUndefined();
    const page = await asked.text();
    expect(page).toContain("Sign in to the PassBundle app?");
    expect(page).toContain(words);
    expect(page).toContain("Use single sign-on in the PassBundle app yourself");
    expect(page).not.toContain(`127.0.0.1:${entraPort}`);
    if (clientId === "desktop") expect(page).toContain(`<code>${redirect}</code>`);
    expect(asked.headers()["set-cookie"]).toMatch(/PB_SSO_APP_CONFIRM=.*SameSite=Strict/);
    expect(asked.headers()["content-security-policy"]).toContain(appsFormAction);
    // Its Continue only from the page itself, with the browser's cookie, once.
    expect((await confirmCli(request, origin, page, { Origin: "https://evil.example.test" })).status()).toBe(400);
    expect((await confirmCli(request, origin, page)).status()).toBe(400);
    const otherBrowser = await playwright.request.newContext({ ignoreHTTPSErrors: true });
    const elsewhere = await (await request.get(authorizeUrl(clientId, redirect), { maxRedirects: 0 })).text();
    expect((await confirmCli(otherBrowser, origin, elsewhere)).status()).toBe(400);
    await otherBrowser.dispose();
  }

  // Each app's code is its own, for its own address only.
  await tenant.next(dee);
  const asPhone = await ssoSignIn(request, origin, identifier, {
    clientId: "desktop",
    listener: "http://127.0.0.1:51004/sso",
    redeemClientId: "mobile",
  });
  expect(asPhone.token?.status).toBe(400);
  await tenant.next(dee);
  const otherPort = await ssoSignIn(request, origin, identifier, {
    clientId: "desktop",
    listener: "http://127.0.0.1:51004/sso",
    redirectUri: "http://127.0.0.1:51005/sso",
  });
  expect(otherPort.token?.status).toBe(400);
  await tenant.next(dee);
  const asDesktop = await ssoSignIn(request, origin, identifier, {
    clientId: "mobile",
    listener: phoneRedirect,
    redeemClientId: "desktop",
  });
  expect(asDesktop.token?.status).toBe(400);

  // Nowhere else: every near miss of each app's address, and each app's
  // address for another app.
  for (const [clientId, listener] of [
    ["desktop", "http://localhost:51004/sso"],
    ["desktop", "http://[::1]:51004/sso"],
    ["desktop", "http://127.0.0.2:51004/sso"],
    ["desktop", "http://127.0.0.1:1023/sso"],
    ["desktop", "http://127.0.0.1:65536/sso"],
    ["desktop", "http://127.0.0.1:051004/sso"],
    ["desktop", "http://127.0.0.1/sso"],
    ["desktop", "http://127.0.0.1:51004"],
    ["desktop", "http://127.0.0.1:51004/"],
    ["desktop", "http://127.0.0.1:51004/sso/"],
    ["desktop", "http://127.0.0.1:51004/callback"],
    ["desktop", "http://127.0.0.1:51004/sso?x=1"],
    ["desktop", "http://127.0.0.1:51004/sso#x"],
    ["desktop", "http://user@127.0.0.1:51004/sso"],
    ["desktop", "https://127.0.0.1:51004/sso"],
    ["desktop", "http://localhost:8065"],
    ["desktop", phoneRedirect],
    ["desktop", `${origin}/sso-connector.html`],
    ["mobile", "com.passbundle.app:/sso/"],
    ["mobile", "com.passbundle.app://sso"],
    ["mobile", "com.passbundle.app:/sso?x=1"],
    ["mobile", "com.passbundle.app:/callback"],
    ["mobile", "com.passbundle.app.evil:/sso"],
    ["mobile", "passbundle://duo-callback"],
    ["mobile", "bitwarden://sso-callback"],
    ["mobile", "http://127.0.0.1:51004/sso"],
    ["mobile", `${origin}/sso-connector.html`],
    ["cli", "http://127.0.0.1:51004/sso"],
    ["cli", phoneRedirect],
    ["web", "http://127.0.0.1:51004/sso"],
    ["web", phoneRedirect],
    ["browser", "http://127.0.0.1:51004/sso"],
    ["browser", phoneRedirect],
  ]) {
    const refused = await ssoSignIn(request, origin, identifier, { clientId, listener });
    expect(refused.authorize, `${clientId} ${listener}`).toBe(400);
  }
});

test("Require single sign-on: members are sent to it, owners aren't, another organization's sign-in doesn't count, and its prerequisites stay on", async ({
  request,
}) => {
  const api = new Api(request);
  const sso = await ssoOrg(api, "require");
  const { owner, orgId, tenant, identifier } = sso;
  const { account: member, person: eve } = await linkedMember(api, request, sso, "eve");
  const { account: admin } = await linkedMember(api, request, sso, "adm", "admin");
  const memberSession = await passwordLogin(request, member);
  const refreshToken = memberSession.body.refresh_token;
  // An API key, as the command-line tool uses.
  const apiKey = await api.call(member, "POST", "/api/accounts/api-key", { masterPasswordHash: member.password });
  expect(apiKey.status, JSON.stringify(apiKey.body)).toBe(200);

  // The admin also owns another organization with its own single sign-on,
  // linked from their session.
  const otherOrg = await api.organization(admin, `Admin's Other ${Date.now()}`);
  const otherTenant = await new Tenant().register();
  const otherIdentifier = newIdentifier("other");
  expect(
    (
      await api.call(
        admin,
        "PUT",
        `/api/keykeeper/organizations/${otherOrg}/sso`,
        withMasterPassword(admin, settings(otherTenant, otherIdentifier)),
      )
    ).status,
  ).toBe(200);
  const adminElsewhere = await otherTenant.person(admin.email);
  await otherTenant.next(adminElsewhere);
  expect((await linkFromSession(request, origin, admin, otherIdentifier)).status).toBe(200);

  // It needs Single organization first.
  const tooSoon = await setPolicy(api, owner, orgId, 4, true);
  expect(tooSoon.status).toBe(400);
  expect(message(tooSoon.body)).toMatch(/Single organization policy/);
  expect((await setPolicy(api, owner, orgId, 3, true)).status).toBe(200);
  const on = await setPolicy(api, owner, orgId, 4, true);
  expect(on.status, JSON.stringify(on.body)).toBe(200);

  // A member's (and the organization's own admin's) password sign-in sends
  // them to its single sign-on, by its identifier, once the password checks
  // out. A wrong password says nothing about it.
  for (const who of [member, admin]) {
    const sent = await passwordLogin(request, who);
    expect(sent.status).toBe(400);
    expect(sent.body.SsoOrganizationIdentifier).toBe(identifier);
  }
  const wrong = await passwordLogin(request, { ...member, password: "d3Jvbmc=" });
  expect(wrong.status).toBe(400);
  expect(wrong.body.SsoOrganizationIdentifier).toBeUndefined();
  // The member's existing password session ends at its next refresh.
  const refresh = await request.post("/identity/connect/token", {
    form: { grant_type: "refresh_token", refresh_token: refreshToken, client_id: "web" },
  });
  expect(refresh.status()).toBe(400);

  // The other organization's single sign-on doesn't satisfy this one.
  await otherTenant.next(adminElsewhere);
  const viaOther = await ssoSignIn(request, origin, otherIdentifier);
  expect(viaOther.token?.status).toBe(400);
  expect(message(viaOther.token!.body)).toMatch(/requires you to sign in with its own single sign-on/);
  // The person is told which organization; the other organization's log
  // doesn't name it.
  const thisName = (await api.call(owner, "GET", `/api/organizations/${orgId}`)).body.name as string;
  expect(message(viaOther.token!.body)).toContain(thisName);
  const otherLog = (await events(api, admin, otherOrg)).filter((e) => e.type === 1591).map((e) => e.keykeeperDetail ?? "");
  expect(otherLog.some((d) => /another organization that requires it/.test(d))).toBe(true);
  expect(otherLog.filter((d) => d.includes(thisName))).toEqual([]);

  // The owner is never locked out.
  expect((await passwordLogin(request, owner)).status).toBe(200);

  // The member signs in with single sign-on, and that session refreshes.
  await tenant.next(eve);
  const signedIn = await ssoSignIn(request, origin, identifier);
  expect(signedIn.token?.status, JSON.stringify(signedIn.token?.body)).toBe(200);
  const ssoRefresh = await request.post("/identity/connect/token", {
    form: { grant_type: "refresh_token", refresh_token: signedIn.token!.body.refresh_token, client_id: "web" },
  });
  expect(ssoRefresh.status(), await ssoRefresh.text()).toBe(200);

  // An API key still signs in without single sign-on, until an admin replaces
  // the covered members' keys; the owner's own key isn't touched.
  const keyLogin = async (clientId: string, secret: string) =>
    request.post("/identity/connect/token", {
      form: {
        grant_type: "client_credentials",
        client_id: clientId,
        client_secret: secret,
        scope: "api",
        deviceType: "8",
        deviceIdentifier: randomUUID(),
        deviceName: "cli-test",
      },
    });
  expect((await keyLogin(`user.${member.userId}`, apiKey.body.apiKey)).status()).toBe(200);
  const ownerKey = await api.call(owner, "POST", "/api/accounts/api-key", { masterPasswordHash: owner.password });
  const replaced = await api.call(owner, "POST", `/api/keykeeper/organizations/${orgId}/sso/rotate-api-keys`);
  expect(replaced.status, JSON.stringify(replaced.body)).toBe(200);
  expect(replaced.body.apiKeysReplaced).toBe(1);
  expect((await keyLogin(`user.${member.userId}`, apiKey.body.apiKey)).status()).toBe(400);
  expect((await keyLogin(`user.${owner.userId}`, ownerKey.body.apiKey)).status()).toBe(200);
  // Members can't.
  expect((await api.call(member, "POST", `/api/keykeeper/organizations/${orgId}/sso/rotate-api-keys`)).status).toBe(404);

  // Its prerequisites can't be turned off under it.
  const singleOff = await setPolicy(api, owner, orgId, 3, false);
  expect(message(singleOff.body)).toMatch(/Turn off Require single sign-on before/);
  const ssoOff = await api.call(
    owner,
    "PUT",
    `/api/keykeeper/organizations/${orgId}/sso`,
    withMasterPassword(owner, settings(tenant, identifier, false, false)),
  );
  expect(message(ssoOff.body)).toMatch(/Turn off the Require single sign-on policy first/);

  // Off again: passwords work. Turning single sign-on off ends the sessions
  // it started.
  expect((await setPolicy(api, owner, orgId, 4, false)).status).toBe(200);
  expect((await passwordLogin(request, member)).status).toBe(200);
  const view = await api.call(owner, "GET", `/api/keykeeper/organizations/${orgId}/sso`);
  expect(view.body).toMatchObject({ requireSso: false, singleOrg: true });
  expect(
    (
      await api.call(
        owner,
        "PUT",
        `/api/keykeeper/organizations/${orgId}/sso`,
        withMasterPassword(owner, settings(tenant, identifier, false, false)),
      )
    ).status,
  ).toBe(200);
  const afterOff = await request.post("/identity/connect/token", {
    form: { grant_type: "refresh_token", refresh_token: signedIn.token!.body.refresh_token, client_id: "web" },
  });
  expect(afterOff.status()).toBe(400);
});

test("Require single sign-on with members not linked yet: their password and two-step login get a linking session, which only links", async ({
  request,
}) => {
  const api = new Api(request);
  const sso = await ssoOrg(api, "unlinked");
  const { owner, orgId, tenant, identifier, domain } = sso;
  const base = `/api/keykeeper/organizations/${orgId}/sso`;
  const gus = await api.account("unlinked-gus", `gus-${randomUUID().slice(0, 8)}@${domain}`);
  const gusMember = await api.addMember(owner, orgId, gus, "user");
  const hal = await api.account("unlinked-hal", `hal-${randomUUID().slice(0, 8)}@${domain}`);
  await api.addMember(owner, orgId, hal, "user");
  const halKey = await turnOnAuthenticator(api, hal);
  const gusPerson = await tenant.person(gus.email, undefined, "Gus Grant");
  const halPerson = await tenant.person(hal.email);

  // Before it's on, the page lists who isn't linked yet (never the owner).
  const before = await api.call(owner, "GET", base);
  expect(before.body.unlinked.map((u: { email: string }) => u.email).sort()).toEqual([gus.email, hal.email].sort());
  expect((await setPolicy(api, owner, orgId, 3, true)).status).toBe(200);
  expect((await setPolicy(api, owner, orgId, 4, true)).status).toBe(200);

  // Gus's password gets a linking session, not a login.
  const sent = await passwordLogin(request, gus);
  expect(sent.status).toBe(400);
  expect(sent.body.SsoOrganizationIdentifier).toBe(identifier);
  const linking = sent.body.KeykeeperSsoLinkSession as string;
  expect(typeof linking).toBe("string");
  expect(sent.body.access_token).toBeUndefined();
  // It opens nothing but linking.
  for (const path of ["/api/sync", "/api/accounts/profile", `/api/organizations/${orgId}/users`]) {
    expect((await api.call({ token: linking }, "GET", path)).status, path).toBe(401);
  }
  // A ticket from it works only for this organization's single sign-on.
  const other = await ssoOrg(api, "unlinked-other");
  await other.tenant.next(await other.tenant.person(gus.email));
  const wrongOrg = await linkFromSession(request, origin, { token: linking }, other.identifier);
  expect(wrongOrg.status).toBe(400);
  // With it, Gus links his Microsoft account, seeing which one first.
  await tenant.next(gusPerson);
  const linked = await linkFromSession(request, origin, { token: linking }, identifier);
  expect(linked.status, JSON.stringify(linked.body)).toBe(200);
  expect(linked.pending?.body).toMatchObject({ microsoftName: "Gus Grant", microsoftEmail: gus.email, accountEmail: gus.email });
  expect(linked.body.identifier).toBe(identifier);
  // The linking session ended with the link.
  expect((await api.call({ token: linking }, "POST", "/api/accounts/sso/user-identifier", {})).status).toBe(401);
  // Now single sign-on signs him in, and his password sends him there.
  await tenant.next(gusPerson);
  const signedIn = await ssoSignIn(request, origin, identifier);
  expect(signedIn.token?.status, JSON.stringify(signedIn.token?.body)).toBe(200);
  const again = await passwordLogin(request, gus);
  expect(again.body.SsoOrganizationIdentifier).toBe(identifier);
  expect(again.body.KeykeeperSsoLinkSession).toBeUndefined();

  // Hal has two-step login: his password alone gets the two-step prompt,
  // and only with his code a linking session.
  const prompted = await passwordLogin(request, hal);
  expect(prompted.status).toBe(400);
  expect(prompted.body.TwoFactorProviders2).toBeTruthy();
  expect(prompted.body.KeykeeperSsoLinkSession).toBeUndefined();
  const withCode = await passwordLogin(request, hal, {
    // The next 30 seconds' code: the current one turned the authenticator on.
    twoFactorToken: totp(halKey, Date.now() + 30_000),
    twoFactorProvider: "0",
    twoFactorRemember: "0",
  });
  expect(withCode.body.KeykeeperSsoLinkSession, JSON.stringify(withCode.body)).toBeTruthy();
  await tenant.next(halPerson);
  expect((await linkFromSession(request, origin, { token: withCode.body.KeykeeperSsoLinkSession }, identifier)).status).toBe(200);
  expect((await api.call(owner, "GET", base)).body.unlinked).toEqual([]);

  // Unlinked while it's on, Gus isn't locked out: his next password sign-in
  // links again.
  expect((await api.call(owner, "DELETE", `${base}/links/${gus.userId}`)).status).toBe(200);
  const relink = await passwordLogin(request, gus);
  expect(relink.body.KeykeeperSsoLinkSession).toBeTruthy();
  await tenant.next(gusPerson);
  expect((await linkFromSession(request, origin, { token: relink.body.KeykeeperSsoLinkSession }, identifier)).status).toBe(200);

  // The tenant can't change under it: that would unlink everyone at once.
  const otherTenant = await new Tenant().register();
  const moved = await api.call(owner, "PUT", base, withMasterPassword(owner, settings(otherTenant, identifier, true, true)));
  expect(moved.status).toBe(400);
  expect(message(moved.body)).toMatch(/Turn off the Require single sign-on policy before changing the tenant/);

  // Removed from the organization, Gus's link goes, and the sessions it
  // started stop refreshing.
  await tenant.next(gusPerson);
  const lastSignIn = await ssoSignIn(request, origin, identifier);
  expect(lastSignIn.token?.status).toBe(200);
  expect((await api.call(owner, "DELETE", `/api/organizations/${orgId}/users/${gusMember}`)).status).toBe(200);
  const links = (await api.call(owner, "GET", base)).body.links as { email: string }[];
  expect(links.map((l) => l.email)).toEqual([hal.email]);
  const refreshed = await request.post("/identity/connect/token", {
    form: { grant_type: "refresh_token", refresh_token: lastSignIn.token!.body.refresh_token, client_id: "web" },
  });
  expect(refreshed.status()).toBe(400);
});

test("someone invited without an account signs in with single sign-on, then sets a master password and joins", async ({
  request,
}) => {
  const api = new Api(request);
  const { owner, orgId, tenant, identifier, domain } = await ssoOrg(api, "invited");
  const email = `fay-${randomUUID().slice(0, 8)}@${domain}`;
  const invited = await api.call(owner, "POST", `/api/organizations/${orgId}/users/invite`, {
    emails: [email],
    type: 2,
    collections: [],
    groups: [],
    permissions: {},
  });
  expect(invited.status, JSON.stringify(invited.body)).toBe(200);

  await tenant.next(await tenant.person(email));
  const signedIn = await ssoSignIn(request, origin, identifier);
  expect(signedIn.token?.status, JSON.stringify(signedIn.token?.body)).toBe(200);
  // No master password yet: the web vault asks for one (upstream's first single sign-on).
  expect(signedIn.token!.body.UserDecryptionOptions.HasMasterPassword).toBe(false);
  const token = signedIn.token!.body.access_token;

  // The identifier names the organization, and setting the password joins it.
  const status = await api.call({ token }, "GET", `/api/organizations/${identifier}/auto-enroll-status`);
  expect(status.body.id).toBe(orgId);
  const setPassword = (masterPasswordHint: string | null) =>
    api.call({ token }, "POST", "/api/accounts/set-password", {
      masterPasswordHash: Buffer.from(`hash-${email}`).toString("base64"),
      key: encString(`user-key-${email}`),
      masterPasswordHint,
      orgIdentifier: identifier,
      keys: { publicKey: publicKey(email), encryptedPrivateKey: encString(`private-key-${email}`) },
      ...standInKemKeys(),
      kdf: 0,
      kdfIterations: 600000,
    });
  // There's no master password hint (DESIGN.md, D64): one sent with it is
  // refused, and nothing is set or joined; the same without one goes through.
  const hinted = await setPassword("the blue door");
  expect(hinted.status, JSON.stringify(hinted.body)).toBe(400);
  expect(message(hinted.body)).toBe("PassBundle doesn't keep a master password hint. Remove it and try again.");
  expect((await api.members(owner, orgId)).find((m) => m.email === email)!.status).toBeLessThan(1);
  const set = await setPassword(null);
  expect(set.status, JSON.stringify(set.body)).toBe(200);
  const member = (await api.members(owner, orgId)).find((m) => m.email === email)!;
  expect(member.status).toBeGreaterThanOrEqual(1);
  expect(member.status).toBeLessThanOrEqual(CONFIRMED);
});

// Upstream's edcbb6a2 (December 9, 2026), and ours with it: sign-up never
// sets a master password on an account single sign-on linked before it had
// one (DESIGN.md, "Keeping up with upstream"). This server sends no email,
// so the sign-up form's first step answers anyone with its token.
test("sign-up can't set a master password on an invitation single sign-on linked, and a plain invitation still signs up", async ({
  request,
}) => {
  const api = new Api(request);
  const { owner, orgId, tenant, identifier, domain } = await ssoOrg(api, "signup");
  const invite = async (email: string) => {
    const invited = await api.call(owner, "POST", `/api/organizations/${orgId}/users/invite`, {
      emails: [email],
      type: 2,
      collections: [],
      groups: [],
      permissions: {},
    });
    expect(invited.status, JSON.stringify(invited.body)).toBe(200);
  };
  // Sign-up as someone else would try it: the form's two steps, with a
  // master password and keys of their own.
  const signUp = async (email: string) => {
    const verify = await request.post("/identity/accounts/register/send-verification-email", {
      data: { email, name: "Someone else", receiveMarketingEmails: false },
      headers: { Accept: "application/json" },
    });
    expect(verify.status(), await verify.text()).toBe(200);
    const finish = await request.post("/identity/accounts/register/finish", {
      data: {
        email,
        emailVerificationToken: await verify.json(),
        masterPasswordHash: Buffer.from(`someone-else-${email}`).toString("base64"),
        masterPasswordHint: null,
        userSymmetricKey: encString(`someone-else-user-key-${email}`),
        userAsymmetricKeys: {
          publicKey: publicKey(`someone-else-${email}`),
          encryptedPrivateKey: encString(`someone-else-private-key-${email}`),
        },
        ...standInKemKeys(),
        kdf: 0,
        kdfIterations: 600000,
      },
    });
    const text = await finish.text();
    return { status: finish.status(), body: text ? JSON.parse(text) : null };
  };

  // Invited, then signed in with single sign-on once, which linked the
  // invitation, and left before setting a master password.
  const email = `gus-${randomUUID().slice(0, 8)}@${domain}`;
  await invite(email);
  const person = await tenant.person(email);
  await tenant.next(person);
  const first = await ssoSignIn(request, origin, identifier);
  expect(first.token?.status, JSON.stringify(first.token?.body)).toBe(200);
  expect(first.token!.body.UserDecryptionOptions.HasMasterPassword).toBe(false);

  // Sign-up with that email is refused, as for an account with a master password.
  const refused = await signUp(email);
  expect(refused.status, JSON.stringify(refused.body)).toBe(400);
  expect(message(refused.body)).toMatch(/Registration not allowed or user already exists/);
  // Nor can the password it asked for sign in.
  const theirs = await request.post("/identity/connect/token", {
    form: {
      grant_type: "password",
      username: email,
      password: Buffer.from(`someone-else-${email}`).toString("base64"),
      scope: "api offline_access",
      client_id: "web",
      deviceType: "10",
      deviceIdentifier: randomUUID(),
      deviceName: "api-test",
    },
  });
  expect(theirs.status()).toBe(400);

  // It changed nothing: the person's next single sign-on still asks for a
  // master password, which they set, and so join.
  await tenant.next(person);
  const again = await ssoSignIn(request, origin, identifier);
  expect(again.token?.status, JSON.stringify(again.token?.body)).toBe(200);
  expect(again.token!.body.UserDecryptionOptions.HasMasterPassword).toBe(false);
  const set = await api.call({ token: again.token!.body.access_token }, "POST", "/api/accounts/set-password", {
    masterPasswordHash: Buffer.from(`hash-${email}`).toString("base64"),
    key: encString(`user-key-${email}`),
    masterPasswordHint: null,
    orgIdentifier: identifier,
    keys: { publicKey: publicKey(email), encryptedPrivateKey: encString(`private-key-${email}`) },
    ...standInKemKeys(),
    kdf: 0,
    kdfIterations: 600000,
  });
  expect(set.status, JSON.stringify(set.body)).toBe(200);
  const joined = (await api.members(owner, orgId)).find((m) => m.email === email)!;
  expect(joined.status).toBeGreaterThanOrEqual(1);

  // An invitation single sign-on never linked still signs up, and joins.
  const plain = `hal-${randomUUID().slice(0, 8)}@${domain}`;
  await invite(plain);
  const account = await api.account("signup-plain", plain);
  expect(account.userId).toBeTruthy();
  const plainMember = (await api.members(owner, orgId)).find((m) => m.email === plain)!;
  expect(plainMember.status).toBeGreaterThanOrEqual(1);
});
