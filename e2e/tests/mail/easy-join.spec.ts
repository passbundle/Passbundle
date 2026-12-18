// Joining without typing or clicking (DESIGN.md, "Joining without typing or
// clicking (D60)"), on the server that sends email. An invitation carries the
// person's name; its link stays upstream's, and the sign-up page asks the
// server with the link's own token whom it's for. The account made from the
// invitation's token joins with only a master password, its address fixed.
// On a computer the install command set up, someone without an invitation
// proves a work address with an emailed code, and the server says nothing
// about the address before the code comes back.
import { randomUUID } from "node:crypto";

import { type APIRequestContext, expect, test } from "@playwright/test";

import { type Account, Api, encString, publicKey, withMasterPassword } from "../api/support";

import { inviteParams, waitForMessage } from "./mailbox";

const INVITED = 0;
const ACCEPTED = 1;
const USER = 2;
const ADMIN = 1;

const b64 = (s: string) => Buffer.from(s).toString("base64");

/** Makes an account with upstream's registration, from whatever token proves the address. */
async function register(
  request: APIRequestContext,
  email: string,
  proof: Record<string, string>,
  keykeeperName?: string,
) {
  const response = await request.post("/identity/accounts/register/finish", {
    data: {
      email,
      ...proof,
      ...(keykeeperName === undefined ? {} : { keykeeperName }),
      masterPasswordHash: b64(`hash-${email}`),
      masterPasswordHint: null,
      userSymmetricKey: encString(`user-key-${email}`),
      userAsymmetricKeys: {
        publicKey: publicKey(email),
        encryptedPrivateKey: encString(`private-key-${email}`),
      },
      kdf: 0,
      kdfIterations: 600000,
    },
  });
  return { status: response.status(), text: await response.text() };
}

/** Signs in to an account `register` made, and reads its profile. */
async function signedIn(api: Api, email: string): Promise<Account & { name: string; verified: boolean }> {
  const password = b64(`hash-${email}`);
  const token = await api.logIn(email, password);
  const profile = await api.call({ token }, "GET", "/api/accounts/profile");
  expect(profile.status).toBe(200);
  return {
    email,
    password,
    token,
    userId: profile.body.id,
    name: profile.body.name,
    verified: profile.body.emailVerified,
  };
}

/** Invites addresses, with names, as the admin console's Invite does. */
async function invite(
  api: Api,
  owner: Account,
  orgId: string,
  people: Record<string, string | null>,
  type = USER,
) {
  const names = Object.fromEntries(Object.entries(people).filter(([, n]) => n != null));
  return api.call(owner, "POST", `/api/organizations/${orgId}/users/invite`, {
    emails: Object.keys(people),
    type,
    collections: [],
    groups: [],
    permissions: {},
    keykeeperNames: names,
  });
}

const who = (api: Api, organizationUserId: string, token: string) =>
  api.call(null, "POST", "/api/keykeeper/invitations/who", { organizationUserId, token });

test("an invitation's link stays upstream's, and its own token says whom it's for, with the name", async ({
  request,
}) => {
  const api = new Api(request);
  const owner = await api.account("easy-owner");
  const orgName = `Easy Names ${randomUUID().slice(0, 6)}`;
  const orgId = await api.organization(owner, orgName);
  const alice = `alice-${randomUUID().slice(0, 8)}@easy.example.test`;
  const bob = `bob-${randomUUID().slice(0, 8)}@easy.example.test`;

  // A name that isn't one an account may have is refused before anyone is invited.
  const tooLong = await invite(api, owner, orgId, { [alice]: "A".repeat(51) });
  expect(tooLong.status).toBe(400);
  expect((await api.members(owner, orgId)).map((m) => m.email)).not.toContain(alice);

  const invited = await invite(api, owner, orgId, { [alice]: "Alice Kim", [bob]: null });
  expect(invited.status, JSON.stringify(invited.body)).toBe(200);

  const aliceLink = inviteParams(await waitForMessage(alice, new RegExp(`Join ${orgName}`)));
  // Nothing new in the link: upstream's parameters only.
  expect([...aliceLink.keys()].sort()).toEqual(
    [
      "email",
      "initOrganization",
      "orgUserHasExistingUser",
      "organizationId",
      "organizationName",
      "organizationUserId",
      "token",
    ].sort(),
  );
  const asked = await who(api, aliceLink.get("organizationUserId")!, aliceLink.get("token")!);
  expect(asked.status, JSON.stringify(asked.body)).toBe(200);
  expect(asked.body).toEqual({ email: alice, name: "Alice Kim" });

  // Without a name, none: the person types theirs.
  const bobLink = inviteParams(await waitForMessage(bob, new RegExp(`Join ${orgName}`)));
  expect((await who(api, bobLink.get("organizationUserId")!, bobLink.get("token")!)).body).toEqual({
    email: bob,
    name: null,
  });

  // Nothing else gets an answer: another invitation's id with this token, a
  // made-up token, and no token at all get the same refusal.
  const refusal = "This invitation isn't valid anymore. Ask whoever sent it for a new one.";
  for (const [memberId, token] of [
    [bobLink.get("organizationUserId")!, aliceLink.get("token")!],
    [aliceLink.get("organizationUserId")!, "not.a.token"],
    [aliceLink.get("organizationUserId")!, ""],
  ]) {
    const refused = await who(api, memberId, token);
    expect(refused.status, JSON.stringify(refused.body)).toBe(400);
    expect(refused.body.message).toBe(refusal);
  }

  // An invitation taken back says nothing more.
  const cancelled = await api.call(
    owner,
    "DELETE",
    `/api/organizations/${orgId}/users/${bobLink.get("organizationUserId")}`,
  );
  expect(cancelled.status, JSON.stringify(cancelled.body)).toBe(200);
  expect((await who(api, bobLink.get("organizationUserId")!, bobLink.get("token")!)).status).toBe(400);
});

test("the invitation's sign-up joins with only a master password and no question, and its address can't be changed", async ({
  request,
}) => {
  const api = new Api(request);
  const owner = await api.account("easy-join-owner");
  const orgName = `Easy Join ${randomUUID().slice(0, 6)}`;
  const orgId = await api.organization(owner, orgName);
  const alice = `alice-${randomUUID().slice(0, 8)}@easy.example.test`;
  const carol = `carol-${randomUUID().slice(0, 8)}@easy.example.test`;
  expect((await invite(api, owner, orgId, { [alice]: "Alice Kim", [carol]: "Carol Diaz" })).status).toBe(200);
  const link = inviteParams(await waitForMessage(alice, new RegExp(`Join ${orgName}`)));
  const memberId = link.get("organizationUserId")!;
  const fromInvitation = { organizationUserId: memberId, orgInviteToken: link.get("token")! };

  // The address can't be changed: the same token for another email is
  // refused, and nothing is made.
  const other = `mallory-${randomUUID().slice(0, 8)}@easy.example.test`;
  const changed = await register(request, other, fromInvitation);
  expect(changed.status, changed.text).toBe(400);
  const prelogin = await api.call(null, "POST", "/identity/accounts/prelogin", { email: other });
  expect(prelogin.status).toBe(200);
  expect(
    (await request.post("/identity/connect/token", {
      form: {
        grant_type: "password",
        username: other,
        password: b64(`hash-${other}`),
        scope: "api offline_access",
        client_id: "web",
        deviceType: "10",
        deviceIdentifier: randomUUID(),
        deviceName: "api-test",
      },
    })).status(),
  ).toBe(400);

  // The sign-up the link opens: only a master password, and the name the
  // person kept (here they changed it).
  const made = await register(request, alice, fromInvitation, " Alice K. ");
  expect(made.status, made.text).toBe(200);
  const account = await signedIn(api, alice);
  expect(account.name).toBe("Alice K.");
  // The invitation's link proved the address.
  expect(account.verified).toBe(true);
  // Accepting needs nothing else (the web vault does it as it signs in), and
  // nobody asks: the invitation is waiting for them only.
  const accepted = await api.call(account, "POST", `/api/organizations/${orgId}/users/${memberId}/accept`, {
    token: link.get("token"),
  });
  expect(accepted.status, JSON.stringify(accepted.body)).toBe(200);
  expect((await api.members(owner, orgId)).find((m) => m.email === alice)?.status).toBe(ACCEPTED);
  // Once accepted, the token says nothing more.
  expect((await who(api, memberId, link.get("token")!)).status).toBe(400);

  // Without a name sent, the invitation's stays.
  const carolLink = inviteParams(await waitForMessage(carol, new RegExp(`Join ${orgName}`)));
  const carolMade = await register(request, carol, {
    organizationUserId: carolLink.get("organizationUserId")!,
    orgInviteToken: carolLink.get("token")!,
  });
  expect(carolMade.status, carolMade.text).toBe(200);
  expect((await signedIn(api, carol)).name).toBe("Carol Diaz");
});

test("an invitation never renames an account someone made", async ({ request }) => {
  const api = new Api(request);
  const owner = await api.account("easy-rename-owner");
  const orgName = `Easy Rename ${randomUUID().slice(0, 6)}`;
  const orgId = await api.organization(owner, orgName);
  const dana = await api.account("Dana");
  expect((await invite(api, owner, orgId, { [dana.email]: "Someone Else" })).status).toBe(200);
  const profile = await api.call(dana, "GET", "/api/accounts/profile");
  expect(profile.body.name).toBe("Dana");
});

/** An MSP's client with an install command limited to a domain of its own. */
async function command(api: Api, prefix: string, withDomains = true) {
  const admin = await api.account(`${prefix}-msp`);
  const mspId = await api.msp(admin, `${prefix} IT ${randomUUID().slice(0, 6)}`);
  const orgName = `${prefix} Co ${randomUUID().slice(0, 6)}`;
  const orgId = await api.client(admin, mspId, orgName, "business");
  const install = await api.call(admin, "GET", `/api/keykeeper/msp/${mspId}/clients/${orgId}/enrollment`);
  expect(install.status, JSON.stringify(install.body)).toBe(200);
  const domain = `${prefix.toLowerCase()}-${randomUUID().slice(0, 6)}.example.test`;
  if (withDomains) {
    const set = await api.call(
      admin,
      "PUT",
      `/api/keykeeper/msp/${mspId}/clients/${orgId}/enrollment/domains`,
      { domains: [domain] },
    );
    expect(set.status, JSON.stringify(set.body)).toBe(200);
  }
  return { admin, mspId, orgId, orgName, domain, token: install.body.token as string };
}

/** Asks for a code by email, and reads it from the mail catcher. */
async function code(api: Api, token: string, email: string, orgName: string) {
  const sent = await api.call(null, "POST", "/api/keykeeper/enrollment/address/code", { token, email });
  expect(sent.status, JSON.stringify(sent.body)).toBe(200);
  const message = await waitForMessage(email, new RegExp(`Your code to set up PassBundle for ${orgName}`));
  const digits = /\b(\d{6})\b/.exec(message.text)?.[1];
  expect(digits, message.text).toBeTruthy();
  return { challenge: sent.body.challenge as string, code: digits!, body: sent.body };
}

const verify = (api: Api, token: string, email: string, challenge: string, code: string) =>
  api.call(null, "POST", "/api/keykeeper/enrollment/address/verify", { token, email, challenge, code });

test("the install command's code proves a work address before the server says anything about it", async ({
  request,
}) => {
  const api = new Api(request);
  const c = await command(api, "Coded");

  // What a computer with the command may offer: the same for anyone, with a
  // session or without (the token is what counts).
  const someone = await api.account("coded-someone");
  for (const as of [null, someone, c.admin]) {
    const start = await api.call(as, "POST", "/api/keykeeper/enrollment/address", { token: c.token });
    expect(start.status, JSON.stringify(start.body)).toBe(200);
    expect(start.body).toEqual({ organizationName: c.orgName, domains: [c.domain], codes: true });
  }
  const wrongToken = await api.call(null, "POST", "/api/keykeeper/enrollment/address", { token: "x".repeat(43) });
  expect(wrongToken.status).toBe(404);

  // Only an address at the command's domains, exactly.
  for (const outside of [`alice@other-${randomUUID().slice(0, 6)}.example.test`, `alice@mail.${c.domain}`]) {
    const refused = await api.call(null, "POST", "/api/keykeeper/enrollment/address/code", {
      token: c.token,
      email: outside,
    });
    expect(refused.status, JSON.stringify(refused.body)).toBe(400);
    expect(refused.body.message).toContain(`install command is for ${c.domain} addresses`);
  }

  // An invited address, one with an account, and one with neither get the
  // same answer to asking for a code: only a challenge.
  const invitedEmail = `ivy-${randomUUID().slice(0, 8)}@${c.domain}`;
  const invited = await api.call(c.admin, "POST", `/api/organizations/${c.orgId}/users/invite`, {
    emails: [invitedEmail],
    type: USER,
    collections: [],
    groups: [],
    permissions: {},
    keykeeperNames: { [invitedEmail]: "Ivy Lane" },
  });
  expect(invited.status, JSON.stringify(invited.body)).toBe(200);
  const existing = await api.account("coded-existing", `eve-${randomUUID().slice(0, 8)}@${c.domain}`);
  const fresh = `fay-${randomUUID().slice(0, 8)}@${c.domain}`;
  const codes = {
    invited: await code(api, c.token, invitedEmail, c.orgName),
    existing: await code(api, c.token, existing.email, c.orgName),
    fresh: await code(api, c.token, fresh, c.orgName),
  };
  for (const sent of Object.values(codes)) {
    expect(Object.keys(sent.body)).toEqual(["challenge"]);
  }

  // A wrong code, another address's challenge, or another command's token says nothing.
  const wrong = `${(Number(codes.fresh.code) + 1) % 1_000_000}`.padStart(6, "0");
  const refusals = [
    await verify(api, c.token, fresh, codes.fresh.challenge, wrong),
    await verify(api, c.token, fresh, codes.invited.challenge, codes.invited.code),
    await verify(api, c.token, invitedEmail, codes.fresh.challenge, codes.fresh.code),
  ];
  for (const refused of refusals) {
    expect(refused.status, JSON.stringify(refused.body)).toBe(400);
    expect(refused.body.message).toContain("That code isn't right");
    expect(JSON.stringify(refused.body)).not.toContain("invited");
  }
  const other = await command(api, "Other");
  expect((await verify(api, other.token, fresh, codes.fresh.challenge, codes.fresh.code)).status).toBe(400);

  // With the right code, what the server knows.
  const invitedAnswer = await verify(api, c.token, invitedEmail, codes.invited.challenge, codes.invited.code);
  expect(invitedAnswer.status, JSON.stringify(invitedAnswer.body)).toBe(200);
  expect(invitedAnswer.body).toMatchObject({
    organizationId: c.orgId,
    organizationName: c.orgName,
    account: false,
    invited: true,
    emailedInvitation: false,
    name: "Ivy Lane",
  });
  expect(typeof invitedAnswer.body.signUp).toBe("string");

  const existingAnswer = await verify(api, c.token, existing.email, codes.existing.challenge, codes.existing.code);
  expect(existingAnswer.body).toMatchObject({ account: true, invited: false, signUp: null, name: null });

  const freshAnswer = await verify(api, c.token, fresh, codes.fresh.challenge, codes.fresh.code);
  expect(freshAnswer.body).toMatchObject({ account: false, invited: false, name: null, newAccounts: null });
  // The answer says what joining means, for the page to say before the master password.
  expect(freshAnswer.body.accountRecovery).toBe(true);
  expect(typeof freshAnswer.body.publicKey).toBe("string");

  // The account made with the token is verified, and joins with the command.
  const made = await register(request, fresh, { emailVerificationToken: freshAnswer.body.signUp }, "Fay Ng");
  expect(made.status, made.text).toBe(200);
  const account = await signedIn(api, fresh);
  expect(account.verified).toBe(true);
  expect(account.name).toBe("Fay Ng");
  const joined = await api.call(account, "POST", "/api/keykeeper/enrollment/join", {
    token: c.token,
    resetPasswordKey: encString(`recovery-key-${fresh}`),
  });
  expect(joined.status, JSON.stringify(joined.body)).toBe(200);
  expect(joined.body.status).toBe(ACCEPTED);

  // The invited address makes its account the same way, with the invitation's
  // name, and joins through the command, taking its invitation.
  const ivyMade = await register(request, invitedEmail, { emailVerificationToken: invitedAnswer.body.signUp });
  expect(ivyMade.status, ivyMade.text).toBe(200);
  const ivy = await signedIn(api, invitedEmail);
  expect(ivy.name).toBe("Ivy Lane");
  const ivyJoined = await api.call(ivy, "POST", "/api/keykeeper/enrollment/join", {
    token: c.token,
    resetPasswordKey: encString(`recovery-key-${invitedEmail}`),
  });
  expect(ivyJoined.status, JSON.stringify(ivyJoined.body)).toBe(200);
  expect((await api.members(c.admin, c.orgId)).find((m) => m.email === invitedEmail)?.status).toBe(ACCEPTED);
});

test("an admin's invitation goes by its email, and a command without domains sends no code", async ({ request }) => {
  const api = new Api(request);
  const c = await command(api, "Roles");
  const adminEmail = `ada-${randomUUID().slice(0, 8)}@${c.domain}`;
  const invited = await api.call(c.admin, "POST", `/api/organizations/${c.orgId}/users/invite`, {
    emails: [adminEmail],
    type: ADMIN,
    collections: [],
    groups: [],
    permissions: {},
  });
  expect(invited.status, JSON.stringify(invited.body)).toBe(200);
  expect((await api.members(c.admin, c.orgId)).find((m) => m.email === adminEmail)?.status).toBe(INVITED);
  const sent = await code(api, c.token, adminEmail, c.orgName);
  const answer = await verify(api, c.token, adminEmail, sent.challenge, sent.code);
  expect(answer.body).toMatchObject({ invited: true, emailedInvitation: true, signUp: null });

  const open = await command(api, "Open", false);
  const start = await api.call(null, "POST", "/api/keykeeper/enrollment/address", { token: open.token });
  expect(start.body.codes).toBe(false);
  const refused = await api.call(null, "POST", "/api/keykeeper/enrollment/address/code", {
    token: open.token,
    email: `someone@${open.domain}`,
  });
  expect(refused.status).toBe(400);
  expect(refused.body.message).toContain("isn't limited to email domains");
});

test("someone the directory adds is invited with the directory's name", async ({ request }) => {
  const api = new Api(request);
  const owner = await api.account("easy-prov-owner");
  const orgName = `Easy Provisioning ${randomUUID().slice(0, 6)}`;
  const orgId = await api.organization(owner, orgName);
  const made = await api.call(
    owner,
    "POST",
    `/api/keykeeper/organizations/${orgId}/provisioning/token`,
    withMasterPassword(owner),
  );
  expect(made.status, JSON.stringify(made.body)).toBe(200);
  const email = `prov-${randomUUID().slice(0, 8)}@easy.example.test`;
  const response = await request.fetch(`/scim/v2/${orgId}/Users`, {
    method: "POST",
    headers: { Authorization: `Bearer ${made.body.newToken}`, "Content-Type": "application/scim+json" },
    data: JSON.stringify({
      schemas: ["urn:ietf:params:scim:schemas:core:2.0:User"],
      externalId: randomUUID(),
      userName: `${randomUUID()}@contoso.onmicrosoft.com`,
      displayName: "Pat Rivera",
      name: { givenName: "Patricia", familyName: "Rivera" },
      active: true,
      emails: [{ primary: true, type: "work", value: email }],
    }),
  });
  expect(response.status(), await response.text()).toBe(201);
  const link = inviteParams(await waitForMessage(email, new RegExp(`Join ${orgName}`)));
  const asked = await who(api, link.get("organizationUserId")!, link.get("token")!);
  expect(asked.body).toEqual({ email, name: "Pat Rivera" });
});
