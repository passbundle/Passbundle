// What an emailed invitation is, and whether the person who takes it has a way
// back into their vault (DESIGN.md, "An invitation from the server's operator"
// and "Nobody signs up without a way back in, or being told"), on a server set
// up as the hosted one is: invite-only, sending email, with the admin page on.
// Found in a walk through a three-person business's first week on the builds of
// December 24, 2026: its owner's invitation read as one to join a company
// called PassBundle, a second email confirmed it, and nothing said she had no
// way back in.
import { randomBytes, randomUUID } from "node:crypto";

import { expect, test } from "@playwright/test";

import { expectRefused } from "../api/matrix";
import { type Account } from "../api/support";
import { InviteOnly, messagesTo, OPERATOR_ID, tokenIn } from "../support/invited";
import { newRecoveryCode } from "../support/recovery-code";

import { waitForMessage } from "./mailbox";

test.describe.configure({ mode: "serial" });

const NOT_WAITING = "This invitation ended or was canceled. Ask whoever sent it for a new one.";
const run = randomUUID().slice(0, 8);
const at = (who: string) => `${who}-${run}@harborprint.test`;

const people = new InviteOnly();
test.beforeAll(async () => {
  test.setTimeout(120_000);
  await people.start();
});
test.afterAll(() => people.end());

const about = (token: string) => people.api.call(null, "POST", "/api/keykeeper/invitations/about", { token });

const wayBack = async (who: { token: string }) => {
  const answer = await people.api.call(who, "GET", "/api/keykeeper/way-back");
  expect(answer.status, JSON.stringify(answer.body)).toBe(200);
  return answer.body;
};

test("the operator's invitation says who it's from, what PassBundle is, what to do, and how long it lasts, and nothing about an organization", async () => {
  const mail = await people.operatorInvites(at("maria"));
  expect(mail.subject).toBe("Your invitation to PassBundle");
  const text = mail.text.replace(/\s+/g, " ");
  expect(text).toContain("The people who run PassBundle, at 127.0.0.1");
  expect(text).toContain("invited you to make an account there.");
  expect(text).toContain("PassBundle is a password manager:");
  expect(text).toMatch(/The link works for 5 days\./);
  for (const part of [mail.subject, text, mail.html]) {
    expect(part).not.toMatch(/organization/i);
    expect(part).not.toContain("Vaultwarden");
  }
  const link = /https?:\/\/\S+/.exec(mail.text)![0];
  expect(link).toContain("/#/accept-invitation?token=");
  expect(mail.html).toContain("/#/accept-invitation?token=");

  // Sent again from the admin page, it's the same.
  const id = await people.userId(at("maria"));
  const before = (await messagesTo(at("maria"))).length;
  const again = await people.operator.post(`/admin/users/${id}/invite/resend`, { data: {} });
  expect(again.status(), await again.text()).toBe(200);
  await expect.poll(async () => (await messagesTo(at("maria"))).length).toBe(before + 1);
  const second = (await messagesTo(at("maria"))).at(-1)!;
  expect(second.subject).toBe("Your invitation to PassBundle");
  expect(second.text).toContain("/#/accept-invitation?token=");
});

test("the server says what an invitation is from the token it signed, to anyone with the link, and nothing of one that isn't waiting", async () => {
  const email = at("nora");
  const token = tokenIn(await people.operatorInvites(email));
  const said = await about(token);
  expect(said.status, JSON.stringify(said.body)).toBe(200);
  expect(said.body).toEqual({
    kind: "server",
    from: "PassBundle",
    email,
    organizationId: OPERATOR_ID,
    memberId: OPERATOR_ID,
    hasAccount: false,
    signInWith: null,
    recoverySteps: true,
    resetBy: null,
    strict: false,
    object: "keykeeperInvitation",
  });

  // Edited by one character, cut short, or made up, it's nothing.
  const [head, payload, signature] = token.split(".");
  const edited = JSON.parse(Buffer.from(payload, "base64url").toString());
  edited.member_id = randomUUID();
  const forged = [head, Buffer.from(JSON.stringify(edited)).toString("base64url"), signature].join(".");
  for (const bad of [forged, token.slice(0, -4), "nothing", ""]) {
    const refused = await about(bad);
    expect(refused.status, bad).toBe(400);
    expect(refused.body.message).toBe(NOT_WAITING);
  }

  // The operator deletes the invitation: the same refusal.
  const id = await people.userId(email);
  expect((await people.operator.post(`/admin/users/${id}/delete`, { data: {} })).status()).toBe(200);
  const canceled = await about(token);
  expect([canceled.status, canceled.body.message]).toEqual([400, NOT_WAITING]);
});

test("the owner signs up with the operator's invitation, with a name and a recovery code, and gets no email about an organization", async () => {
  const email = at("owner");
  const mail = await people.operatorInvites(email);
  const token = tokenIn(mail);
  const code = newRecoveryCode(randomBytes(64));
  const owner = await people.signUp(
    email,
    { token, memberId: OPERATOR_ID },
    {
      keykeeperName: "  Maria Reyes ",
      keykeeperRecoveryCodeProofHash: code.proofHash,
      keykeeperRecoveryCodeWrap: code.wrap,
    },
  );
  const profile = await people.api.call(owner, "GET", "/api/accounts/profile");
  expect(profile.body.name).toBe("Maria Reyes");
  expect(await wayBack(owner)).toMatchObject({ known: true, ways: ["code"], none: false, remind: false });

  // The link says the account is there, and does nothing more: the web vault
  // sends an old link's session to accept with it, which joins nothing.
  expect((await about(token)).body).toMatchObject({ kind: "server", hasAccount: true });
  const joined = await people.api.call(owner, "POST", `/api/organizations/${OPERATOR_ID}/users/${OPERATOR_ID}/accept`, { token });
  expect(joined.status, JSON.stringify(joined.body)).toBe(200);
  expect(await people.api.orgsOf(owner)).toEqual([]);

  await waitForMessage(email, /^Welcome/);
  // Sent before the marker, so an email about an organization would be there by now.
  await people.operatorInvites(at("marker"));
  expect((await messagesTo(email)).map((m) => m.subject).filter((s) => /confirmed|accepted|Join/i.test(s))).toEqual([]);
});

test("a business's invitation says who could reset a forgotten master password, as it would really be", async () => {
  test.setTimeout(120_000);
  const owner = await people.person(at("dana"));
  const [asks, enrolls] = [
    await people.business(owner, "Harbor Copy & Print", false),
    await people.business(owner, "Harbor Print Co"),
  ];
  const cases: [string, string, "user" | "owner", Record<string, unknown>][] = [
    // Nobody's enrolled by joining, so nobody can.
    [asks, "asks-user", "user", { resetBy: null }],
    [enrolls, "enrolls-user", "user", { resetBy: "ownersAndAdmins" }],
    // A second owner has the first.
    [enrolls, "enrolls-owner", "owner", { resetBy: "owners" }],
  ];
  for (const [orgId, who, role, expected] of cases) {
    const link = await people.invites(owner, orgId, at(who), role);
    const said = await about(link.token);
    expect(said.status, JSON.stringify(said.body)).toBe(200);
    expect(said.body, who).toMatchObject({
      kind: "organization",
      from: orgId === asks ? "Harbor Copy & Print" : "Harbor Print Co",
      email: at(who),
      organizationId: orgId,
      memberId: link.memberId,
      hasAccount: false,
      recoverySteps: false,
      strict: false,
      ...expected,
    });
    // Its name as it is, in the plain text too.
    expect(link.mail.text).not.toContain("&amp;");
  }

  // Where the business keeps Strict on, they can't make a recovery code either.
  const strict = await people.api.call(owner, "PUT", `/api/organizations/${asks}/policies/1005`, {
    policy: { enabled: true, data: { strict: "on" } },
  });
  expect(strict.status, JSON.stringify(strict.body)).toBe(200);
  const kept = await people.invites(owner, asks, at("strict-user"), "user");
  expect((await about(kept.token)).body).toMatchObject({ kind: "organization", resetBy: null, strict: true });

  // Canceled by its owner, it isn't waiting.
  const canceled = await people.invites(owner, enrolls, at("canceled"), "user");
  expect((await people.api.call(owner, "DELETE", `/api/organizations/${enrolls}/users/${canceled.memberId}`)).status).toBe(200);
  const refused = await about(canceled.token);
  expect([refused.status, refused.body.message]).toEqual([400, NOT_WAITING]);
});

test("names show where members are listed, and someone without one has none rather than their email twice", async () => {
  test.setTimeout(120_000);
  const owner = await people.person(at("ellis"));
  const orgId = await people.business(owner, "Harbor Signs");
  const [ben, cy] = [at("ben"), at("cy")];
  const forBen = await people.invites(owner, orgId, ben, "user");
  const forCy = await people.invites(owner, orgId, cy, "user");
  const names = async () => {
    const members = (await people.api.members(owner, orgId)) as unknown as { email: string; name: string | null }[];
    return Object.fromEntries(members.map((m) => [m.email, m.name]));
  };
  const accounts = [
    [await people.signUp(ben, forBen, { keykeeperName: "Ben Okafor" }), forBen],
    [await people.signUp(cy, forCy), forCy],
  ] as const;
  // An invitation shows only the address it went to until its person takes it.
  expect(await names()).toEqual({ [owner.email]: null, [ben]: null, [cy]: null });
  for (const [account, invitation] of accounts) {
    await people.accepts(owner, orgId, account, invitation);
  }
  expect(await names()).toEqual({ [owner.email]: null, [ben]: "Ben Okafor", [cy]: null });

  // Longer than a name may be, it's refused, and no account is made.
  const long = at("long");
  const forLong = await people.invites(owner, orgId, long, "user");
  const refused = await people.http.post("/identity/accounts/register/finish", {
    data: { ...people.finishing(long, forLong), keykeeperName: "n".repeat(51) },
  });
  expect(refused.status()).toBe(400);
  expect((await about(forLong.token)).body.hasAccount).toBe(false);
});

test("a business's only owner is told until a second owner is let in, and each person learns only of their own way back", async () => {
  test.setTimeout(180_000);
  const owner = await people.person(at("ana"));
  expect(await wayBack(owner)).toMatchObject({ ways: [], none: true, remind: true, onlyOwnerOf: [] });
  const orgId = await people.business(owner, "Harbor Dental");
  const HARBOR = [{ id: orgId, name: "Harbor Dental" }];
  expect(await wayBack(owner)).toMatchObject({ ways: [], none: true, remind: true, onlyOwnerOf: HARBOR });

  // Joining its account recovery herself changes nothing: nobody else can use it.
  await people.enrolls(owner, orgId);
  expect(await wayBack(owner)).toMatchObject({ ways: [], none: true, remind: true, onlyOwnerOf: HARBOR });

  // An employee, enrolled and let in, can be reset; until then she waits.
  const cy = await people.person(at("cyd"));
  const forCy = await people.invites(owner, orgId, cy.email, "user");
  await people.accepts(owner, orgId, cy, forCy);
  expect(await wayBack(cy)).toMatchObject({ ways: [], waitingFor: "Harbor Dental", none: false, remind: false });
  await people.letsIn(owner, orgId, cy, forCy);
  expect(await wayBack(cy)).toMatchObject({ ways: ["organization"], waitingFor: null, none: false });
  // She's no way back for the owner, whom only another owner can reset.
  expect(await wayBack(owner)).toMatchObject({ none: true, remind: true, onlyOwnerOf: HARBOR });

  // A second owner is one for both, from the moment he's let in.
  const ben = await people.person(at("benny"));
  await people.api.giveAuthenticator(ben);
  const forBen = await people.invites(owner, orgId, ben.email, "owner");
  await people.accepts(owner, orgId, ben, forBen);
  expect(await wayBack(owner)).toMatchObject({ none: true, remind: true });
  await people.letsIn(owner, orgId, ben, forBen);
  for (const who of [owner, ben]) {
    expect(await wayBack(who)).toMatchObject({ ways: ["organization"], none: false, remind: false, onlyOwnerOf: [] });
  }

  // Someone else's organization is never in the answer.
  const stranger = await people.person(at("stranger"));
  expect(JSON.stringify(await wayBack(stranger))).not.toContain("Harbor Dental");
});

test("only the invitation someone signed up with is said to wait for them, until they accept it or it's withdrawn", async () => {
  test.setTimeout(120_000);
  const waits = async (who: { token: string } | null) =>
    people.api.call(who, "GET", "/api/keykeeper/organizations/waiting-to-join");
  const said = async (who: Account) => {
    const answer = await waits(who);
    expect(answer.status, JSON.stringify(answer.body)).toBe(200);
    return answer.body.data;
  };
  const owner = await people.person(at("iris"));
  const orgId = await people.business(owner, "Harbor Bindery", false);

  // Jo made his account from its invitation and never accepted it.
  const link = await people.invites(owner, orgId, at("jo"), "user");
  const jo = await people.signUp(at("jo"), link);
  const bindery = [
    { organizationId: orgId, name: "Harbor Bindery", automatic: false, ownersOnly: false, invited: true },
  ];
  expect(await said(jo)).toEqual(bindery);
  expect(await said(owner)).toEqual([]);
  expectRefused(await waits(null), "signed out");

  // Anyone can invite him, under any name. Nor is someone told of an
  // invitation that came after their account.
  const stranger = await people.person(at("lure"));
  const lure = await people.business(stranger, "Your vault is locked, call 555-0100", false);
  await people.invites(stranger, lure, jo.email, "user");
  expect(await said(jo)).toEqual(bindery);
  const kit = await people.person(at("kit"));
  await people.invites(owner, orgId, kit.email, "user");
  expect(await said(kit)).toEqual([]);

  // Sent again, the email says to sign in, as the first one couldn't.
  const joins = async () => (await messagesTo(jo.email)).filter((mail) => mail.subject === "Join Harbor Bindery");
  const again = await people.api.call(owner, "POST", `/api/organizations/${orgId}/users/${link.memberId}/reinvite`);
  expect(again.status, JSON.stringify(again.body)).toBe(200);
  await expect.poll(async () => (await joins()).length).toBe(2);
  const SIGN_IN = "You already have an account here, so sign in to join.";
  expect((await joins()).map((mail) => mail.text.includes(SIGN_IN))).toEqual([false, true]);
  expect(await said(jo)).toEqual(bindery);

  // Accepted, he waits to be let in instead.
  await people.accepts(owner, orgId, jo, link);
  expect(await said(jo)).toEqual([{ ...bindery[0], invited: false }]);

  // Withdrawn, nothing waits.
  const forLee = await people.invites(owner, orgId, at("lee"), "user");
  const lee = await people.signUp(at("lee"), forLee);
  expect(await said(lee)).toEqual(bindery);
  expect((await people.api.call(owner, "DELETE", `/api/organizations/${orgId}/users/${forLee.memberId}`)).status).toBe(200);
  expect(await said(lee)).toEqual([]);
});

test("someone who chose Strict chose no way back, so nothing reminds them", async () => {
  const strict = await people.person(at("strict-self"), { keykeeperStrict: true });
  expect(await wayBack(strict)).toMatchObject({ known: true, ways: [], strict: true, none: false, remind: false });
});

test("No thanks ends the reminder for good, for that person only", async () => {
  test.setTimeout(120_000);
  const [ana, ben] = [await people.person(at("thanks-ana")), await people.person(at("thanks-ben"))];
  for (let twice = 0; twice < 2; twice++) {
    const said = await people.api.call(ana, "POST", "/api/keykeeper/way-back/dismiss");
    expect(said.status, JSON.stringify(said.body)).toBe(200);
  }
  // It's still true that nobody could reset it, for the pages that say so.
  expect(await wayBack(ana)).toMatchObject({ none: true, remind: false });
  const again = { token: await people.api.logIn(ana.email, ana.password) };
  expect(await wayBack(again)).toMatchObject({ none: true, remind: false });
  expect(await wayBack(ben)).toMatchObject({ none: true, remind: true });
});

test("every role reads and dismisses only its own, and nobody signed out reads any", async () => {
  test.setTimeout(240_000);
  const owner = await people.person(at("matrix-owner"));
  const orgId = await people.business(owner, "Harbor Matrix");
  const callers: Record<string, Account> = { owner };
  for (const role of ["admin", "manager", "user"] as const) {
    const who = await people.person(at(`matrix-${role}`));
    if (role === "admin") {
      await people.api.giveAuthenticator(who);
    }
    const link = await people.invites(owner, orgId, who.email, role);
    await people.accepts(owner, orgId, who, link);
    await people.letsIn(owner, orgId, who, link);
    callers[role] = who;
  }
  // Another organization's owner, and someone in none.
  callers.elsewhere = await people.person(at("matrix-elsewhere"));
  await people.business(callers.elsewhere, "Elsewhere Matrix");
  callers.nobody = await people.person(at("matrix-nobody"));

  const expected: Record<string, Record<string, unknown>> = {
    owner: { ways: [], none: true, onlyOwnerOf: [{ id: orgId, name: "Harbor Matrix" }] },
    admin: { ways: ["organization"], none: false, onlyOwnerOf: [] },
    manager: { ways: ["organization"], none: false, onlyOwnerOf: [] },
    user: { ways: ["organization"], none: false, onlyOwnerOf: [] },
    elsewhere: { ways: [], none: true, onlyOwnerOf: [{ name: "Elsewhere Matrix" }] },
    nobody: { ways: [], none: true, onlyOwnerOf: [] },
  };
  for (const [role, account] of Object.entries(callers)) {
    expect(await wayBack(account), role).toMatchObject(expected[role]);
  }
  expectRefused(await people.api.call(null, "GET", "/api/keykeeper/way-back"), "signed out, reading");
  expectRefused(await people.api.call(null, "POST", "/api/keykeeper/way-back/dismiss"), "signed out, dismissing");

  // One of them dismissing changes nobody else's.
  expect((await people.api.call(callers.nobody, "POST", "/api/keykeeper/way-back/dismiss")).status).toBe(200);
  expect(await wayBack(callers.nobody)).toMatchObject({ remind: false });
  for (const role of ["owner", "elsewhere"]) {
    expect(await wayBack(callers[role]), role).toMatchObject({ remind: true });
  }
});
