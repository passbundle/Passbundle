// There's no master password hint (DESIGN.md, "No master password hint
// (D64)"): on a server that sends email, asking for one sends nothing, to an
// address with an account or one without, and both get the same answer; a
// server whose environment turns hints on does the same, and an invited
// person whose sign-up sent one keeps their invitation to try again without.
// What each request answers without email is in tests/api/password-hint.spec.ts.
import { randomUUID } from "node:crypto";

import { expect, request as apiRequest, test } from "@playwright/test";

import { mailHttpPort } from "../../paths.mjs";
import { Api, encString, publicKey, standInKemKeys } from "../api/support";
import { ClosedServer, closedServer } from "../support/closed-server";

import { inviteParams, type Message, waitForMessage } from "./mailbox";

test.describe.configure({ mode: "serial" });

const messagesTo = async (email: string): Promise<Message[]> =>
  (await fetch(`http://127.0.0.1:${mailHttpPort}/messages?to=${encodeURIComponent(email)}`)).json();

test("asking for a hint emails nobody, and says the same with an account or without", async ({ request }) => {
  const api = new Api(request);
  const ana = await api.account("ana");
  // Her welcome and first sign-in emails are in before the ones she has are counted.
  await waitForMessage(ana.email, /./);
  const nobody = `nobody-${randomUUID().slice(0, 8)}@api.example.test`;

  const ask = async (email: string) => {
    const answer = await request.post("/api/accounts/password-hint", { data: { email } });
    return { status: answer.status(), body: await answer.json() };
  };
  const withAccount = await ask(ana.email);
  expect(withAccount.status).toBe(400);
  expect(withAccount.body.message).toBe("This server doesn't keep master password hints.");
  expect(await ask(nobody)).toEqual(withAccount);

  // An email the server does send, asked for after the hints: once it's in,
  // a hint's would be too.
  const after = await api.account("after");
  await waitForMessage(after.email, /./);
  expect(
    (await messagesTo(ana.email)).filter((m) => /password hint|your hint/i.test(m.subject + m.text)),
  ).toEqual([]);
  expect(await messagesTo(nobody)).toEqual([]);
});

test("a server whose environment turns hints on still takes none, sends none, and keeps the invitation for a try without", async () => {
  test.setTimeout(3 * 60_000);
  const server = new ClosedServer();
  await server.start("open", { mail: true, hints: true });
  const http = await apiRequest.newContext({ baseURL: closedServer, ignoreHTTPSErrors: true });
  try {
    const api = new Api(http);
    const run = randomUUID().slice(0, 8);
    const owner = await api.account("Hint Owner", `hint-owner-${run}@example.test`);
    const orgId = await api.organization(owner, "Owl Co");
    const invitee = `hint-invited-${run}@example.test`;
    const invited = await api.call(owner, "POST", `/api/organizations/${orgId}/users/invite`, {
      emails: [invitee],
      type: 2,
      collections: [],
      groups: [],
      accessSecretsManager: false,
      permissions: {},
    });
    expect(invited.status, JSON.stringify(invited.body)).toBe(200);
    const link = inviteParams(await waitForMessage(invitee, /Join Owl Co/));
    const finish = (hint: Record<string, unknown>) =>
      http.post("/identity/accounts/register/finish", {
        data: {
          email: invitee,
          organizationUserId: link.get("organizationUserId"),
          orgInviteToken: link.get("token"),
          masterPasswordHash: Buffer.from(`hash-${invitee}`).toString("base64"),
          ...hint,
          userSymmetricKey: encString(`user-key-${invitee}`),
          userAsymmetricKeys: { publicKey: publicKey(invitee), encryptedPrivateKey: encString(`private-${invitee}`) },
          ...standInKemKeys(),
          kdf: 0,
          kdfIterations: 600000,
        },
      });
    const refused = await finish({ masterPasswordHint: "the blue door" });
    expect(refused.status(), await refused.text()).toBe(400);
    expect((await refused.json()).message).toBe(
      "PassBundle doesn't keep a master password hint. Remove it and try again.",
    );
    // The same invitation, without a hint.
    const made = await finish({});
    expect(made.status(), await made.text()).toBe(200);

    const ask = async (email: string) => {
      const answer = await http.post("/api/accounts/password-hint", { data: { email } });
      return { status: answer.status(), body: await answer.json() };
    };
    const withAccount = await ask(invitee);
    expect(withAccount.status).toBe(400);
    expect(withAccount.body.message).toBe("This server doesn't keep master password hints.");
    expect(await ask(`nobody-${run}@example.test`)).toEqual(withAccount);
    const after = await api.account("Hint After", `hint-after-${run}@example.test`);
    await waitForMessage(after.email, /./);
    // Only the invitation and its welcome came: nothing about a hint.
    expect(
      (await messagesTo(invitee)).filter((m) => /password hint|your hint/i.test(m.subject + m.text)),
    ).toEqual([]);
  } finally {
    await http.dispose();
    await server.remove();
  }
});
