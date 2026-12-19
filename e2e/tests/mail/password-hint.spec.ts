// There's no master password hint (DESIGN.md, "No master password hint
// (D64)"): on a server that sends email, asking for one sends nothing, to an
// address with an account or one without, and both get the same answer. What
// each request answers without email is in tests/api/password-hint.spec.ts.
import { randomUUID } from "node:crypto";

import { expect, test } from "@playwright/test";

import { mailHttpPort } from "../../paths.mjs";
import { Api } from "../api/support";

import { type Message, waitForMessage } from "./mailbox";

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
  expect(withAccount.body.message).toBe("This server is not configured to provide password hints.");
  expect(await ask(nobody)).toEqual(withAccount);

  // An email the server does send, asked for after the hints: once it's in,
  // a hint's would be too.
  const after = await api.account("after");
  await waitForMessage(after.email, /./);
  expect((await messagesTo(ana.email)).filter((m) => /hint/i.test(m.subject + m.text))).toEqual([]);
  expect(await messagesTo(nobody)).toEqual([]);
});
