// Someone whose organization recovered their account chooses their own master
// password first (DESIGN.md, "Someone recovered chooses their own"), over the
// API of the server that sends email: what the email says, who may sign in,
// what's held back until they've chosen, and that a second recovery starts it
// again. The server's own tests go through every route and every app.
import { expect, test } from "@playwright/test";

import { type Account, Api, encString } from "../api/support";

import { joinByEmail, waitForMessage } from "./mailbox";

const ASKS = { keykeeperChoosesPassword: "1" };
const CHOOSE_FIRST = "Your organization gave you a new master password. Choose your own before you go on.";

const hashOf = (words: string) => Buffer.from(words).toString("base64");

for (const [who, type] of [["a member", 2], ["an owner another owner recovered", 0]] as const) {
  test(`${who} chooses their own master password before they reach their vault`, async ({ request }) => {
    const api = new Api(request);
    const owner = await api.account("Olivia");
    const orgName = `Chooses Dental ${Date.now()}`;
    const orgId = await api.organization(owner, orgName);
    const policy = await api.call(owner, "PUT", `/api/organizations/${orgId}/policies/8`, {
      policy: { enabled: true, data: { autoEnrollEnabled: true } },
    });
    expect(policy.status, JSON.stringify(policy.body)).toBe(200);
    const mia = await api.account("mia");
    const memberId = await joinByEmail(api, owner, orgId, orgName, mia, { type });

    const recover = async (given: string) => {
      const recovered = await api.call(owner, "PUT", `/api/organizations/${orgId}/users/${memberId}/recover-account`, {
        newMasterPasswordHash: given,
        key: encString(`user-key-under-${given}`),
        resetMasterPassword: true,
        resetTwoFactor: false,
      });
      expect(recovered.status, JSON.stringify(recovered.body)).toBe(200);
    };
    const choose = (as: { token: string }, old: string, own: string) =>
      api.call(as, "POST", "/api/accounts/password", {
        masterPasswordHash: old,
        newMasterPasswordHash: own,
        key: encString(`user-key-under-${own}`),
      });
    const signIn = async (password: string): Promise<Pick<Account, "token">> => {
      const answer = await api.signIn(mia.email, password, ASKS);
      expect(answer.status, JSON.stringify(answer.body)).toBe(200);
      expect(answer.body.ForcePasswordReset).toBe(true);
      return { token: answer.body.access_token };
    };

    const given = hashOf(`given-${mia.email}`);
    await recover(given);

    // The email says who did it, for which organization, that they know it, and
    // what to do.
    const told = await waitForMessage(mia.email, new RegExp(`^${orgName} recovered your .* account$`));
    expect(told.text).toMatch(new RegExp(`Olivia \\(${owner.email}\\) recovered your .* account for ${orgName}`));
    expect(told.text).toContain("Olivia knows this master password, so it's only for getting back in:");
    expect(told.text).toContain("1. Get the new master password from Olivia, in person or on the phone.");
    expect(told.text).toContain("2. Open the web vault in a browser and sign in with it.");
    expect(told.text).toContain("3. Choose your own master password when you're asked.");

    // An app that doesn't ask for a new one isn't let in, and says where to go.
    const older = await api.signIn(mia.email, given);
    expect(older.status).toBe(400);
    expect(older.body.error).toBe("invalid_grant");
    expect(older.body).not.toHaveProperty("access_token");
    expect(older.body.ErrorModel.Message).toMatch(
      /^Your organization gave you a new master password, so choose your own first\. Open https:\/\/\S+ in a browser, sign in with the one you were given, and choose your own there\./,
    );

    // The web vault is, and gets nothing of the vault until they've chosen.
    const session = await signIn(given);
    for (const place of ["/api/ciphers", `/api/organizations/${orgId}`, `/api/organizations/${orgId}/users`]) {
      const held = await api.call(session, "GET", place);
      expect(held.status, place).toBe(423);
      expect(held.body.message).toBe(CHOOSE_FIRST);
    }
    const sync = await api.call(session, "GET", "/api/sync");
    expect(sync.status, JSON.stringify(sync.body)).toBe(200);
    expect(sync.body.profile.forcePasswordReset).toBe(true);
    expect([sync.body.ciphers, sync.body.folders, sync.body.collections, sync.body.sends]).toEqual([[], [], [], []]);

    // Not without the one they were given, and not the same one again.
    const own = hashOf(`own-${mia.email}`);
    const guess = await choose(session, hashOf("a guess"), own);
    expect(guess.status).toBe(400);
    const same = await choose(session, given, given);
    expect(same.status).toBe(400);
    expect(same.body.message).toBe("That's the master password you were given. Choose a different one.");
    expect((await api.call(session, "GET", "/api/ciphers")).status).toBe(423);

    // Their own: every app lets them in, and the one they were given is done.
    const chosen = await choose(session, given, own);
    expect(chosen.status, JSON.stringify(chosen.body)).toBe(200);
    expect((await api.signIn(mia.email, given, ASKS)).status).toBe(400);
    const back = await api.signIn(mia.email, own);
    expect(back.status, JSON.stringify(back.body)).toBe(200);
    expect(back.body.ForcePasswordReset).toBe(false);
    expect((await api.call({ token: back.body.access_token }, "GET", "/api/ciphers")).status).toBe(200);

    // Recovered again: it starts again.
    const again = hashOf(`given-again-${mia.email}`);
    await recover(again);
    expect((await api.signIn(mia.email, again)).status).toBe(400);
    expect((await api.call(await signIn(again), "GET", "/api/ciphers")).status).toBe(423);
  });
}
