// The install command's join asks an existing account first, in a window
// from the extension. "Not now" joins nothing and isn't asked again at the
// next unlock, and a token meant for another server never leaves the
// browser; the person is told once which server to sign in to instead. Only
// invited people join with the command (D61, "Only people on the list
// join"): someone nobody invited is told to ask IT, with no window. An
// invitation waits for its person only on a server that sends email, so this
// runs there. The recovery test covers saying yes. See DESIGN.md, "Onboarding
// through the RMM".
import { request as requests, type Page } from "@playwright/test";

import { mailServerPort } from "../paths.mjs";

import { Api } from "./api/support";
import { inviteToJoin, verifyEmail } from "./mail/mailbox";
import {
  answerAndClose,
  createAccount,
  expect,
  extensionAccessToken,
  logInPopup,
  openPopup,
  test,
  userFor,
} from "./support/extension";

const serverUrl = `https://127.0.0.1:${mailServerPort}`;
const INVITED = 0;

test("the install command's join asks an invited account first; Not now joins nothing, someone nobody invited is told to ask IT, and a token for another server goes nowhere and says where to sign in", async ({
  context,
  extensionId,
}, testInfo) => {
  test.setTimeout(150_000);
  const request = await requests.newContext({ baseURL: serverUrl, ignoreHTTPSErrors: true });
  const api = new Api(request);
  const admin = await api.account("prompt-admin");
  const mspId = await api.msp(admin, "Prompt IT");
  const orgId = await api.client(admin, mspId, "Prompt Dental");
  const enrollment = await api.call(
    admin,
    "GET",
    `/api/keykeeper/msp/${mspId}/clients/${orgId}/enrollment`,
  );
  expect(enrollment.status, JSON.stringify(enrollment.body)).toBe(200);
  const token = enrollment.body.token as string;

  const person = userFor("prompt-person", testInfo.repeatEachIndex);
  const web = await createAccount(context, person, serverUrl);
  await web.close();
  const popup = await openPopup(context, extensionId);
  await logInPopup(popup, person, serverUrl);
  const asPerson = {
    email: person.email,
    password: person.password,
    token: await extensionAccessToken(context),
    userId: "",
  };
  await verifyEmail(api, asPerson);

  // The install command hands the extension the token and the server through
  // browser policy; here the test hands them over, then runs the same join.
  const run = (server: string) =>
    context.serviceWorkers()[0].evaluate(
      async ({ enrollmentToken, server }) => {
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        const main = (self as any).bitwardenMain;
        const userId = await new Promise<string>((resolve) => {
          const subscription = main.accountService.activeAccount$.subscribe(
            (account: { id: string } | null) => {
              if (account) {
                resolve(account.id);
                setTimeout(() => subscription.unsubscribe());
              }
            },
          );
        });
        const enrollment = main.keykeeperEnrollment;
        // Let the run the unlock started, with the real (empty) policy, finish first.
        await enrollment.run(userId);
        // What the extension tells the person, kept here to read back.
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        const notices: [string, string][] = ((self as any).joinNotices ??= []);
        enrollment.platform = {
          ...enrollment.platform,
          managedToken: async () => enrollmentToken,
          managedServer: async () => server,
          notify: async (title: string, message: string) => {
            notices.push([title, message]);
          },
        };
        return enrollment.run(userId);
      },
      { enrollmentToken: token, server },
    );
  const prompts = () => context.pages().filter((p) => p.url().includes("keykeeper-join"));

  // A token for another server isn't sent anywhere, and nothing asks, but
  // the person hears why, once, rather than nothing happening.
  const notices = () =>
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    context.serviceWorkers()[0].evaluate(() => (self as any).joinNotices as [string, string][]);
  const elsewhere = "https://vault.elsewhere.example.test";
  expect(await run(elsewhere)).toBe("other-server");
  expect(prompts()).toHaveLength(0);
  const signedInTo = new URL(serverUrl).host;
  // (This server's host is the one the person signed in to.)
  expect(await notices()).toEqual([
    [
      "Sign in to vault.elsewhere.example.test to join your organization",
      `Your IT admin set up this browser for vault.elsewhere.example.test, but you're signed in to ${signedInTo}. To join your organization, sign in to vault.elsewhere.example.test instead.`,
    ],
  ]);
  expect(await run(elsewhere)).toBe("other-server");
  expect(await notices()).toHaveLength(1);

  // Not invited: no window, and the person is told to ask IT, once.
  expect(await run(serverUrl)).toBe("failed");
  expect(prompts()).toHaveLength(0);
  expect((await notices()).at(-1)).toEqual([
    "Couldn't join your organization",
    "Ask your IT team to invite you.",
  ]);

  // Invited, for this server it asks first, and says what the organization's admins
  // will see once Members' own passwords is on (DESIGN.md, "Members' own
  // passwords"); a client added without the default policies has it off.
  const memberHealth = await api.call(
    admin,
    "PUT",
    `/api/keykeeper/organizations/${orgId}/member-health-setting`,
    { enabled: true },
  );
  expect(memberHealth.status, JSON.stringify(memberHealth.body)).toBe(200);
  await inviteToJoin(api, admin, orgId, asPerson);
  const outcome = run(serverUrl);
  let prompt: Page | undefined;
  await expect.poll(() => (prompt = prompts()[0])).toBeTruthy();
  await expect(prompt!.getByTestId("keykeeper-join")).toContainText(
    "Your IT admin set up this browser so you can join Prompt Dental.",
  );
  await expect(prompt!.getByTestId("keykeeper-join-later")).toHaveText(
    "Not now asks again in 7 days.",
  );
  await expect(prompt!.getByTestId("keykeeper-join-member-health")).toHaveText(
    "Admins at Prompt Dental will see how many of your own passwords are weak, reused, or exposed. Never which ones.",
  );
  // A client added without the default policies has no account recovery.
  await expect(prompt!.getByText("Account recovery")).toHaveCount(0);
  // The answer closes the window.
  await answerAndClose(prompt!, prompt!.getByRole("button", { name: "Not now" }));
  expect(await outcome).toBe("declined");

  // Nobody joined (the invitation still waits), and the next unlock doesn't ask again.
  expect((await api.members(admin, orgId)).find((m) => m.email === person.email)?.status).toBe(INVITED);
  expect(await run(serverUrl)).toBe("declined");
  expect(prompts()).toHaveLength(0);
  await request.dispose();
});
