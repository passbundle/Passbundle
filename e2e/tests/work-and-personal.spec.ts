// Work and personal accounts, end to end (DESIGN.md, "Work and personal",
// "How the tests prove it"): a member who joins a company's business
// organization with its install command is told plainly that its admins see
// everything in the work account; once the owner's web vault lets them in,
// which makes their own folder, the extension's save prompt saves a work
// login straight into it, without opening the editor. A coworker who joined
// the same way doesn't see it; the owner does, in the folder named by the
// member's email.
import { generateKeyPairSync } from "node:crypto";

import { Api } from "./api/support";
import { hasNotificationBar, savePromptReport, waitForExtensionScan } from "./support/autofill";
import {
  answerAndClose,
  createAccount,
  expect,
  logInPopup,
  openPopup,
  serverUrl,
  test,
  userFor,
} from "./support/extension";
import { confirmMember, signUpWithAuthenticator, webUserFor } from "./support/web";

test("a member who joins with the install command saves a work login from the extension into their own folder, which a coworker doesn't see and the owner does", async ({
  browser,
  context,
  extensionId,
  request,
}, testInfo) => {
  test.setTimeout(300_000);
  const api = new Api(request);

  // The owner makes a business organization in their web vault, in a browser
  // of their own, and copies its install command.
  const ownerContext = await browser.newContext({ baseURL: serverUrl, ignoreHTTPSErrors: true });
  const owner = await ownerContext.newPage();
  await signUpWithAuthenticator(owner, webUserFor("wp-owner", testInfo.repeatEachIndex));
  await owner.goto("/#/create-organization");
  await owner.getByRole("textbox", { name: /Organization name/ }).fill("Harbor Dental");
  await owner.getByRole("radio", { name: /A business/ }).check();
  await owner.getByRole("button", { name: "Create organization" }).click();
  await owner.waitForURL(/#\/organizations\/[0-9a-f-]{36}\/members/);
  const org = owner.url().replace(/\/members.*$/, "");
  await owner.goto("/#/vault");
  await owner.goto(`${org}/settings/joining`);
  const command = owner.getByTestId("org-install").getByTestId("org-install-command");
  await expect(command).toContainText("-EnrollmentToken");
  const token = /-EnrollmentToken '([A-Za-z0-9_-]{43})'/.exec((await command.textContent())!)![1];

  // A coworker joins with the same command. Their public key is real: the
  // owner's web vault encrypts the org key to it when it lets them in.
  const { publicKey } = generateKeyPairSync("rsa", {
    modulusLength: 2048,
    publicKeyEncoding: { type: "spki", format: "der" },
    privateKeyEncoding: { type: "pkcs8", format: "der" },
  });
  const ben = await api.account("Ben Ruiz", `ben.ruiz-${Date.now()}@api.example.test`, publicKey.toString("base64"));
  const benJoined = await api.call(ben, "POST", "/api/keykeeper/enrollment/join", { token });
  expect(benJoined.status, JSON.stringify(benJoined.body)).toBe(200);

  // Ana signs in to the extension, and the install command's join asks her
  // first, saying plainly whose the work account's contents are.
  const ana = userFor("wp-ana", testInfo.repeatEachIndex);
  await (await createAccount(context, ana)).close();
  await logInPopup(await openPopup(context, extensionId), ana);
  const outcome = context.serviceWorkers()[0].evaluate(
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
      enrollment.platform = {
        ...enrollment.platform,
        managedToken: async () => enrollmentToken,
        managedServer: async () => server,
      };
      return enrollment.run(userId);
    },
    { enrollmentToken: token, server: serverUrl },
  );
  let prompt: import("@playwright/test").Page | undefined;
  await expect
    .poll(() => (prompt = context.pages().find((p) => p.url().includes("keykeeper-join"))))
    .toBeTruthy();
  await expect(prompt!.getByTestId("keykeeper-join")).toContainText("so you can join Harbor Dental");
  await expect(prompt!.locator("body")).toContainText(
    "Admins at Harbor Dental can see everything in this work account, your own folder included. Keep personal passwords in a personal account, which Harbor Dental can never see.",
  );
  await answerAndClose(prompt!, prompt!.getByRole("button", { name: "Join", exact: true }));
  expect(await outcome).toBe("joined");

  // The command isn't limited to email domains, so the owner lets both in on
  // the Members page. Confirming makes each one's own folder.
  await owner.goto("/#/vault");
  await owner.goto(`${org}/members`);
  await confirmMember(owner, ben.email);
  await confirmMember(owner, ana.email);
  const benOwn = async () =>
    ((await api.call(ben, "GET", "/api/sync")).body.collections as { id: string; type: number }[])
      .filter((c) => c.type === 1)
      .map((c) => c.id);
  await expect.poll(benOwn).toHaveLength(1);

  // What Ana's extension holds: her own folder, and her items with their folders.
  const anasExtension = () =>
    context.serviceWorkers()[0].evaluate(async () => {
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const main = (self as any).bitwardenMain;
      const first = <T>(o: { subscribe: (f: (v: T) => void) => { unsubscribe: () => void } }) =>
        new Promise<T>((resolve) => {
          const subscription = o.subscribe((v: T) => {
            resolve(v);
            setTimeout(() => subscription.unsubscribe());
          });
        });
      const account = await first<{ id: string }>(main.accountService.activeAccount$);
      await main.syncService.fullSync(true);
      const collections =
        (await first<{ id: string; type: number }[] | null>(
          main.collectionService.encryptedCollections$(account.id),
        )) ?? [];
      const ciphers =
        (await first<Record<string, { id: string; organizationId: string | null; collectionIds: string[] }> | null>(
          main.cipherService.ciphers$(account.id),
        )) ?? {};
      return {
        own: collections.filter((c) => c.type === 1).map((c) => c.id),
        items: Object.values(ciphers).map((c) => ({
          id: c.id,
          organizationId: c.organizationId,
          collectionIds: c.collectionIds ?? [],
        })),
      };
    });
  await expect.poll(async () => (await anasExtension()).own, { timeout: 30_000 }).toHaveLength(1);
  const [anaFolder] = (await anasExtension()).own;
  expect(await benOwn()).not.toContain(anaFolder);

  // She signs in to her work site, and saves it from the prompt: it goes
  // straight into her own folder, with no editor opened.
  const site = "https://ehr.example.test";
  const page = await context.newPage();
  await page.goto(`${site}/simple-login.html`);
  await waitForExtensionScan(context, page, "username");
  await page.getByLabel("Username").fill(ana.email);
  const password = page.getByLabel("Password");
  await password.fill("a-work-password-1");
  await password.press("Enter");
  await page.waitForURL(`${site}/signed-in.html`);
  await expect.poll(() => hasNotificationBar(page), { timeout: 10_000 }).toBe(true);
  const bar = page.frames().find((f) => f.url().includes("notification/bar.html"))!;
  await bar.getByRole("button", { name: "Save", exact: true }).click();
  await expect(bar.getByText("Login saved", { exact: true }))
    .toBeVisible()
    .catch(async (error: Error) => {
      throw new Error(`${error.message}\n${await savePromptReport(context, page, bar)}`);
    });
  expect(context.pages().some((p) => p.url().includes("/popup/index.html#/add-cipher"))).toBe(false);
  let saved: { id: string; organizationId: string | null; collectionIds: string[] } | undefined;
  await expect
    .poll(async () => (saved = (await anasExtension()).items.find((i) => i.collectionIds.includes(anaFolder))), {
      timeout: 30_000,
    })
    .toBeTruthy();
  expect(saved!.organizationId).toBeTruthy();
  expect(saved!.collectionIds).toEqual([anaFolder]);

  // Ben doesn't see it.
  expect((await api.call(ben, "GET", `/api/ciphers/${saved!.id}`)).status).toBe(404);
  const bensItems = (await api.call(ben, "GET", "/api/sync")).body.ciphers as { id: string }[];
  expect(bensItems.map((c) => c.id)).not.toContain(saved!.id);

  // The owner does, in the admin console, in the folder named by Ana's email.
  await owner.goto("/#/vault");
  await owner.goto(`${org}/vault`);
  await expect(owner.getByText(ana.email).first()).toBeVisible({ timeout: 30_000 });
  await owner.getByText(ana.email).first().click();
  await expect(owner.getByText("ehr.example.test").first()).toBeVisible({ timeout: 30_000 });
  await ownerContext.close();
});
