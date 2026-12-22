// The browser extension's store screenshots (store/listings.md), made from the
// real extension on the same test server the tests use. Not a test: the Store
// screenshots workflow (.github/workflows/store-shots.yml) runs it and keeps
// the images as the run's artifact. See store-shots/store-shots.spec.ts.
//   npx playwright test -c playwright.store.config.ts
import { defineConfig, devices } from "@playwright/test";

import { siteHost, storeHostRules } from "./paths.mjs";
import base from "./playwright.config";

const servers = Array.isArray(base.webServer) ? base.webServer : [base.webServer!];
const fixtureServer = servers.find((s) => s.command === "node fixture-server.mjs");
if (!fixtureServer) throw new Error("playwright.config.ts starts no fixture server anymore.");

export default defineConfig({
  ...base,
  testDir: "store-shots",
  reporter: "list",
  // As the website's screenshots: the main test server, sending email to the
  // mail catcher, under the hosted service's name (storeHostRules), so the
  // extension signs in to vault.passbundle.com; and the fixture server, for
  // the made-up sites' sign-in pages.
  webServer: [
    servers[1],
    { ...servers[0], env: { ...servers[0].env, KK_MAIL: "1", KK_DOMAIN: `https://${siteHost}` } },
    fixtureServer,
  ],
  projects: [
    {
      name: "store-shots",
      use: { ...devices["Desktop Chrome"], launchOptions: { args: [storeHostRules] } },
    },
  ],
});
