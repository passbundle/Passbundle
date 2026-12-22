import { defineConfig, devices } from "@playwright/test";

import {
  entraPort,
  fixturePort,
  groupsServerPort,
  hostResolverRules,
  limitsServerPort,
  mailHttpPort,
  mailServerPort,
  port,
} from "./paths.mjs";

// Tier 1 rules: no retries (a flaky test gets fixed, not rerun), one worker,
// fixed timezone and locale, artifacts only for failures.
export default defineConfig({
  testDir: "tests",
  // No server the run starts may keep an organization key wrapped with RSA
  // (rsa-wraps.mjs, DESIGN.md, "Quantum-safe encryption"): checked after the
  // last test, and the run fails if one did.
  globalSetup: "./rsa-wraps-setup.mjs",
  globalTeardown: "./rsa-wraps-teardown.mjs",
  workers: 1,
  retries: 0,
  forbidOnly: !!process.env.CI,
  reporter: process.env.CI ? [["list"], ["html", { open: "never" }]] : "list",
  use: {
    // No live network: every host except the local test server fails to
    // resolve, instantly and the same way every run.
    launchOptions: { args: [hostResolverRules] },
    baseURL: `https://127.0.0.1:${port}`,
    ignoreHTTPSErrors: true,
    timezoneId: "UTC",
    locale: "en-US",
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
    video: "retain-on-failure",
  },
  webServer: [
    {
      command: "node server.mjs",
      url: `https://127.0.0.1:${port}/alive`,
      ignoreHTTPSErrors: true,
      reuseExistingServer: false,
      timeout: 60_000,
    },
    {
      command: "node mail-server.mjs",
      url: `http://127.0.0.1:${mailHttpPort}/alive`,
      reuseExistingServer: false,
      timeout: 30_000,
    },
    {
      command: "node server.mjs",
      env: { KK_MAIL: "1", KK_PORT: mailServerPort },
      url: `https://127.0.0.1:${mailServerPort}/alive`,
      ignoreHTTPSErrors: true,
      reuseExistingServer: false,
      timeout: 60_000,
    },
    {
      command: "node server.mjs",
      env: { KK_LIMITS: "1", KK_PORT: limitsServerPort },
      url: `https://127.0.0.1:${limitsServerPort}/alive`,
      ignoreHTTPSErrors: true,
      reuseExistingServer: false,
      timeout: 60_000,
    },
    {
      command: "node server.mjs",
      env: { KK_GROUPS: "1", KK_PORT: groupsServerPort },
      url: `https://127.0.0.1:${groupsServerPort}/alive`,
      ignoreHTTPSErrors: true,
      reuseExistingServer: false,
      timeout: 60_000,
    },
    {
      command: "node entra-standin.mjs",
      url: `http://127.0.0.1:${entraPort}/alive`,
      reuseExistingServer: false,
      timeout: 30_000,
    },
    {
      command: "node fixture-server.mjs",
      url: `https://127.0.0.1:${fixturePort}/alive`,
      ignoreHTTPSErrors: true,
      reuseExistingServer: false,
      timeout: 30_000,
    },
  ],
  projects: [
    // Black-box tests of the server's HTTP API. No browser.
    { name: "api", testDir: "tests/api" },
    // API tests against the server that sends email, read from the mail catcher.
    {
      name: "mail",
      testDir: "tests/mail",
      use: { baseURL: `https://127.0.0.1:${mailServerPort}` },
    },
    // The command-line tool (KK_CLI, a build of passbundle-clients apps/cli),
    // against the main test server. No browser.
    { name: "cli", testDir: "tests/cli" },
    {
      name: "chromium",
      testIgnore: ["api/**", "mail/**", "cli/**", "firefox/**", "autofill-corpus.spec.ts", "save-corpus.spec.ts"],
      use: { ...devices["Desktop Chrome"] },
    },
    // The autofill corpus and the save corpus, with their scoreboards, ours
    // and upstream's extension (KK_UPSTREAM_EXTENSION), in a tier 1 job of
    // their own.
    {
      name: "corpus",
      testMatch: ["autofill-corpus.spec.ts", "save-corpus.spec.ts"],
      use: { ...devices["Desktop Chrome"] },
    },
    // The extension's Firefox build in a real Firefox (KK_FIREFOX), through
    // geckodriver, not Playwright's browser (tests/support/firefox.ts).
    { name: "firefox", testDir: "tests/firefox" },
  ],
});
