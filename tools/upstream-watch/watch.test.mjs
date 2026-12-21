// node --test tools/upstream-watch
import assert from "node:assert/strict";
import test from "node:test";

import {
  appsAudits,
  cargoFindings,
  compareVersions,
  hasSecurityFixes,
  npmFindings,
  plan,
  report,
  siteDataCommit,
  supportedWebVault,
} from "./watch.mjs";

const quiet = {
  serverBase: "1.37.4",
  clientsBase: "web-v2026.8.0",
  vaultwardenReleases: [{ tag: "1.37.4", body: "## Security Fixes\n- old ones" }],
  webVaultForLatest: "v2026.8.0",
  bitwardenLatest: {},
  audits: [],
};

test("versions compare by number, whatever the prefix", () => {
  assert.ok(compareVersions("web-v2026.10.0", "v2026.9.1") > 0);
  assert.ok(compareVersions("1.37.10", "1.37.9") > 0);
  assert.equal(compareVersions("v2026.8.0", "web-v2026.8.0"), 0);
  assert.throws(() => compareVersions("main", "1.0.0"));
});

test("nothing to do when we're on the newest bases Vaultwarden supports", () => {
  const result = plan(quiet);
  assert.deepEqual(result.actions, []);
  assert.match(report(result, "2026-10-19"), /Nothing to do/);
});

test("a newer Vaultwarden release is a to-do, flagged when it has security fixes", () => {
  const result = plan({
    ...quiet,
    vaultwardenReleases: [
      { tag: "1.37.6", body: "Fixes" },
      { tag: "1.37.5", body: "## Security Fixes\n- something" },
      ...quiet.vaultwardenReleases,
    ],
  });
  assert.deepEqual(result.actions, [
    "Move the server from Vaultwarden 1.37.4 to 1.37.6. **Security fixes in 1.37.5.**",
  ]);
});

test("a newer supported web vault moves the clients; Bitwarden's newest alone doesn't", () => {
  assert.deepEqual(plan({ ...quiet, bitwardenLatest: { web: "web-v2026.10.0" } }).actions, []);
  const result = plan({ ...quiet, webVaultForLatest: "v2026.9.1" });
  assert.deepEqual(result.actions, [
    "Vaultwarden now ships web vault v2026.9.1: move the clients from web-v2026.8.0 with the server.",
  ]);
});

test("the web vault version comes from Vaultwarden's docker settings", () => {
  assert.equal(supportedWebVault('---\nvault_version: "v2026.8.0"\nvault_image_digest: "sha256:x"\n'), "v2026.8.0");
  assert.equal(supportedWebVault("nothing here"), null);
});

test("security fixes are a heading in the release notes", () => {
  assert.ok(hasSecurityFixes("Intro\n\n## Security Fixes\nThis release..."));
  assert.ok(!hasSecurityFixes("Updated a security header"));
});

test("audit findings become to-dos: every cargo advisory, npm's high and critical", () => {
  const cargo = cargoFindings({
    vulnerabilities: {
      list: [
        {
          advisory: { id: "RUSTSEC-2026-0001", title: "Bad parse" },
          package: { name: "foo", version: "1.2.3" },
          versions: { patched: [">=1.2.4"] },
        },
      ],
    },
  });
  const npm = npmFindings({
    vulnerabilities: {
      lodash: {
        name: "lodash",
        severity: "high",
        via: [{ title: "Prototype pollution", severity: "high", url: "https://github.com/advisories/GHSA-aaaa" }],
        fixAvailable: true,
      },
      // Only depends on lodash: the advisory is reported once, on lodash.
      "lodash-wrapper": { name: "lodash-wrapper", severity: "high", via: ["lodash"], fixAvailable: true },
      chalk: { name: "chalk", severity: "low", via: [{ title: "x", severity: "low" }], fixAvailable: false },
    },
  });
  const result = plan({
    ...quiet,
    audits: [
      { name: "Server (cargo audit)", findings: cargo },
      { name: "Clients (npm audit, production)", npm: true, findings: npm },
    ],
  });
  assert.deepEqual(result.actions, [
    "Server (cargo audit): foo 1.2.3, Bad parse (RUSTSEC-2026-0001; >=1.2.4).",
    "Clients (npm audit, production): lodash, Prototype pollution (GHSA-aaaa; a fix is available).",
  ]);
  assert.deepEqual(cargoFindings(null), []);
});

test("accepted findings are noted, not raised: npm by advisory and package, cargo by advisory and version", () => {
  const finding = { id: "GHSA-bbbb", package: "vite", title: "Dev server bypass", fix: "a fix is available" };
  const rustls = { id: "RUSTSEC-2026-0349", title: "Downgrade", fix: ">=0.23.46" };
  const result = plan({
    ...quiet,
    audits: [
      { name: "Clients (npm audit, production)", npm: true, findings: [finding, { ...finding, id: "GHSA-cccc" }] },
      {
        name: "Server (cargo audit)",
        findings: [
          { ...rustls, package: "rustls 0.21.12" },
          // The same advisory on the line it does apply to is still raised.
          { ...rustls, package: "rustls 0.23.45" },
        ],
      },
    ],
    accepted: {
      npm: { "GHSA-bbbb vite": "Build tooling only." },
      cargo: { "RUSTSEC-2026-0349 rustls 0.21.12": "Server-side use only." },
    },
  });
  assert.deepEqual(result.actions, [
    // A new advisory for an accepted package is raised: each is accepted on its own.
    "Clients (npm audit, production): vite, Dev server bypass (GHSA-cccc; a fix is available).",
    "Server (cargo audit): rustls 0.23.45, Downgrade (RUSTSEC-2026-0349; >=0.23.46).",
  ]);
  assert.ok(result.notes.some((n) => n.includes("2 findings")));
});

test("the accepted list gives a reason for everything in it", async () => {
  const fs = await import("node:fs");
  const { npm, cargo } = JSON.parse(fs.readFileSync(new URL("./accepted.json", import.meta.url), "utf8"));
  for (const [name, reason] of [...Object.entries(npm), ...Object.entries(cargo)]) {
    assert.ok(reason.length > 20, `${name} needs a real reason`);
  }
  for (const key of Object.keys(cargo)) {
    assert.match(key, /^RUSTSEC-\d{4}-\d{4} \S+ \d+\.\d+\.\d+$/, `${key}: "<advisory> <crate> <version>"`);
  }
  for (const key of Object.keys(npm)) {
    assert.match(key, /^GHSA(-[0-9a-z]{4}){3} \S+$/, `${key}: "<GHSA advisory> <package>"`);
  }
});

test("Apple's site data changed since the clients' commit is a to-do; the same or older isn't", () => {
  const ours = "0879dd8857d87150a6221d075933a51bef988766";
  assert.deepEqual(plan({ ...quiet, siteData: { ours, newer: null } }).actions, []);
  const result = plan({
    ...quiet,
    siteData: { ours, newer: { sha: "1".repeat(40), date: "2026-10-20T08:00:00Z" } },
  });
  assert.deepEqual(result.actions, [
    "Apple's site data (password rules, change-password pages) changed on 2026-10-20, after the clients' 0879dd8: " +
      `in the clients, run \`node scripts/keykeeper/update-site-data.mjs ${"1".repeat(40)}\` and review the diff.`,
  ]);
});

test("the site data's commit comes from the generated file's header", () => {
  const header = `// Generated by scripts/keykeeper/update-site-data.mjs. Don't edit by hand.
// Source: apple/password-manager-resources, quirks/password-rules.json at
// 0879dd8857d87150a6221d075933a51bef988766.
// Copyright Apple Inc., MIT License (see APPLE-LICENSE.md in this folder).
`;
  assert.equal(siteDataCommit(header), "0879dd8857d87150a6221d075933a51bef988766");
  assert.equal(siteDataCommit("export const X = {};"), null);
});

test("the watch audits every lockfile in this repository", async () => {
  const { execFileSync } = await import("node:child_process");
  const fs = await import("node:fs");
  const root = new URL("../../", import.meta.url);
  const workflow = fs.readFileSync(new URL(".github/workflows/upstream-watch.yml", root), "utf8");
  const lockfiles = execFileSync("git", ["ls-files", "*Cargo.lock", "*package-lock.json"], { cwd: root, encoding: "utf8" })
    .split("\n")
    .filter(Boolean);
  assert.ok(lockfiles.length >= 3, `lockfiles found: ${lockfiles}`);
  for (const file of lockfiles) {
    const audited = file.endsWith("Cargo.lock")
      ? `cargo audit --json --file ${file}`
      : `cd ${file.replace(/\/package-lock\.json$/, "")} && npm audit --package-lock-only`;
    assert.ok(workflow.includes(audited), `upstream-watch.yml doesn't audit ${file}`);
  }
});

test("the watch audits every Rust project in passbundle-apps, whatever its folder", async () => {
  const fs = await import("node:fs");
  const os = await import("node:os");
  const path = await import("node:path");
  const workflow = fs.readFileSync(new URL("../../.github/workflows/upstream-watch.yml", import.meta.url), "utf8");
  // All of them checked out, and every one git lists audited.
  assert.match(workflow, /repository: passbundle\/passbundle-apps\n\s+path: apps\n(?:\s+#.*\n)*\s+sparse-checkout: \|\n\s+Cargo\.lock\n/);
  assert.ok(workflow.includes("for lock in $(git -C apps ls-files '*Cargo.lock')"));
  assert.ok(workflow.includes("--cargo-apps=apps-audit"));

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "apps-audit-"));
  try {
    const advisory = {
      vulnerabilities: {
        list: [{ advisory: { id: "RUSTSEC-2026-0001", title: "A bug" }, package: { name: "zeroize", version: "1.9.1" } }],
      },
    };
    fs.writeFileSync(path.join(dir, "core.json"), "{}");
    fs.writeFileSync(path.join(dir, "browsers.json"), JSON.stringify(advisory));
    assert.deepEqual(
      appsAudits(dir).map((a) => [a.name, a.findings.length]),
      [
        ["passbundle-apps browsers (cargo audit)", 1],
        ["Apps' core (cargo audit)", 0],
      ],
    );
  } finally {
    fs.rmSync(dir, { recursive: true });
  }
  assert.deepEqual(appsAudits(undefined), []);
});
