// A server set up as the first family's is (tests/family-week.spec.ts and
// tests/api/family-week.spec.ts): invite-only, since the hosted service
// takes no new accounts yet ("New accounts on a closed server"), sending
// email to the mail catcher, with the admin page on for the operator. It
// keeps its data, so a test can make what it needs while sign-ups are open
// and start it again closed, as the closed sign-ups tests do.
import { type ChildProcess, spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { expect, request as apiRequest } from "@playwright/test";

import { familyWeekServerPort } from "../../paths.mjs";

const e2eDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");

export const familyWeekServer = `https://127.0.0.1:${familyWeekServerPort}`;

export class FamilyWeekServer {
  constructor(private readonly port: string = familyWeekServerPort) {}

  /** Its address. */
  get url() {
    return `https://127.0.0.1:${this.port}`;
  }

  private child: ChildProcess | undefined;
  private dataDir: string | undefined;
  /** The admin page's token, made up for the run and kept in memory only. */
  readonly adminToken = randomBytes(32).toString("base64url");

  /** Starts it over the same data, stopping it first if it's running. */
  async start(signUps: "open" | "closed", env: Record<string, string> = {}) {
    await this.stop();
    this.dataDir ??= fs.mkdtempSync(path.join(os.tmpdir(), "keykeeper-e2e-family-week-"));
    this.child = spawn(process.execPath, ["server.mjs"], {
      cwd: e2eDir,
      env: {
        ...process.env,
        KK_PORT: this.port,
        KK_DATA_DIR: this.dataDir,
        KK_MAIL: "1",
        KK_SIGNUPS: signUps,
        KK_SIGNUPS_DOMAINS: "",
        KK_ADMIN_TOKEN: this.adminToken,
        ...env,
      },
      stdio: "ignore",
    });
    const http = await apiRequest.newContext({ baseURL: this.url, ignoreHTTPSErrors: true });
    try {
      await expect
        .poll(async () => (await http.get("/alive").catch(() => null))?.status() ?? 0, { timeout: 60_000 })
        .toBe(200);
    } finally {
      await http.dispose();
    }
  }

  async stop() {
    const child = this.child;
    if (!child) {
      return;
    }
    this.child = undefined;
    const exited = new Promise((resolve) => child.once("exit", resolve));
    child.kill("SIGTERM");
    await exited;
  }

  async remove() {
    await this.stop();
    if (this.dataDir) {
      fs.rmSync(this.dataDir, { recursive: true, force: true });
      this.dataDir = undefined;
    }
  }
}
