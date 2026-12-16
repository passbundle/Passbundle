// The server's secret (DESIGN.md, "The server's secret"): 32 random bytes the
// server makes on its first start, in a file of their own beside its RSA key
// (server_secret.key), one line of standard base64, never in the database.
// Its tokens are HS256 under HKDF-SHA256 of the secret over "passbundle jwt
// v1", checked here with Node's own crypto against a real sign-in. The file is
// made once and kept across restarts, and a file the server can't use stops
// it, naming the file, and stays as it was. Sign-in, single sign-on, event
// streaming, and install commands have tests of their own (sso.spec.ts,
// event-streaming*.spec.ts, tokens-at-rest.spec.ts), which run on these keys.
import { type ChildProcess, spawn } from "node:child_process";
import { createHmac, hkdfSync } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { type APIRequestContext, expect, request as apiRequest, test } from "@playwright/test";

import { port, serverSecretServerPort } from "../../paths.mjs";

import { Api } from "./support";

const e2eDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const LINE = /^[A-Za-z0-9+/]{43}=\n$/;

const derive = (secret: Buffer, label: string) =>
  Buffer.from(hkdfSync("sha256", secret, Buffer.alloc(0), Buffer.from(label, "utf8"), 32));
const LABELS = [
  "passbundle jwt v1",
  "passbundle event streaming secrets v2",
  "passbundle sso client secrets v2",
  "passbundle install command tokens v2",
  "passbundle site fix reporters v2",
];

/** The data folder of the server on `serverPort` (server.mjs notes it). */
const dataFolder = (serverPort: string) =>
  fs.readFileSync(path.join(os.tmpdir(), `keykeeper-e2e-data-${serverPort}`), "utf8");

const mode = (file: string) => fs.statSync(file).mode & 0o777;

test("the secret is one line of base64 beside the RSA key, as tight as it, and tokens are HS256 under the key from it", async ({
  request,
}) => {
  const data = dataFolder(port);
  const file = path.join(data, "server_secret.key");
  const text = fs.readFileSync(file, "utf8");
  expect(text).toMatch(LINE);
  const secret = Buffer.from(text.trim(), "base64");
  expect(secret.length).toBe(32);
  expect(mode(file)).toBe(mode(path.join(data, "rsa_key.pem")));

  // A real sign-in's tokens: HS256, signed with HKDF-SHA256 of the secret over
  // the tokens' label.
  const api = new Api(request);
  const ana = await api.account("secret-ana");
  const [header, claims, signature] = ana.token.split(".");
  expect(JSON.parse(Buffer.from(header, "base64url").toString("utf8"))).toMatchObject({ alg: "HS256" });
  const signed = createHmac("sha256", derive(secret, "passbundle jwt v1")).update(`${header}.${claims}`).digest();
  expect(signature).toBe(signed.toString("base64url"));

  // Never in the database, nor any key from it, in any of its forms (on
  // SQLite, where the test can read the file).
  if (!process.env.KK_DATABASE_URL) {
    const db = Buffer.concat(
      ["db.sqlite3", "db.sqlite3-wal"]
        .map((name) => path.join(data, name))
        .filter((name) => fs.existsSync(name))
        .map((name) => fs.readFileSync(name)),
    );
    expect(db.length).toBeGreaterThan(0);
    for (const key of [secret, ...LABELS.map((label) => derive(secret, label))]) {
      for (const form of [key, Buffer.from(key.toString("base64")), Buffer.from(key.toString("hex"))]) {
        expect(db.indexOf(form), "a key in the database").toBe(-1);
      }
    }
  }
});

/** A server of this test's own on `dataDir`, which it stops and starts again. */
class OwnServer {
  private launcher: ChildProcess | undefined;

  constructor(private readonly dataDir: string) {}

  private spawn(): { launcher: ChildProcess; output: () => string } {
    let output = "";
    const launcher = spawn(process.execPath, ["server.mjs"], {
      cwd: e2eDir,
      env: { ...process.env, KK_PORT: serverSecretServerPort, KK_DATA_DIR: this.dataDir },
      stdio: ["ignore", "pipe", "pipe"],
    });
    launcher.stdout?.on("data", (chunk) => (output += chunk));
    launcher.stderr?.on("data", (chunk) => (output += chunk));
    return { launcher, output: () => output };
  }

  async start() {
    const { launcher } = this.spawn();
    this.launcher = launcher;
    const http = await this.request();
    try {
      await expect
        .poll(
          async () => {
            expect(launcher.exitCode, "the server stopped while starting").toBeNull();
            return (await http.get("/alive").catch(() => null))?.status() ?? 0;
          },
          { timeout: 60_000 },
        )
        .toBe(200);
    } finally {
      await http.dispose();
    }
  }

  /** Starts it where it must refuse to: what it said, and how it exited. */
  async startRefused(): Promise<{ code: number | null; output: string }> {
    const { launcher, output } = this.spawn();
    const code = await new Promise<number | null>((resolve) => launcher.once("exit", resolve));
    return { code, output: output() };
  }

  request(): Promise<APIRequestContext> {
    return apiRequest.newContext({ baseURL: `https://127.0.0.1:${serverSecretServerPort}`, ignoreHTTPSErrors: true });
  }

  async stop() {
    const launcher = this.launcher;
    this.launcher = undefined;
    if (launcher && launcher.exitCode === null) {
      const exited = new Promise((resolve) => launcher.once("exit", resolve));
      launcher.kill("SIGTERM");
      await exited;
    }
  }
}

test("the secret is made once, kept across restarts, and a file the server can't use stops it and stays as it was", async () => {
  test.setTimeout(300_000);
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "keykeeper-e2e-secret-"));
  const server = new OwnServer(dataDir);
  const file = path.join(dataDir, "server_secret.key");
  try {
    expect(fs.existsSync(file)).toBe(false);
    await server.start();
    const made = fs.readFileSync(file, "utf8");
    expect(made).toMatch(LINE);
    expect(mode(file)).toBe(mode(path.join(dataDir, "rsa_key.pem")));
    // Another server's secret is another one.
    expect(made).not.toBe(fs.readFileSync(path.join(dataFolder(port), "server_secret.key"), "utf8"));
    let http = await server.request();
    const ben = await new Api(http).account("secret-ben");
    await http.dispose();

    // Restarted: the same file, and a session from before still works.
    await server.stop();
    await server.start();
    expect(fs.readFileSync(file, "utf8")).toBe(made);
    http = await server.request();
    expect((await new Api(http).call(ben, "GET", "/api/accounts/profile")).status).toBe(200);
    await http.dispose();
    await server.stop();

    // Files it can't use: it won't start, says which file, and leaves it.
    const secret = Buffer.from(made.trim(), "base64");
    for (const [why, text] of [
      ["not base64", "not a secret at all\n"],
      ["31 bytes", `${secret.subarray(0, 31).toString("base64")}\n`],
      ["two lines", `${made}${made}`],
    ]) {
      fs.writeFileSync(file, text);
      const refused = await server.startRefused();
      expect(refused.code, why).not.toBe(0);
      expect(refused.output, why).toContain(file);
      expect(fs.readFileSync(file, "utf8"), why).toBe(text);
    }

    // The file put back, it starts on the same secret: the session still works.
    fs.writeFileSync(file, made);
    await server.start();
    http = await server.request();
    expect((await new Api(http).call(ben, "GET", "/api/accounts/profile")).status).toBe(200);
    await http.dispose();
  } finally {
    await server.stop();
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
});
