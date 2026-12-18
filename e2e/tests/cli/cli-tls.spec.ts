// The command-line tool's TLS (DESIGN.md, "Quantum-safe encryption", "TLS",
// inventory row 47): the built program (KK_CLI, packed with Node.js as the
// release packs it, tools/cli/pack.sh) has Node 24.5 or later inside, whose
// OpenSSL offers X25519MLKEM768 first; and the tool itself, signing in,
// offers it first, agrees on it with a server that takes only that, and
// still connects to a server that takes only X25519. The servers are this
// test's own, on 127.0.0.1, each refusing a client that offers only the
// other group, so a handshake that finishes there settled on its one group.
import { execFileSync, spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import https from "node:https";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import tls from "node:tls";

import { expect, test } from "@playwright/test";

import { brand } from "../../paths.mjs";

const cliBin = process.env.KK_CLI;
// Tier 1 always builds the tool; only a local run without one skips.
test.skip(
  !cliBin && !process.env.CI,
  "KK_CLI isn't set: build the command-line tool first (docs/cli.md)",
);

const prefix: string = brand.cli.envPrefix;

// TLS's numbers for the groups (IANA's TLS Supported Groups registry).
const X25519MLKEM768 = 0x11ec;
const X25519 = 0x001d;

/**
 * The groups a ClientHello offers (supported_groups), in the client's order,
 * and those it sends a key share for (key_share), from the bytes of its TLS
 * record.
 */
function helloGroups(bytes: Buffer): { offered: number[]; shares: number[] } {
  if (bytes.length < 5 || bytes[0] !== 22) throw new Error("not a TLS handshake record");
  const record = bytes.subarray(5, 5 + bytes.readUInt16BE(3));
  if (record[0] !== 1) throw new Error("not a ClientHello");
  // The handshake's type and length, legacy_version, and random.
  let at = 4 + 2 + 32;
  at += 1 + record[at]; // legacy_session_id
  at += 2 + record.readUInt16BE(at); // cipher_suites
  at += 1 + record[at]; // legacy_compression_methods
  const end = at + 2 + record.readUInt16BE(at);
  at += 2;
  const offered: number[] = [];
  const shares: number[] = [];
  while (at + 4 <= end) {
    const type = record.readUInt16BE(at);
    const body = record.subarray(at + 4, at + 4 + record.readUInt16BE(at + 2));
    if (type === 10) {
      // supported_groups: a list of 16-bit groups.
      for (let i = 2; i < 2 + body.readUInt16BE(0); i += 2) offered.push(body.readUInt16BE(i));
    } else if (type === 51) {
      // key_share: each entry a group, then its key's length and bytes.
      for (let i = 2; i < 2 + body.readUInt16BE(0); i += 4 + body.readUInt16BE(i + 2)) {
        shares.push(body.readUInt16BE(i));
      }
    }
    at += 4 + body.length;
  }
  return { offered, shares };
}

// Run inside the tool's own Node (pkg's PKG_EXECPATH=PKG_INVOKE_NODEJS runs
// the program as plain Node): its versions, and the first bytes its TLS
// sends, caught in memory with no network.
const INSIDE = `
const tls = require("node:tls");
const { Duplex } = require("node:stream");
const chunks = [];
const sink = new Duplex({ read() {}, write(chunk, _encoding, done) { chunks.push(chunk); done(); } });
const socket = tls.connect({ socket: sink, servername: "hello.test" });
socket.on("error", () => {});
setTimeout(() => {
  process.stdout.write(JSON.stringify({ node: process.versions.node, openssl: process.versions.openssl, hello: Buffer.concat(chunks).toString("hex") }));
  process.exit(0);
}, 500);
`;

test("the Node inside the tool is 24.5 or later, and its TLS offers X25519MLKEM768 first", () => {
  expect(cliBin, "tier 1 sets KK_CLI").toBeTruthy();
  const result = spawnSync(cliBin!, ["-e", INSIDE], {
    env: { PATH: process.env.PATH ?? "", PKG_EXECPATH: "PKG_INVOKE_NODEJS" },
    encoding: "utf8",
    timeout: 60_000,
  });
  expect(result.status, result.stdout + result.stderr).toBe(0);
  const inside = JSON.parse(result.stdout);
  const [major, minor] = String(inside.node).split(".").map(Number);
  expect(major > 24 || (major === 24 && minor >= 5), `Node ${inside.node}, OpenSSL ${inside.openssl}`).toBe(
    true,
  );
  const hello = helloGroups(Buffer.from(inside.hello, "hex"));
  expect(hello.offered[0], JSON.stringify(hello)).toBe(X25519MLKEM768);
  expect(hello.shares, JSON.stringify(hello)).toContain(X25519MLKEM768);
});

/**
 * A server on 127.0.0.1 that takes only `group` (an OpenSSL group name) and
 * answers every request with 400, behind a port of its own that passes the
 * bytes through and keeps the first TLS record of each connection, the
 * client's hello. `port` is where clients go; `direct` is the server itself.
 */
async function standIn(group: string, key: string, cert: string) {
  const requests: string[] = [];
  const hellos: Buffer[] = [];
  let handshakes = 0;
  const server = https.createServer({ key, cert, ecdhCurve: group }, (req, res) => {
    requests.push(`${req.method} ${req.url}`);
    req.resume();
    res.writeHead(400, { "content-type": "application/json" });
    res.end(JSON.stringify({ error: "invalid_client" }));
  });
  server.on("secureConnection", () => {
    handshakes++;
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const direct = (server.address() as net.AddressInfo).port;
  const front = net.createServer((client) => {
    const upstream = net.connect(direct, "127.0.0.1");
    let first = Buffer.alloc(0);
    let kept = false;
    client.on("data", (chunk: Buffer) => {
      if (kept) return;
      first = Buffer.concat([first, chunk]);
      if (first.length >= 5 && first.length >= 5 + first.readUInt16BE(3)) {
        hellos.push(first.subarray(0, 5 + first.readUInt16BE(3)));
        kept = true;
      }
    });
    client.pipe(upstream);
    upstream.pipe(client);
    client.on("error", () => upstream.destroy());
    upstream.on("error", () => client.destroy());
  });
  await new Promise<void>((resolve) => front.listen(0, "127.0.0.1", resolve));
  return {
    port: (front.address() as net.AddressInfo).port,
    direct,
    requests,
    hellos,
    handshakes: () => handshakes,
    close: async () => {
      server.closeAllConnections();
      await new Promise((resolve) => server.close(resolve));
      await new Promise((resolve) => front.close(resolve));
    },
  };
}

/** Whether a client offering only `group` finishes a handshake with the server on `port`. */
function handshakeWith(port: number, group: string): Promise<boolean> {
  return new Promise((resolve) => {
    const socket = tls.connect({ host: "127.0.0.1", port, ecdhCurve: group, rejectUnauthorized: false }, () => {
      socket.end();
      resolve(true);
    });
    socket.on("error", () => resolve(false));
  });
}

/** A run of the tool, without blocking this process, where the servers are. */
function tool(args: string[], env: Record<string, string>): Promise<{ status: number | null; output: string }> {
  return new Promise((resolve) => {
    const child = spawn(cliBin!, args, { env, stdio: ["ignore", "pipe", "pipe"] });
    let output = "";
    child.stdout.on("data", (data) => (output += data));
    child.stderr.on("data", (data) => (output += data));
    const timer = setTimeout(() => child.kill(), 120_000);
    child.on("close", (status) => {
      clearTimeout(timer);
      resolve({ status, output });
    });
  });
}

test("the tool agrees on X25519MLKEM768 with a server that takes only that, and still connects to one that takes only X25519", async () => {
  test.setTimeout(300_000);
  expect(cliBin, "tier 1 sets KK_CLI").toBeTruthy();
  const home = fs.mkdtempSync(path.join(os.tmpdir(), "pb-cli-tls-"));
  // A throwaway certificate for 127.0.0.1, as e2e/server.mjs makes its own:
  // a server's, not a CA's, trusted as a self-hosted server's would be.
  const keyFile = path.join(home, "key.pem");
  const certFile = path.join(home, "cert.pem");
  execFileSync(
    "openssl",
    [
      "req",
      "-x509",
      "-newkey",
      "rsa:2048",
      "-nodes",
      "-days",
      "2",
      "-keyout",
      keyFile,
      "-out",
      certFile,
      "-subj",
      "/CN=127.0.0.1",
      "-addext",
      "subjectAltName=IP:127.0.0.1",
      "-addext",
      "basicConstraints=critical,CA:FALSE",
      "-addext",
      "keyUsage=critical,digitalSignature,keyEncipherment",
      "-addext",
      "extendedKeyUsage=serverAuth",
    ],
    { stdio: "ignore" },
  );
  const key = fs.readFileSync(keyFile, "utf8");
  const cert = fs.readFileSync(certFile, "utf8");

  for (const [group, other, agreed] of [
    ["X25519MLKEM768", "X25519", X25519MLKEM768],
    ["X25519", "X25519MLKEM768", X25519],
  ] as const) {
    const server = await standIn(group, key, cert);
    try {
      // It takes its one group and nothing else.
      expect(await handshakeWith(server.direct, group), `${group} alone`).toBe(true);
      expect(await handshakeWith(server.direct, other), `${other} alone, at a server that takes only ${group}`).toBe(
        false,
      );
      const before = server.handshakes();

      // As a script signs in to a self-hosted server, with a made-up API
      // key: the server's answer is a refusal, and that's all it gets.
      const env = {
        PATH: process.env.PATH ?? "",
        HOME: home,
        [`${prefix}APPDATA_DIR`]: path.join(home, `data-${group}`),
        [`${prefix}NOINTERACTION`]: "true",
        NODE_EXTRA_CA_CERTS: certFile,
      };
      const configured = await tool(["config", "server", `https://127.0.0.1:${server.port}`], env);
      expect(configured.status, configured.output).toBe(0);
      const login = await tool(["login", "--apikey"], {
        ...env,
        [`${prefix}CLIENTID`]: "user.6f1c7a52-3c1b-4d5e-9f00-2b8e4a7d1c90",
        [`${prefix}CLIENTSECRET`]: "not-a-real-secret",
      });

      // Its requests reached the server, so its handshakes there finished,
      // on the one group the server takes.
      expect(server.requests.length, login.output).toBeGreaterThan(0);
      expect(server.handshakes() - before, login.output).toBeGreaterThan(0);
      expect(server.hellos.length, login.output).toBeGreaterThan(0);
      for (const bytes of server.hellos) {
        const hello = helloGroups(bytes);
        // X25519MLKEM768 first, with its key share, wherever it ends up.
        expect(hello.offered[0], JSON.stringify(hello)).toBe(X25519MLKEM768);
        expect(hello.shares, JSON.stringify(hello)).toContain(X25519MLKEM768);
        expect(hello.offered, JSON.stringify(hello)).toContain(agreed);
      }
    } finally {
      await server.close();
    }
  }
});
