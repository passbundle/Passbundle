// The run's last check (playwright.config.ts, globalTeardown): no server the
// suite started kept an organization key wrapped with RSA, or any other key
// not in its column's form (rsa-wraps.mjs).
// The servers still running (the main one, and the mail, limits, and groups
// servers) are scanned now; every other one scanned its own database as it
// stopped, and noted what it found.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { groupsServerPort, limitsServerPort, mailServerPort, port } from "./paths.mjs";
import { databaseOf, findRsaWraps, REPORT } from "./rsa-wraps.mjs";

export default async function teardown() {
  const found = [];
  for (const running of [port, mailServerPort, limitsServerPort, groupsServerPort]) {
    const note = path.join(os.tmpdir(), `keykeeper-e2e-data-${running}`);
    if (!fs.existsSync(note)) {
      continue;
    }
    const data = fs.readFileSync(note, "utf8");
    // The main server is the one on KK_DATABASE_URL; the others keep a
    // SQLite file of their own (server.mjs, databaseUrl).
    const url = running === port ? process.env.KK_DATABASE_URL : undefined;
    try {
      for (const f of findRsaWraps(databaseOf(data, url)) ?? []) {
        found.push(`port ${running}: ${f}`);
      }
    } catch (e) {
      found.push(`port ${running}: couldn't be scanned: ${e.stderr?.toString().trim() || e.message}`);
    }
  }
  if (fs.existsSync(REPORT)) {
    found.push(...fs.readFileSync(REPORT, "utf8").split("\n").filter(Boolean));
  }
  if (found.length) {
    throw new Error(
      `Keys wrapped with RSA (types 3 to 6), or otherwise not in their columns' form, are in the servers' databases (DESIGN.md, "Quantum-safe encryption"):\n${found.join("\n")}`,
    );
  }
  console.log("No server the run started kept a key wrapped with RSA (types 3 to 6), or any other key not in its column's form.");
}
