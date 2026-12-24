// No organization key wrapped with RSA, anywhere the suite runs (DESIGN.md,
// "Quantum-safe encryption", "Order of work", piece 1: "a scan of the
// database after the run finds no type 3 to 6 string"). Every server the
// suite starts (server.mjs) scans its own database as it stops, before its
// data is removed, and notes what it finds here; the run's global teardown
// (rsa-wraps-teardown.mjs) scans the servers still running, reads those
// notes, and fails the run if any server kept one.
//
// What's scanned, for anything that isn't the form the column holds (so not
// only types 3 to 6, but any other type, raw base64, or an empty string): the
// organization keys members hold (users_organizations.akey, `pq1.`, or empty
// while a member waits to be confirmed), members' account recovery keys
// (users_organizations.reset_password_key, piece 2, `pq1.` or none), legacy
// contacts' keys (emergency_access.key_encrypted, piece 5, `pq1.` or none),
// sign-in requests (piece 4): an approval's key (auth_requests.enc_key,
// `pq1.` or none) and the request's own public key
// (auth_requests.public_key), which must be a hybrid key (its base64 starts
// AQBR: format 1, MLKEM1024-P384), never an RSA one, and the hybrid keys'
// private forms of accounts and organizations
// (users.keykeeper_kem_private_key, organizations.keykeeper_kem_private_key,
// type 2 or none).
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";

/** Where servers note what they found as they stopped, for the run's teardown. */
export const REPORT = `${os.tmpdir()}/keykeeper-e2e-rsa-wraps.log`;

// substr, not LIKE, which ignores case on SQLite.
const NOT_A_WRAP = (column) => `${column} IS NOT NULL AND substr(${column}, 1, 4) <> 'pq1.'`;
const NOT_TYPE_2 = (column) => `${column} IS NOT NULL AND substr(${column}, 1, 2) <> '2.'`;
const QUERY = [
  `SELECT 'users_organizations.akey' AS place, uuid FROM users_organizations WHERE ${NOT_A_WRAP("akey")} AND akey <> ''`,
  `SELECT 'users_organizations.reset_password_key' AS place, uuid FROM users_organizations WHERE ${NOT_A_WRAP("reset_password_key")}`,
  `SELECT 'emergency_access.key_encrypted' AS place, uuid FROM emergency_access WHERE ${NOT_A_WRAP("key_encrypted")}`,
  `SELECT 'users.keykeeper_kem_private_key' AS place, uuid FROM users WHERE ${NOT_TYPE_2("keykeeper_kem_private_key")}`,
  `SELECT 'organizations.keykeeper_kem_private_key' AS place, uuid FROM organizations WHERE ${NOT_TYPE_2("keykeeper_kem_private_key")}`,
  `SELECT 'auth_requests.enc_key' AS place, uuid FROM auth_requests WHERE ${NOT_A_WRAP("enc_key")}`,
  `SELECT 'auth_requests.public_key' AS place, uuid FROM auth_requests WHERE substr(public_key, 1, 4) <> 'AQBR'`,
].join(" UNION ALL ");

/**
 * Every key in a server's database that isn't in its column's form (an RSA
 * wrap is one), as "<table.column> <row id>": a
 * SQLite file (`sqlite`), or a PostgreSQL database (`postgresql`, its URL),
 * read with psql. Null when there's no database to read (a SQLite file that
 * was never made, as a server that didn't start leaves).
 */
export function findRsaWraps(where) {
  if (where.postgresql) {
    const out = execFileSync(
      "psql",
      [
        "--no-psqlrc",
        "--quiet",
        "--tuples-only",
        "--no-align",
        "--field-separator= ",
        "--set",
        "ON_ERROR_STOP=1",
        "--dbname",
        where.postgresql,
        "--command",
        QUERY,
      ],
      { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] },
    );
    return out.split("\n").map((l) => l.trim()).filter(Boolean);
  }
  if (!fs.existsSync(where.sqlite)) {
    return null;
  }
  // Loaded here, as it's needed: node:sqlite warns that it's experimental.
  const { DatabaseSync } = process.getBuiltinModule("node:sqlite");
  const db = new DatabaseSync(where.sqlite, { readOnly: true });
  try {
    return db.prepare(QUERY).all().map((row) => `${row.place} ${row.uuid}`);
  } finally {
    db.close();
  }
}

/** The database a server uses: its DATABASE_URL (PostgreSQL or another server's SQLite file), or its own SQLite file. */
export function databaseOf(data, databaseUrl) {
  if (databaseUrl?.startsWith("sqlite://")) {
    return { sqlite: databaseUrl.slice("sqlite://".length) };
  }
  if (databaseUrl) {
    return { postgresql: databaseUrl };
  }
  return { sqlite: `${data}/db.sqlite3` };
}

/**
 * Scans a stopping server's database and notes what it finds for the run's
 * teardown. A scan that fails is noted too: the run can't say there are none.
 */
export function scanAsItStops(port, data, databaseUrl) {
  let found;
  try {
    found = findRsaWraps(databaseOf(data, databaseUrl));
  } catch (e) {
    found = [`couldn't be scanned: ${e.stderr?.toString().trim() || e.message}`];
  }
  if (found?.length) {
    fs.appendFileSync(REPORT, found.map((f) => `port ${port}: ${f}\n`).join(""));
  }
}
