// The scan every server's database gets as it stops (rsa-wraps.mjs): it
// finds anything in a key column that isn't the form that column holds, not
// only RSA's types 3 to 6, so a wrap of another type, raw base64, or an empty
// recovery key fails the run too. Run here on a SQLite file of its own.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { expect, test } from "@playwright/test";

import { findRsaWraps } from "../../rsa-wraps.mjs";

const WRAP = `pq1.${"A".repeat(2380)}`;
const SEALED = "2.aXY=|Y3Q=|bWFj";

test("the scan finds every key that isn't in its column's form", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "keykeeper-rsa-wraps-"));
  const file = path.join(dir, "db.sqlite3");
  const { DatabaseSync } = process.getBuiltinModule("node:sqlite");
  const db = new DatabaseSync(file);
  try {
    db.exec(`
      CREATE TABLE users_organizations (uuid TEXT, akey TEXT NOT NULL, reset_password_key TEXT);
      CREATE TABLE users (uuid TEXT, keykeeper_kem_private_key TEXT);
      CREATE TABLE organizations (uuid TEXT, keykeeper_kem_private_key TEXT);
      CREATE TABLE emergency_access (uuid TEXT, key_encrypted TEXT);
      CREATE TABLE auth_requests (uuid TEXT, public_key TEXT NOT NULL, enc_key TEXT);
    `);
    const member = db.prepare(
      "INSERT INTO users_organizations (uuid, akey, reset_password_key) VALUES (?, ?, ?)",
    );
    // In their forms: a confirmed member, one waiting, one not enrolled.
    member.run("confirmed", WRAP, WRAP);
    member.run("waiting", "", null);
    member.run("not-enrolled", WRAP, null);
    // Not: RSA, another type, raw base64, and empty, in each column.
    member.run("akey-rsa", "4.AAAA", null);
    member.run("akey-type-2", SEALED, null);
    member.run("akey-capitals", `PQ1.${"A".repeat(2380)}`, null);
    member.run("recovery-rsa", WRAP, "4.AAAA");
    member.run("recovery-type-2", WRAP, SEALED);
    member.run("recovery-raw", WRAP, "AAAA");
    member.run("recovery-empty", WRAP, "");
    const sealed = (table: string) =>
      db.prepare(`INSERT INTO ${table} (uuid, keykeeper_kem_private_key) VALUES (?, ?)`);
    sealed("users").run("user-sealed", SEALED);
    sealed("users").run("user-none", null);
    sealed("users").run("user-rsa", "4.AAAA");
    sealed("users").run("user-wrap", WRAP);
    sealed("organizations").run("org-sealed", SEALED);
    sealed("organizations").run("org-raw", "AAAA");
    // Legacy contacts' keys (piece 5): a confirmed contact's wrap, none before
    // confirming, and not RSA or raw base64.
    const contact = db.prepare("INSERT INTO emergency_access (uuid, key_encrypted) VALUES (?, ?)");
    contact.run("contact-confirmed", WRAP);
    contact.run("contact-invited", null);
    contact.run("contact-rsa", "4.AAAA");
    contact.run("contact-raw", "AAAA");
    // Sign-in requests (piece 4): a hybrid request key, approved with a wrap
    // or not yet answered; not an RSA approval, nor an RSA request key.
    const KEY = `AQBR${"A".repeat(2220)}`;
    const request = db.prepare("INSERT INTO auth_requests (uuid, public_key, enc_key) VALUES (?, ?, ?)");
    request.run("request-approved", KEY, WRAP);
    request.run("request-waiting", KEY, null);
    request.run("request-rsa-approval", KEY, "4.AAAA");
    request.run("request-rsa-key", "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA", null);
  } finally {
    db.close();
  }
  try {
    expect(findRsaWraps({ sqlite: file })?.sort()).toEqual(
      [
        "users_organizations.akey akey-rsa",
        "users_organizations.akey akey-type-2",
        "users_organizations.akey akey-capitals",
        "users_organizations.reset_password_key recovery-rsa",
        "users_organizations.reset_password_key recovery-type-2",
        "users_organizations.reset_password_key recovery-raw",
        "users_organizations.reset_password_key recovery-empty",
        "users.keykeeper_kem_private_key user-rsa",
        "users.keykeeper_kem_private_key user-wrap",
        "organizations.keykeeper_kem_private_key org-raw",
        "emergency_access.key_encrypted contact-rsa",
        "emergency_access.key_encrypted contact-raw",
        "auth_requests.enc_key request-rsa-approval",
        "auth_requests.public_key request-rsa-key",
      ].sort(),
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
