// Checks the work-or-personal test vectors (work-or-personal-v1.json) against
// a reader of the rule written out on its own, from DESIGN.md, "Work and
// personal", "One classifier". The extension and the web vault
// (passbundle-clients, libs/common/src/vault/keykeeper/work-or-personal.ts)
// and the apps' core (passbundle-apps, core/src/work_or_personal.rs) each
// answer every case from their own copy of the file; this keeps the file
// itself saying what the rule says, so the three can't agree on a mistake.
//
// Usage: node check-work-or-personal-vectors.mjs work-or-personal-v1.json

import { readFileSync } from "node:fs";

const file = process.argv[2];
if (!file) {
  console.error("usage: node check-work-or-personal-vectors.mjs <vectors.json>");
  process.exit(2);
}
const vectors = JSON.parse(readFileSync(file, "utf8"));

/** A name as typed: trimmed, lower case, without a leading "@" or trailing dots. */
function trimmed(value) {
  let d = String(value ?? "").trim().toLowerCase();
  if (d.startsWith("@")) {
    d = d.slice(1);
  }
  while (d.endsWith(".")) {
    d = d.slice(0, -1);
  }
  return d;
}

/**
 * A name as browsers read a website's host (WHATWG URL's domain to ASCII):
 * ASCII as it is; with other letters, its `xn--` form. Null for one it refuses.
 */
function ascii(name) {
  if (/^[\x00-\x7f]*$/.test(name)) {
    return name;
  }
  try {
    return new URL(`http://${name}/`).hostname;
  } catch {
    return null;
  }
}

function domain(value) {
  return ascii(trimmed(value)) ?? "";
}

function username(value) {
  return String(value ?? "").trim().toLowerCase();
}

/** The domain of a username that is an email address, or null. */
function emailDomain(name) {
  const at = name.indexOf("@");
  if (at <= 0 || at !== name.lastIndexOf("@")) {
    return null;
  }
  const d = domain(name.slice(at + 1));
  if (!d.includes(".") || d.startsWith(".") || /\s/.test(d)) {
    return null;
  }
  return d;
}

/**
 * A website's host as the address says it, or null for anything that isn't a
 * website: with "://", only http and https; without, the whole text is the
 * address, as long as any ":" in its name comes after a domain and before a
 * port, so "mailto:", "tel:", and "javascript:" aren't. The host is what comes
 * before the first "/", "\\", "?", or "#", without anything up to an "@" and
 * without a ":port"; an IPv6 address keeps its brackets. No URL parser for
 * this, so every app reads it the same.
 */
function hostText(uri) {
  let rest = String(uri ?? "").trim();
  const marker = rest.indexOf("://");
  if (marker >= 0) {
    const scheme = rest.slice(0, marker).toLowerCase();
    if (scheme !== "http" && scheme !== "https") {
      return null;
    }
    rest = rest.slice(marker + 3);
  } else if (!rest.startsWith("[")) {
    const before = rest.split(/[/\\?#]/)[0];
    const colon = before.indexOf(":");
    if (colon >= 0) {
      const name = before.slice(0, colon).split("@").pop();
      if (!name.includes(".") || !/^[0-9]*$/.test(before.slice(colon + 1))) {
        return null;
      }
    }
  }
  let h = rest.split(/[/\\?#]/)[0];
  const at = h.lastIndexOf("@");
  if (at >= 0) {
    h = h.slice(at + 1);
  }
  h = h.startsWith("[") && h.includes("]") ? h.slice(0, h.indexOf("]") + 1) : h.split(":")[0];
  h = trimmed(h);
  return h === "" ? null : h;
}

/** A website's host, in its `xn--` form, or null. */
function host(uri) {
  const h = hostText(uri);
  const a = h == null ? null : ascii(h);
  return a == null || a === "" ? null : a;
}

/** A website's host that has no `xn--` form: its login goes to the review. */
function unresolvable(uri) {
  const h = hostText(uri);
  return h != null && ascii(h) == null;
}

function matchesSite(h, d) {
  return h === d || h.endsWith(`.${d}`);
}

/** A host as the organization's items are compared by: without one leading "www.". */
function bare(h) {
  return h.startsWith("www.") ? h.slice(4) : h;
}

function classify(c) {
  const providers = new Set(vectors.personalProviders);
  const name = username(c.login.username);
  const workEmail = username(c.work.email);
  const orgDomains = new Set((c.work.orgDomains ?? []).map(domain).filter((d) => d !== ""));
  const workEmailDomain = emailDomain(workEmail);
  if (workEmailDomain != null && !providers.has(workEmailDomain)) {
    orgDomains.add(workEmailDomain);
  }
  const workNames = new Set((c.work.usernames ?? []).map(username).filter((u) => u !== ""));
  const personal = c.personal ?? null;
  const personalEmail = personal == null ? "" : username(personal.email);
  const personalNames = new Set(
    (personal?.usernames ?? []).map(username).filter((u) => u !== ""),
  );

  const work = [];
  const own = [];
  if ((c.login.uris ?? []).some(unresolvable)) {
    return "unsure";
  }
  const hosts = (c.login.uris ?? []).map(host).filter((h) => h != null);

  // Strong: the organization says the site is its own, or already keeps a
  // login for it. Work, whatever the username.
  const workSites = (c.work.workSites ?? []).map(domain).filter((d) => d !== "");
  if (hosts.some((h) => workSites.some((d) => matchesSite(h, d)))) {
    return "work";
  }
  const shared = new Set(
    (c.work.sharedWebsites ?? [])
      .map(host)
      .filter((h) => h != null)
      .map(bare),
  );
  if (hosts.some((h) => shared.has(bare(h)))) {
    return "work";
  }

  if (hosts.some((h) => [...orgDomains].some((d) => matchesSite(h, d)))) {
    work.push("website");
  }
  if (name !== "") {
    const at = emailDomain(name);
    if (workEmail !== "" && name === workEmail) {
      work.push("work email");
    }
    if (at != null && orgDomains.has(at)) {
      work.push("organization's email domain");
    }
    if (workNames.has(name) && !personalNames.has(name)) {
      work.push("used in work");
    }
    if (personalEmail !== "" && name === personalEmail) {
      own.push("personal email");
    }
    if (at != null && providers.has(at) && !orgDomains.has(at)) {
      own.push("personal email provider");
    }
    if (personalNames.has(name) && !workNames.has(name)) {
      own.push("used in personal");
    }
  }
  if (work.length > 0 && own.length === 0) {
    return "work";
  }
  if (own.length > 0 && work.length === 0) {
    return "personal";
  }
  return "unsure";
}

let failed = 0;
const names = new Set();
for (const c of vectors.cases) {
  if (names.has(c.name)) {
    console.error(`two cases named "${c.name}"`);
    failed++;
  }
  names.add(c.name);
  const answer = classify(c);
  if (answer !== c.expected) {
    console.error(`"${c.name}": expected ${c.expected}, the rule says ${answer}`);
    failed++;
  }
}
for (const p of vectors.personalProviders) {
  if (p !== domain(p)) {
    console.error(`personal provider "${p}" isn't written as a domain`);
    failed++;
  }
}
if (failed > 0) {
  console.error(`${failed} of ${vectors.cases.length} cases wrong`);
  process.exit(1);
}
console.log(`${vectors.cases.length} work-or-personal cases agree with the rule`);
