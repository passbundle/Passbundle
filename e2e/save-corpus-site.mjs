// Stand-in sites for the save corpus (tests/save-corpus.spec.ts, DESIGN.md
// "Saving"). The fixture server hands every request for /save/... here, on
// whatever host it came for: the corpus gives each flow a site of its own
// (www.harbor-shop.test, id.birch-mail.test, ...), each its own base domain,
// so one flow's logins never match another's pages.
//
// - /save/<file>.html serves tests/fixtures/save-corpus/<file>.html, for GET
//   and POST. A page is a small template: {{name}} becomes the value the
//   request sent for the form field (or query parameter) of that name,
//   escaped, or nothing; {{error}} becomes the site's error after a refused
//   sign-in, or nothing.
// - /save/sign-in?next=<file>&again=<file> is where sign-in forms post: the
//   site's password decides. Right (or no password set for the site): the
//   next page. Wrong: the again page (the sign-in page) with an error in its
//   role="alert" box, as a 200, the way most sites answer.
// - /save/api/sign-in is the same for a single-page app's fetch, in JSON: 200
//   or 401.
// - /save/sign-up?next=<file>&again=<file> and /save/api/sign-up are where
//   sign-up forms send: the next page, unless the site turns sign-ups down
//   (its state's `refuse`), then the again page with an error, or a 409.
// - /save/api/remembered answers, two and a half seconds later, the username
//   a site remembers (its ?username=), as a site that fills it in itself
//   after the page loads.
// - /save/state?site=<host> is the tests' own door: POST {"password": "...",
//   "refuse": true} sets a site's password and whether it turns sign-ups
//   down, GET reads what the site was sent.
//
// Our own markup, as small as each pattern needs: no real site's code.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "tests", "fixtures", "save-corpus");

const sites = new Map();

function site(host) {
  if (!sites.has(host)) {
    sites.set(host, { password: null, refuse: false, signIns: [] });
  }
  return sites.get(host);
}

const escape = (s) =>
  String(s).replace(
    /[&<>"']/g,
    (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c],
  );

function send(res, status, body, type = "text/html; charset=utf-8") {
  res.writeHead(status, { "content-type": type, "cache-control": "no-store" });
  res.end(body);
}

function readBody(req) {
  return new Promise((resolve) => {
    let data = "";
    req.on("data", (chunk) => (data += chunk));
    req.on("end", () => resolve(data));
  });
}

/** A form's fields or a JSON body, as a Map. */
function fieldsOf(req, body) {
  const type = String(req.headers["content-type"] ?? "");
  if (type.includes("application/json")) {
    try {
      return new Map(Object.entries(JSON.parse(body || "{}")).map(([k, v]) => [k, String(v)]));
    } catch {
      return new Map();
    }
  }
  return new Map(new URLSearchParams(body));
}

/** A fixture file by name, only from the save corpus's folder. */
function fixture(name) {
  if (!/^[a-z0-9-]+\.html$/.test(name ?? "")) {
    return null;
  }
  const file = path.join(root, name);
  return fs.existsSync(file) ? fs.readFileSync(file, "utf8") : null;
}

function render(name, values, error = "") {
  const page = fixture(name);
  if (page == null) {
    return null;
  }
  return page.replace(/\{\{([a-z-]+)\}\}/g, (_, key) =>
    escape(key === "error" ? error : (values.get(key) ?? "")),
  );
}

/** Whether a sign-in with these fields works on the site: its password, or any when none is set. */
function signIn(host, fields) {
  const state = site(host);
  const ok = state.password == null || fields.get("password") === state.password;
  state.signIns.push({ at: Date.now(), username: fields.get("username") ?? null, ok });
  return ok;
}

/** Handles a request for the save corpus. Answers whether it did. */
export async function handleSaveCorpus(req, res) {
  const url = new URL(req.url, "https://x");
  if (!url.pathname.startsWith("/save/")) {
    return false;
  }
  const host = (req.headers.host ?? "").replace(/:\d+$/, "").toLowerCase();
  const body = req.method === "POST" ? await readBody(req) : (req.resume(), "");
  const fields = fieldsOf(req, body);
  for (const [key, value] of url.searchParams) {
    if (!fields.has(key)) {
      fields.set(key, value);
    }
  }

  if (url.pathname === "/save/state") {
    const name = url.searchParams.get("site") ?? "";
    if (req.method === "POST") {
      const { password, refuse } = JSON.parse(body || "{}");
      sites.set(name, {
        password: password == null ? null : String(password),
        refuse: refuse === true,
        signIns: [],
      });
      return (send(res, 200, "{}", "application/json"), true);
    }
    return (send(res, 200, JSON.stringify(site(name)), "application/json"), true);
  }

  if (url.pathname === "/save/sign-in" && req.method === "POST") {
    const ok = signIn(host, fields);
    const page = ok
      ? render(url.searchParams.get("next") ?? "welcome.html", fields)
      : render(url.searchParams.get("again") ?? "sign-in.html", fields, "That password isn't right. Try again.");
    return (page == null ? send(res, 404, "not found") : send(res, 200, page), true);
  }

  if (url.pathname === "/save/sign-up" && req.method === "POST") {
    const ok = !site(host).refuse;
    const page = ok
      ? render(url.searchParams.get("next") ?? "welcome.html", fields)
      : render(
          url.searchParams.get("again") ?? "signup-generated.html",
          fields,
          "That email address already has an account.",
        );
    return (page == null ? send(res, 404, "not found") : send(res, 200, page), true);
  }

  if (url.pathname === "/save/api/sign-up" && req.method === "POST") {
    const ok = !site(host).refuse;
    return (send(res, ok ? 200 : 409, JSON.stringify({ ok }), "application/json"), true);
  }

  if (url.pathname === "/save/api/sign-in" && req.method === "POST") {
    const ok = signIn(host, fields);
    return (send(res, ok ? 200 : 401, JSON.stringify({ ok }), "application/json"), true);
  }

  if (url.pathname === "/save/api/remembered") {
    await new Promise((resolve) => setTimeout(resolve, 2500));
    return (send(res, 200, JSON.stringify({ username: fields.get("username") ?? "" }), "application/json"), true);
  }

  const page = render(path.basename(url.pathname), fields);
  return (page == null ? send(res, 404, "not found") : send(res, 200, page), true);
}
