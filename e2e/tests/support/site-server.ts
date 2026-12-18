// The website, built (site/build.mjs) and served as Cloudflare Pages serves
// it, for the tests of its test pages (test-pages.spec.ts): each address's
// file, and the headers site/dist/_headers gives that address, by
// Cloudflare's rules for that file (every rule that matches, in order; a
// header set twice joined with a comma; "! Name" taking off one an earlier
// rule set). The CSP is what lets the test pages' frames load, and what
// keeps their forms from sending anything, so the tests see it as visitors
// do. Over HTTPS, with a throwaway certificate, on 127.0.0.1, for whichever
// host the browser asks for.
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import https from "node:https";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const siteDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../../site");
const dist = path.join(siteDir, "dist");
const corpus = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../fixtures/autofill");

/**
 * The path of a test page whose headers a corpus page can be served with,
 * to tell what the test pages' headers do from what their pages do
 * (test-pages.spec.ts): /corpus/simple-login.html?headers=test-pages.
 */
export const TEST_PAGE_HEADERS_FROM = "/test/sign-in/";

type Op = { detach: string } | { name: string; value: string };
type Rule = { matches: (host: string, pathname: string) => boolean; ops: Op[] };

const TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".webp": "image/webp",
  ".woff2": "font/woff2",
  ".txt": "text/plain; charset=utf-8",
  ".xml": "application/xml",
};

/** A rule's address as a test: a splat (*) is anything, a placeholder (:name) one part of the host (between dots) or of the path (between slashes). */
function addressMatcher(address: string): Rule["matches"] {
  const pattern = (part: string, placeholder: string) => {
    const escaped = part.replace(/[.+?^$|()[\]{}\\]/g, "\\$&");
    return new RegExp("^" + escaped.replace(/\*/g, ".*").replace(/:[A-Za-z]\w*/g, placeholder) + "$");
  };
  if (!address.startsWith("https://")) {
    const onPath = pattern(address, "[^/]+");
    return (_host, pathname) => onPath.test(pathname);
  }
  const slash = address.indexOf("/", "https://".length);
  const onHost = pattern(address.slice("https://".length, slash), "[^.]+");
  const onPath = pattern(address.slice(slash), "[^/]+");
  return (host, pathname) => onHost.test(host) && onPath.test(pathname);
}

function parseHeaders(text: string): Rule[] {
  const rules: Rule[] = [];
  for (const line of text.split("\n")) {
    const trimmed = line.trim();
    if (trimmed === "" || trimmed.startsWith("#")) continue;
    if (!/^\s/.test(line)) {
      rules.push({ matches: addressMatcher(trimmed), ops: [] });
      continue;
    }
    const rule = rules.at(-1);
    if (!rule) throw new Error(`_headers: a header before any address: ${trimmed}`);
    if (trimmed.startsWith("! ")) {
      rule.ops.push({ detach: trimmed.slice(2).trim().toLowerCase() });
    } else {
      const colon = trimmed.indexOf(":");
      rule.ops.push({ name: trimmed.slice(0, colon).trim().toLowerCase(), value: trimmed.slice(colon + 1).trim() });
    }
  }
  return rules;
}

function headersFor(rules: Rule[], host: string, pathname: string): Record<string, string> {
  const headers = new Map<string, string>();
  for (const rule of rules) {
    if (!rule.matches(host, pathname)) continue;
    for (const op of rule.ops) {
      if ("detach" in op) headers.delete(op.detach);
      else headers.set(op.name, headers.has(op.name) ? `${headers.get(op.name)}, ${op.value}` : op.value);
    }
  }
  return Object.fromEntries(headers);
}

export type SiteServer = { close: () => Promise<void> };

/** Builds the site and serves site/dist on 127.0.0.1 at `port`. */
export async function startSiteServer(port: number): Promise<SiteServer> {
  execFileSync(process.execPath, [path.join(siteDir, "build.mjs")], { stdio: "pipe" });
  const rules = parseHeaders(fs.readFileSync(path.join(dist, "_headers"), "utf8"));
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "keykeeper-site-"));
  const cert = path.join(tmp, "cert.pem");
  const key = path.join(tmp, "key.pem");
  execFileSync(
    "openssl",
    ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-keyout", key, "-out", cert, "-subj", "/CN=passbundle.com"],
    { stdio: "ignore" },
  );
  const server = https.createServer({ cert: fs.readFileSync(cert), key: fs.readFileSync(key) }, (req, res) => {
    const url = new URL(req.url ?? "/", "https://site.invalid");
    const host = (req.headers.host ?? "").replace(/:\d+$/, "").toLowerCase();
    req.resume();
    let pathname: string;
    try {
      pathname = decodeURIComponent(url.pathname);
    } catch {
      res.writeHead(400).end();
      return;
    }
    // A page of the autofill corpus, as the fixture server serves it (no
    // headers), or with exactly the headers a test page gets.
    if (pathname.startsWith("/corpus/")) {
      const page = path.join(corpus, path.basename(pathname));
      if (!fs.existsSync(page)) {
        res.writeHead(404).end();
        return;
      }
      const headers = url.searchParams.get("headers") === "test-pages" ? headersFor(rules, host, TEST_PAGE_HEADERS_FROM) : {};
      res.writeHead(200, { ...headers, "content-type": TYPES[".html"] });
      res.end(fs.readFileSync(page));
      return;
    }
    let file = path.join(dist, pathname);
    if (!file.startsWith(dist)) {
      res.writeHead(404).end();
      return;
    }
    if (pathname.endsWith("/")) {
      file = path.join(file, "index.html");
    } else if (fs.existsSync(path.join(file, "index.html"))) {
      // As Cloudflare does: a page's address ends with a slash.
      res.writeHead(308, { location: `${url.pathname}/${url.search}` }).end();
      return;
    }
    if (!fs.existsSync(file) || !fs.statSync(file).isFile()) {
      res.writeHead(404, { ...headersFor(rules, host, pathname), "content-type": TYPES[".html"] });
      res.end(fs.readFileSync(path.join(dist, "404.html")));
      return;
    }
    res.writeHead(200, {
      ...headersFor(rules, host, pathname),
      "content-type": TYPES[path.extname(file)] ?? "application/octet-stream",
    });
    res.end(fs.readFileSync(file));
  });
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, "127.0.0.1", () => resolve());
  });
  return {
    close: () =>
      new Promise<void>((resolve) => {
        server.closeAllConnections();
        server.close(() => {
          fs.rmSync(tmp, { recursive: true, force: true });
          resolve();
        });
      }),
  };
}
