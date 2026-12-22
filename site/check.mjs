// Checks the built site: every internal link and image resolves to a file,
// every path the PassBundle apps link to exists, nothing breaks the site's
// promises (no scripts but our own files, no em dashes), and every page has
// what search engines and link previews read. Run after build.mjs:
//   node site/check.mjs            the preview. Lists what's not filled in
//                                  yet: what blocks passbundle.com, and
//                                  what doesn't
//   node site/check.mjs --launch   also refuses what passbundle.com can't go
//                                  live without: highlighted placeholders,
//                                  an empty links.extensionZip, and an empty
//                                  links.vault, unless links.invites is
//                                  filled in (before the hosted server
//                                  exists, Request an invite stands in for
//                                  Sign in)
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { checkBlog } from "./blog-check.mjs";
import { THEME_SCRIPT } from "./theme.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, "dist");
const launch = process.argv.includes("--launch");
const ORIGIN = "https://passbundle.com";

// The apps' links to the website (brand.json's "website" plus upstream's
// paths, rewritten by the clients' brand/apply.mjs), the security.txt path,
// and the pages the site is built around.
const REQUIRED = [
  "/",
  "/personal/",
  "/business/",
  "/msp/",
  "/features/",
  "/pricing/",
  "/switch/",
  "/help/",
  "/privacy/",
  "/terms/",
  "/download/",
  "/contact/",
  "/browser-start/",
  "/security/",
  "/.well-known/security.txt",
];

function resolves(route) {
  const clean = route.split(/[?#]/)[0];
  const file = path.join(dist, clean);
  if (clean.endsWith("/")) return fs.existsSync(path.join(file, "index.html"));
  return fs.existsSync(file) && fs.statSync(file).isFile();
}

const problems = [];
for (const route of REQUIRED) {
  if (!resolves(route)) problems.push(`missing ${route}`);
}

function htmlFiles(dir) {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const p = path.join(dir, e.name);
    return e.isDirectory() ? htmlFiles(p) : e.name.endsWith(".html") ? [p] : [];
  });
}

const TEST_NOTICE = "A test page. Nothing you type is sent anywhere. Use made-up details.";
const frames = [];
let links = 0;
const todos = [];
const structuredData = new Map();
const pageMeta = [];
for (const file of htmlFiles(dist)) {
  const html = fs.readFileSync(file, "utf8");
  const rel = path.relative(dist, file);
  const urls = [...html.matchAll(/(?:href|src|srcset)="([^"]+)"/g)].map((m) => m[1]);
  for (const url of urls) {
    if (url.startsWith("#") || /^(https?:|mailto:)/.test(url)) continue;
    links++;
    if (!url.startsWith("/")) problems.push(`${rel}: relative link ${url}`);
    else if (!resolves(url)) problems.push(`${rel}: broken link ${url}`);
  }
  // Only our own scripts: files loaded with defer, and the theme script inline
  // (allowed by its hash in _headers). Nothing else inline, nothing from
  // anyone else. Structured data for search engines (JSON-LD) is inline
  // too, and isn't a script: the browser never runs it, so the CSP doesn't
  // apply to it. It has to be JSON.
  const scripts = html.match(/<script\b[^>]*>[\s\S]*?<\/script>/gi) ?? [];
  if (scripts.length !== (html.match(/<script\b/gi) ?? []).length) problems.push(`${rel}: has a script tag that isn't closed`);
  const structured = [];
  for (const tag of scripts) {
    if (tag === `<script>${THEME_SCRIPT}</script>`) continue;
    const data = tag.match(/^<script type="application\/ld\+json">([\s\S]*)<\/script>$/);
    if (data) {
      try {
        structured.push(JSON.parse(data[1]));
      } catch {
        problems.push(`${rel}: has structured data that isn't JSON`);
      }
      continue;
    }
    if (!/^<script src="\/[a-z-]+\.js" defer><\/script>$/.test(tag)) problems.push(`${rel}: has a script that isn't one of our own files: ${tag.slice(0, 60)}`);
  }
  if (structured.length > 0) structuredData.set(rel, structured);
  if (/\son[a-z]+=/i.test(html)) problems.push(`${rel}: has an inline event handler, which the site's CSP blocks`);
  if (/\sstyle="/i.test(html)) problems.push(`${rel}: has an inline style, which the site's CSP blocks`);
  if (/—/.test(html)) problems.push(`${rel}: has an em dash`);
  if (/\{\{|<x-/.test(html)) problems.push(`${rel}: has a placeholder build.mjs didn't fill in`);
  for (const [, text] of html.matchAll(/<mark class="todo">([\s\S]*?)<\/mark>/g)) todos.push(`${rel}: ${text}`);
  // QS10: the quantum-safe claim stays off the site until sharing, account
  // recovery, sign-in approvals, and legacy contacts are on the new keys
  // (quantum-safe pieces 1 to 5). Take this out in the change that adds it.
  if (/quantum/i.test(html.replace(/<script\b[\s\S]*?<\/script>/gi, ""))) problems.push(`${rel}: mentions quantum, which waits until quantum-safe pieces 1 to 5 ship (QS10)`);
  // The test pages (README, "Test pages") keep out of search engines, say at
  // the top that nothing typed is sent, and can't send anything: no form has
  // an action or a method, every form is the test pages' script's, and its
  // submit buttons start disabled, so without the script nothing can be
  // sent at all (the CSP's form-action 'none' refuses it too). No other
  // page has a form.
  const route = `/${rel.split(path.sep).join("/").replace(/index\.html$/, "")}`;
  if (route.startsWith("/test/")) {
    if (!html.includes('<meta name="robots" content="noindex">')) problems.push(`${rel}: a test page has to keep out of search engines ("index: no")`);
    if (html.match(/<main\b[^>]*>\s*(?:<div class="paper">\s*)?<p class="test-notice">([^<]*)<\/p>/)?.[1] !== TEST_NOTICE) {
      problems.push(`${rel}: a test page starts with <p class="test-notice">${TEST_NOTICE}</p>`);
    }
    if (/<form\b[^>]*\s(?:action|method)=/i.test(html)) problems.push(`${rel}: a test page's form has no action or method: its script handles it, and nothing is sent`);
    if (/<form\b/i.test(html) && !html.includes('<script src="/test-pages.js" defer></script>')) problems.push(`${rel}: has a form without the test pages' script (script: test-pages)`);
    for (const [tag] of html.matchAll(/<form\b[^>]*>/gi)) if (!/\sclass="test-form"/.test(tag)) problems.push(`${rel}: a test page's form is a test-form: ${tag}`);
    for (const [tag] of html.matchAll(/<button\b[^>]*\stype="submit"[^>]*>/gi)) if (!/\sdisabled[\s>]/.test(tag)) problems.push(`${rel}: a submit button on a test page starts disabled, for its script to turn on: ${tag}`);
  } else if (/<form\b/i.test(html)) {
    problems.push(`${rel}: has a form, and only the test pages have forms`);
  }
  for (const [, src] of html.matchAll(/<iframe\b[^>]*\ssrc="([^"]*)"/g)) frames.push({ rel, route, src });
  // A mailto: link whose words are an address writes to that address.
  for (const [, to, words] of html.matchAll(/<a\b[^>]*href="mailto:([^"?]+)[^"]*"[^>]*>([^<]*@[^<]*)<\/a>/g)) {
    if (decodeURIComponent(to) !== words.trim()) problems.push(`${rel}: a link says ${words.trim()} and writes to ${decodeURIComponent(to)}`);
  }
  pageMeta.push({ rel, html });
}

// The CSP allows the inline theme script by its hash, and nothing else inline.
const hash = crypto.createHash("sha256").update(THEME_SCRIPT).digest("base64");
if (!fs.readFileSync(path.join(dist, "_headers"), "utf8").includes(`script-src 'self' 'sha256-${hash}';`)) {
  problems.push("_headers: the CSP doesn't allow the theme script by its hash");
}

const site = JSON.parse(fs.readFileSync(path.join(here, "site.json"), "utf8"));

// Frames: a page may frame only this site's pages and testPages.otherSite's
// (the same files), its address's CSP lets it (frame-src), and the address
// of each page it frames lets this site and the other site frame it
// (frame-ancestors).
const headerBlocks = new Map();
{
  let current = null;
  for (const line of fs.readFileSync(path.join(dist, "_headers"), "utf8").split("\n")) {
    if (line.trim() === "" || line.trim().startsWith("#")) continue;
    if (!/^\s/.test(line)) headerBlocks.set((current = line.trim()), headerBlocks.get(line.trim()) ?? []);
    else if (current) headerBlocks.get(current).push(line.trim());
  }
}
const cspFor = (route) => (headerBlocks.get(route) ?? []).find((l) => l.startsWith("Content-Security-Policy:")) ?? "";
for (const { rel, route, src } of frames) {
  const other = site.testPages?.otherSite;
  const from = src.startsWith("/") ? "'self'" : other && src.startsWith(`${other}/`) ? other : null;
  if (!from) {
    problems.push(`${rel}: frames ${src}, which isn't this site's or testPages.otherSite's`);
    continue;
  }
  if (!new RegExp(`frame-src [^;]*${from.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}`).test(cspFor(route))) problems.push(`_headers: ${route} frames ${src}, and its CSP's frame-src doesn't allow ${from}`);
  const target = from === "'self'" ? src : src.slice(other.length);
  const ancestors = cspFor(target.split(/[?#]/)[0]).match(/frame-ancestors ([^;]*)/)?.[1] ?? "";
  if (!ancestors.includes("'self'") || !ancestors.includes(other) || !ancestors.includes(ORIGIN)) {
    problems.push(`_headers: ${target} is framed by ${route}, and its CSP's frame-ancestors doesn't allow this site and testPages.otherSite`);
  }
}

// Search engines: "indexed" in site.json decides, and what the build wrote
// for them has to agree with it. Not indexed is an X-Robots-Tag: noindex
// header on every path and no sitemap. Indexed is no such header, and a
// sitemap.xml that robots.txt points at, listing every page but the 404 and
// those that keep themselves out ("index: no" at the top of the page).
// robots.txt never turns crawlers away: one that's turned away never sees
// the noindex header, and the address can still be listed.
const noindex = /^\/\*\n(?:[ \t]+.*\n)*?[ \t]+X-Robots-Tag: noindex$/m.test(fs.readFileSync(path.join(dist, "_headers"), "utf8"));
const robots = fs.existsSync(path.join(dist, "robots.txt")) ? fs.readFileSync(path.join(dist, "robots.txt"), "utf8") : "";
const shut = /^Disallow: \/$/m.test(robots);
const sitemapFile = path.join(dist, "sitemap.xml");
const sitemap = fs.existsSync(sitemapFile) ? fs.readFileSync(sitemapFile, "utf8") : null;
let search;
if (site.indexed === false) {
  if (!noindex) problems.push("_headers: the site isn't indexed, and the block for every path has no X-Robots-Tag: noindex");
  if (shut) problems.push("robots.txt: the site isn't indexed, and this turns crawlers away, so they'd never see the noindex header");
  if (sitemap != null) problems.push("sitemap.xml: the site isn't indexed, so there shouldn't be one");
  search = `search engines: told not to index the site (site.json, "indexed": false)`;
} else if (site.indexed === true) {
  if (noindex) problems.push("_headers: the site is indexed, and this has X-Robots-Tag: noindex");
  if (shut || !/^Allow: \/$/m.test(robots)) problems.push("robots.txt: the site is indexed, and this doesn't allow everything");
  if (!robots.includes(`Sitemap: ${ORIGIN}/sitemap.xml`)) problems.push("robots.txt: doesn't point at the sitemap");
  const listed = [...(sitemap ?? "").matchAll(/<loc>([^<]+)<\/loc>/g)].map((m) => m[1]);
  const built = htmlFiles(dist)
    .filter((file) => !fs.readFileSync(file, "utf8").includes('<meta name="robots" content="noindex">'))
    .map((file) => path.relative(dist, file).split(path.sep).join("/"))
    .filter((rel) => rel !== "404.html")
    .map((rel) => `${ORIGIN}/${rel.replace(/index\.html$/, "")}`);
  if (sitemap == null) problems.push("sitemap.xml: the site is indexed, and there isn't one");
  else {
    for (const url of built) if (!listed.includes(url)) problems.push(`sitemap.xml: doesn't list ${url}`);
    for (const url of listed) if (!built.includes(url)) problems.push(`sitemap.xml: lists ${url}, which isn't a page`);
  }
  search = `search engines: may index the site, and robots.txt points them at sitemap.xml, ${listed.length} pages (site.json, "indexed": true)`;
} else {
  problems.push('site.json: "indexed" has to be true or false');
}

// What search engines and link previews read, on every page: a title and a
// description of its own, short enough to show whole (160 characters); and
// on every page but the 404, its canonical address on passbundle.com, the
// same address for Open Graph, and the preview picture, which has to be
// there. The homepage says who makes PassBundle and what it is, as
// structured data.
const titles = new Map();
const descriptions = new Map();
for (const { rel, html } of pageMeta) {
  const route = `/${rel.split(path.sep).join("/").replace(/index\.html$/, "")}`;
  const one = (re) => [...html.matchAll(re)].map((m) => m[1]);
  const [title] = one(/<title>([^<]*)<\/title>/g);
  const [description] = one(/<meta name="description" content="([^"]*)">/g);
  if (!title) problems.push(`${rel}: has no title`);
  if (!description) problems.push(`${rel}: has no description`);
  else if (description.length > 160) problems.push(`${rel}: its description is ${description.length} characters, and search engines show about 160`);
  for (const [seen, value, what] of [[titles, title, "title"], [descriptions, description, "description"]]) {
    if (value && seen.has(value)) problems.push(`${rel}: has the same ${what} as ${seen.get(value)}`);
    else if (value) seen.set(value, rel);
  }
  for (const tag of ["og:title", "og:description", "og:image", "og:image:alt", "og:type", "og:site_name"]) {
    if (one(new RegExp(`<meta property="${tag}" content="([^"]+)">`, "g")).length !== 1) problems.push(`${rel}: needs one ${tag}`);
  }
  if (one(/<meta name="twitter:card" content="([^"]+)">/g).join() !== "summary_large_image") problems.push(`${rel}: needs a twitter:card of summary_large_image`);
  for (const image of one(/<meta property="og:image" content="([^"]+)">/g)) {
    if (!image.startsWith(`${ORIGIN}/`) || !resolves(image.slice(ORIGIN.length))) problems.push(`${rel}: its preview picture ${image} isn't on the site`);
  }
  const canonical = one(/<link rel="canonical" href="([^"]+)">/g);
  const ogUrl = one(/<meta property="og:url" content="([^"]+)">/g);
  if (rel === "404.html") {
    if (canonical.length + ogUrl.length > 0) problems.push(`${rel}: has an address of its own, which a page that isn't there shouldn't`);
  } else {
    if (canonical.join() !== `${ORIGIN}${route}`) problems.push(`${rel}: its canonical address should be ${ORIGIN}${route}`);
    if (ogUrl.join() !== `${ORIGIN}${route}`) problems.push(`${rel}: its og:url should be ${ORIGIN}${route}`);
  }
}
const home = structuredData.get("index.html") ?? [];
const org = home.filter((d) => d["@type"] === "Organization");
const app = home.filter((d) => d["@type"] === "SoftwareApplication");
if (org.length !== 1 || org[0].legalName !== site.legalName || org[0].name !== "PassBundle") {
  problems.push("index.html: needs one Organization in its structured data, PassBundle with site.json's legalName");
}
if (app.length !== 1) problems.push("index.html: needs one SoftwareApplication in its structured data");
for (const rel of structuredData.keys()) {
  if (rel !== "index.html" && !/^blog[\\/][^\\/]+[\\/]/.test(rel)) problems.push(`${rel}: has structured data, which only the homepage and the blog's posts have`);
}

// The blog and its feed (blog-check.mjs).
const blog = checkBlog({ here, dist, origin: ORIGIN, pages: pageMeta, structuredData, sitemap, resolves, problems });

// Before the hosted server exists: links.invites, with links.vault empty,
// puts Request an invite where Sign in and Create an account will be, and
// passbundle.com can go live without links.vault. Once links.vault is
// filled in, links.invites isn't used.
const preServer = site.links.vault === "" && site.links.invites !== "";

// Links passbundle.com can go live without, because the pages read true
// while they're empty: with links.vault filled in and links.signup empty,
// they say new accounts aren't open yet and how to ask for one, the store
// listings arrive whenever each store approves the extension, and the
// unsigned Firefox zip's link falls back to the list of extension releases,
// each of which has it. Before the hosted server, links.vault can wait for
// it, and after, links.invites isn't needed. Any other empty link blocks:
// with both links.vault and links.invites empty, the site would have no way
// in, so that blocks too.
const CAN_WAIT = {
  signup: "new accounts: until then, with links.vault filled in, the pages say they aren't open yet and how to ask for one",
  chrome: "the Chrome Web Store listing",
  edge: "the Edge Add-ons listing",
  firefox: "the Firefox Add-ons listing",
  extensionFirefoxZip: "the unsigned Firefox zip: until then, Download links the extension's releases, where each has it",
  ...(preServer ? { vault: "the hosted web vault: until then, Request an invite stands in for Sign in (links.invites)" } : {}),
  ...(site.links.vault !== "" ? { invites: "not used: links.vault is filled in, so Sign in and sign-up follow it" } : {}),
};
const empty = Object.entries(site.links)
  .filter(([, v]) => v === "")
  .map(([k]) => k);
const blocking = [
  ...todos,
  ...empty
    .filter((k) => !(k in CAN_WAIT))
    .map((k) =>
      k === "invites"
        ? "site.json: links.invites is empty, and so is links.vault: fill in links.invites to go live before the hosted server exists, with Request an invite"
        : `site.json: links.${k} is empty`,
    ),
];
const waiting = empty.filter((k) => k in CAN_WAIT).map((k) => `site.json: links.${k} is empty (${CAN_WAIT[k]})`);

if (launch) problems.push(...blocking);
if (problems.length > 0) {
  console.error(problems.join("\n"));
  process.exit(1);
}
console.log(`site ok: ${REQUIRED.length} required paths, ${links} internal links, ${pageMeta.length} pages with their titles, descriptions, and previews`);
console.log(search);
console.log(blog);
if (preServer) console.log("before the hosted server: Request an invite stands in for Sign in, and leads to /invite/ (site.json, links.invites)");
else if (site.links.vault !== "" && site.links.invites !== "") console.log("links.invites isn't used: links.vault is filled in");
if (blocking.length > 0) {
  console.log(`blocks going live on passbundle.com (${blocking.length}):\n  ${blocking.join("\n  ")}`);
}
if (waiting.length > 0) {
  console.log(`not filled in, and doesn't block (${waiting.length}):\n  ${waiting.join("\n  ")}`);
}
