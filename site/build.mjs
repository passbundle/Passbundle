// Builds passbundle.com into site/dist: each page in site/pages is wrapped in
// the shared layout, and everything in site/static is copied as is. No
// framework, nothing loaded from anyone else, which the privacy policy
// promises, and no scripts but our own: the light or dark switch, inline in
// every page (theme.mjs), and a page whose header has "script: tour" loads
// /tour.js. Run: node site/build.mjs
//
// Pages can use:
//   {{prices.premium}}, {{links.vault}}: values from site.json. An empty link
//     isn't live yet and becomes /download/ (check.mjs lists the empty ones,
//     and which of them --launch refuses). Any other empty value isn't
//     decided yet, and shows as a highlighted placeholder, which check.mjs
//     --launch refuses; it can't go inside a tag's attribute.
//     {{links.extensionZip|links.extension}} is the first of them that isn't
//     empty.
//   <x-if link="vault">...</x-if>: what's inside, only once that link is
//     filled in. <x-if not link="vault">...</x-if>: only until then.
//     <x-if link="vault" until="signup">...</x-if>: only once the first is
//     filled in and until the second is. That's the hosted vault open for
//     signing in before new accounts are, which is where pages say that new
//     accounts aren't open yet; <x-if link="signup"> is where they send
//     people to sign up. <x-if not link="invites" until="signup">: only
//     while both are empty. One can't go inside another.
//     links.invites counts only while links.vault is empty: that's the site
//     before the hosted server exists, with Request an invite (/invite/)
//     where Sign in and Create an account will be. Once links.vault is
//     filled in, pages read as if links.invites were empty.
//   <x-shot name="msp-console" alt="..." frame="desktop"></x-shot>: a
//     screenshot from static/shots, with its dark version in dark mode. Add
//     `eager` for one that's on screen when the page opens, and `class` to
//     style it. Until e2e/site-shots has made it, it's a placeholder the size
//     of its `frame` (desktop, popup, or panel), which check.mjs --launch
//     refuses.
//   <x-tile icon="console" tone="sapphire"></x-tile>: a tile tinted with its
//     tone, with a glyph from icons.mjs in that tone. Decorative: say what it
//     means beside it. `class` sizes it (small, large).
//   <x-art name="LockIcon"></x-art>: one of the apps' drawings from art/,
//     inline so it takes the page's colors.
//   <x-mark class="mini"></x-mark>: the logo's glossy tile with the lock, as
//     the apps draw PassBundle's mark in their screens. Decorative. `class`
//     sizes it (mini, big, app).
//   <x-part name="tour"></x-part>: parts/tour.html, a piece of a page kept
//     in its own file (its leading comment says how to use it). `first-only` hides
//     every .tour-part but the first until static/tour.js runs.
//
// A page's header can also have "only: invites": the page is built only
// while links.invites counts (above). Otherwise its address redirects to
// Download's Web card, so a link to it from before still lands somewhere.
//
// Pages in a folder get its address: pages/test/index.html is /test/, and
// pages/test/sign-in.html is /test/sign-in/. "layout: frame" is a page made
// to go inside an <iframe>: no header or footer, and its address may be
// framed by this site and by testPages.otherSite in site.json. An <iframe>
// on a page loads this site's own page or testPages.otherSite's, and the
// build lets that page's address frame them. Both are for the test pages
// (site/README.md, "Test pages"): every other page stays unframeable and
// frames nothing.
//
// Every page gets its title and description for search engines and link
// previews (Open Graph and Twitter cards, with social.png from card.mjs),
// and its canonical address on https://passbundle.com. The homepage also
// has the structured data for the company and the app (JSON-LD, which the
// browser never runs, so the CSP doesn't apply to it).
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { FEED_LINK, blogPages, feed, readBlog } from "./blog.mjs";
import { LOGO, SOCIAL, logo, socialCard } from "./card.mjs";
import { ICONS } from "./icons.mjs";
import { THEME_BUTTON, THEME_MENU_BUTTON, THEME_SCRIPT, themeable } from "./theme.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const pagesDir = path.join(here, "pages");
const partsDir = path.join(here, "parts");
const staticDir = path.join(here, "static");
const artDir = path.join(here, "art");
// --out <folder> builds into a new folder instead of dist: check.mjs builds
// the site again that way, to see that nothing depends on the build's clock.
const outAt = process.argv.indexOf("--out");
const dist = outAt === -1 ? path.join(here, "dist") : path.resolve(process.argv[outAt + 1]);
if (outAt !== -1 && fs.existsSync(dist)) throw new Error(`--out ${dist}: is there already, and the build would empty it`);
const site = JSON.parse(fs.readFileSync(path.join(here, "site.json"), "utf8"));
// Where the site lives: each page's canonical address, and the sitemap's.
const ORIGIN = "https://passbundle.com";

const MARK =
  "M4.5 13V8.5a8.5 8.5 0 0 1 17 0V13h-4V8.5a4.5 4.5 0 0 0-9 0V13ZM4.5 13h17a4.5 4.5 0 0 1 4.5 4.5V18H0v-.5A4.5 4.5 0 0 1 4.5 13ZM0 20h26v5H0ZM0 27h26v.5a4.5 4.5 0 0 1-4.5 4.5h-17A4.5 4.5 0 0 1 0 27.5Z";
// The logo: the solid emerald tile with the lock in white, then the name in
// lower case, two-tone, "pass" bold and "bundle" lighter (styles.css, .brand).
// Its accessible name is the link's, "PassBundle home".
const brandMark = `
      <span class="brand-tile" aria-hidden="true"><svg viewBox="0 0 26 32"><path fill-rule="evenodd" d="${MARK}"/></svg></span>
      <span class="brand-word" aria-hidden="true"><b>pass</b>bundle</span>`;
const GITHUB = "https://github.com/passbundle/Passbundle";
const YEAR = 2026;

const escape = (s) => s.replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;");

/** A page file starts with a comment block of "key: value" lines. */
function parse(file) {
  const raw = fs.readFileSync(file, "utf8");
  const match = raw.match(/^<!--\n([\s\S]*?)\n-->\n/);
  if (!match) throw new Error(`${file}: missing the header comment`);
  const meta = Object.fromEntries(
    match[1].split("\n").map((line) => {
      const i = line.indexOf(":");
      return [line.slice(0, i).trim(), line.slice(i + 1).trim()];
    }),
  );
  for (const key of ["title", "description"]) {
    if (!meta[key]) throw new Error(`${file}: missing ${key}`);
  }
  return { meta, body: raw.slice(match[0].length), file };
}

/** Width and height of a WebP image, from its header. */
function webpSize(file) {
  const b = fs.readFileSync(file);
  if (b.toString("ascii", 0, 4) !== "RIFF" || b.toString("ascii", 8, 12) !== "WEBP") {
    throw new Error(`${file}: not a WebP image`);
  }
  const chunk = b.toString("ascii", 12, 16);
  if (chunk === "VP8X") return [1 + b.readUIntLE(24, 3), 1 + b.readUIntLE(27, 3)];
  if (chunk === "VP8 ") return [b.readUInt16LE(26) & 0x3fff, b.readUInt16LE(28) & 0x3fff];
  if (chunk === "VP8L") {
    const bits = b.readUInt32LE(21);
    return [1 + (bits & 0x3fff), 1 + ((bits >> 14) & 0x3fff)];
  }
  throw new Error(`${file}: unknown WebP chunk ${chunk}`);
}

const attrs = (tag) =>
  Object.fromEntries([...tag.matchAll(/([a-z-]+)(?:="([^"]*)")?/g)].map(([, k, v]) => [k, v ?? ""]));

/** <x-shot>: a <picture> with the light and dark screenshots. Shots are 2x, so the size given is half. */
const placeholders = [];
const FRAMES = ["desktop", "popup", "panel"];
function shot(tag, file) {
  const a = attrs(tag);
  const shots = path.join(staticDir, "shots");
  if (!a.alt) throw new Error(`${file}: screenshot ${a.name} needs alt text`);
  const light = ["-light", ""].map((s) => `${a.name}${s}.webp`).find((f) => fs.existsSync(path.join(shots, f)));
  const cls = a.class ? ` ${a.class}` : "";
  if (!light) {
    // Not made yet: a box the shot's size, saying what goes there.
    const frame = a.frame ?? "desktop";
    if (!FRAMES.includes(frame)) throw new Error(`${file}: screenshot ${a.name} has an unknown frame ${frame}`);
    placeholders.push(`${path.basename(file)}: ${a.name}`);
    return `<span class="shot placeholder ${frame}${cls}" role="img" aria-label="${escape(a.alt)}"><mark class="todo">Screenshot to come: ${escape(a.name)}</mark></span>`;
  }
  const dark = `${a.name}-dark.webp`;
  const [w, h] = webpSize(path.join(shots, light));
  const source = fs.existsSync(path.join(shots, dark))
    ? `<source srcset="/shots/${dark}" media="(prefers-color-scheme: dark)">`
    : "";
  const loading = "eager" in a ? 'fetchpriority="high"' : 'loading="lazy" decoding="async"';
  return `<picture class="shot${cls}">${source}<img src="/shots/${light}" width="${w / 2}" height="${h / 2}" alt="${escape(a.alt)}" ${loading}></picture>`;
}

/** <x-tile>: a tinted tile with its glyph in the tone's color, decorative. */
const TONES = [
  "brand", "sapphire", "topaz", "amethyst", "turquoise", "onyx", "aquamarine", "garnet", "emerald", "ruby", "gold",
];
function tile(tag, file) {
  const { icon, tone, class: cls } = attrs(tag);
  if (!ICONS[icon]) throw new Error(`${file}: no icon ${icon} in icons.mjs`);
  if (!TONES.includes(tone)) throw new Error(`${file}: tile ${icon} has an unknown tone ${tone}`);
  return `<span class="tile ${tone}${cls ? ` ${cls}` : ""}" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" focusable="false"><path d="${ICONS[icon]}"/></svg></span>`;
}

/** <x-mark>: PassBundle's tile, decorative. */
function mark(tag) {
  const { class: cls } = attrs(tag);
  return `<span class="brand-tile${cls ? ` ${cls}` : ""}" aria-hidden="true"><svg viewBox="0 0 26 32" focusable="false"><path fill-rule="evenodd" d="${MARK}"/></svg></span>`;
}

/** <x-art>: an inline drawing, decorative. */
function art(tag, file) {
  const { name, class: cls } = attrs(tag);
  const svgFile = path.join(artDir, `${name}.svg`);
  if (!fs.existsSync(svgFile)) throw new Error(`${file}: no drawing ${name}`);
  return fs
    .readFileSync(svgFile, "utf8")
    .trim()
    .replace(/^<svg /, `<svg class="art${cls ? ` ${cls}` : ""}" aria-hidden="true" focusable="false" `);
}

// Sign-up is on the hosted vault, so its link means nothing without the
// vault's, and the pages count on that: <x-if link="signup"> stands for both.
if (site.links.signup !== "" && site.links.vault === "") {
  throw new Error("site.json: links.signup is filled in and links.vault isn't. Fill in links.vault too, or empty links.signup.");
}
if (typeof site.legalName !== "string" || site.legalName === "") throw new Error("site.json: legalName, the company's legal name, is missing");
// Before the hosted server exists, links.invites is where Request an invite
// leads: an email to us for now (mailto:), or a page of ours later. It counts
// only while links.vault is empty; after that, Sign in and sign-up follow
// links.vault and links.signup as before, whatever it says.
if (typeof site.links.invites !== "string") throw new Error("site.json: links.invites is missing (empty is fine)");
if (site.links.invites !== "" && !/^(mailto:[^@?\s]+@[^?\s]+|https:\/\/\S+)$/.test(site.links.invites.split("?")[0])) {
  throw new Error("site.json: links.invites has to be a mailto: address or an https:// link");
}
// The test pages' other site: a look-alike of a framed sign-in comes from
// there, to show the extension doesn't fill this site's login into another
// site's frame. Our own address on Cloudflare (a different site from
// passbundle.com, since pages.dev is a public suffix), never anyone else's.
const otherSite = site.testPages?.otherSite;
if (typeof otherSite !== "string" || !/^https:\/\/[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(otherSite)) {
  throw new Error('site.json: testPages.otherSite has to be an https:// origin, like "https://passbundle.pages.dev"');
}
if (otherSite === ORIGIN) throw new Error("site.json: testPages.otherSite has to be another site than passbundle.com");
const invites = site.links.vault === "" && site.links.invites !== "";
const values = { ...site, links: { ...site.links, invites: invites ? site.links.invites : "" } };
// The date the first year ends, for the price lock, written out as the
// pages say it: "December 31, 2027". Empty until it's decided, which shows
// as a highlighted placeholder that check.mjs --launch refuses.
const MONTHS = "January|February|March|April|May|June|July|August|September|October|November|December";
if (typeof site.offers?.firstYearEnds !== "string") throw new Error("site.json: offers.firstYearEnds is missing (empty is fine)");
if (site.offers.firstYearEnds !== "" && !new RegExp(`^(${MONTHS}) ([1-9]|[12]\\d|3[01]), 20\\d\\d$`).test(site.offers.firstYearEnds)) {
  throw new Error('site.json: offers.firstYearEnds has to be a date like "December 31, 2027"');
}

/**
 * {{key}}: the value from site.json. An empty link isn't live yet and
 * becomes /download/; any other empty value isn't decided yet and becomes a
 * highlighted placeholder naming it, which can't go inside an attribute.
 */
function value(keys, file, html, at) {
  for (const key of keys.split("|")) {
    const v = key.split(".").reduce((o, k) => (o == null ? undefined : o[k]), values);
    if (typeof v !== "string") throw new Error(`${file}: no {{${key}}} in site.json`);
    if (v !== "") return v;
    if (key.startsWith("links.")) continue;
    if (html.lastIndexOf("<", at) > html.lastIndexOf(">", at)) throw new Error(`${file}: {{${key}}} is empty in site.json, and a placeholder can't go inside a tag`);
    return `<mark class="todo">To come: ${key} in site.json</mark>`;
  }
  return "/download/";
}

/**
 * <x-if link="vault">: its contents once that link is filled in; with `not`,
 * until then. With until="signup" as well, only while that one is empty.
 */
function when(tag, inner, file) {
  const a = attrs(tag);
  const filled = (key) => {
    if (typeof values.links[key] !== "string") throw new Error(`${file}: <x-if> needs a link from site.json, like link="vault"`);
    return values.links[key] !== "";
  };
  if (inner.includes("<x-if")) throw new Error(`${file}: an <x-if> can't go inside another`);
  if ("until" in a && filled(a.until)) return "";
  return filled(a.link) === !("not" in a) ? inner : "";
}

/** <x-part>: a shared piece of a page, from parts/. */
function part(tag, file) {
  const a = attrs(tag);
  if (!/^[a-z-]+$/.test(a.name ?? "")) throw new Error(`${file}: <x-part> needs a name like tour`);
  const from = path.join(partsDir, `${a.name}.html`);
  if (!fs.existsSync(from)) throw new Error(`${file}: no parts/${a.name}.html`);
  let html = fs.readFileSync(from, "utf8").replace(/^<!--[\s\S]*?-->\s*/, "");
  if ("first-only" in a) {
    let seen = 0;
    html = html.replace(/<section class="tour-part"/g, (m) => (seen++ ? `${m} hidden` : m));
  }
  return html;
}

function expand(html, file) {
  return html
    .replace(/<x-part\b([^>]*)><\/x-part>/g, (_, t) => part(t, file))
    .replace(/<x-if\b([^>]*)>([\s\S]*?)<\/x-if>/g, (_, t, inner) => when(t, inner, file))
    .replace(/<x-shot\b([^>]*)><\/x-shot>/g, (_, t) => shot(t, file))
    .replace(/<x-art\b([^>]*)><\/x-art>/g, (_, t) => art(t, file))
    .replace(/<x-tile\b([^>]*)><\/x-tile>/g, (_, t) => tile(t, file))
    .replace(/<x-mark\b([^>]*)><\/x-mark>/g, (_, t) => mark(t))
    .replace(/\{\{\s*([\w.|]+)\s*\}\}/g, (_, k, at, html) => value(k, file, html, at));
}

// Six links: see it, what it does, who it's for, and what it costs. Demo is
// the homepage's demo, from any page. Download is the button beside them;
// Security, Help, and the rest are in the footer.
const NAV = [
  ["/#demo", "Demo"],
  ["/features/", "Features"],
  ["/personal/", "Personal"],
  ["/business/", "Business"],
  ["/msp/", "MSPs"],
  ["/pricing/", "Pricing"],
];

// What search engines and link previews show beside a page's title and
// description: the logo's tile (card.mjs), and on the homepage, who makes
// PassBundle and what it is. The legal name is site.json's.
const SOCIAL_ALT = "PassBundle's logo: a white lock on an emerald tile";
const jsonLd = (data) => `\n<script type="application/ld+json">${JSON.stringify(data).replace(/</g, "\\u003c")}</script>`;
const organization = {
  "@context": "https://schema.org",
  "@type": "Organization",
  "@id": `${ORIGIN}/#organization`,
  name: "PassBundle",
  legalName: site.legalName,
  description: `${site.legalName}, doing business as PassBundle.`,
  url: `${ORIGIN}/`,
  logo: `${ORIGIN}/${LOGO.file}`,
  sameAs: ["https://github.com/passbundle"],
};
const application = (description) => ({
  "@context": "https://schema.org",
  "@type": "SoftwareApplication",
  name: "PassBundle",
  url: `${ORIGIN}/`,
  description,
  applicationCategory: "SecurityApplication",
  operatingSystem: "Windows, macOS, Linux, Android",
  downloadUrl: `${ORIGIN}/download/`,
  license: ["https://www.gnu.org/licenses/gpl-3.0.html", "https://www.gnu.org/licenses/agpl-3.0.html"],
  offers: { "@type": "Offer", price: "0", priceCurrency: "USD" },
  publisher: { "@id": `${ORIGIN}/#organization` },
});

// The blog (blog.mjs): its posts, and the drafts this build leaves out. While
// no post is published, there's no /blog/, no feed, and no link to either.
const blog = readBlog(path.join(here, "blog"), parse);
const hasBlog = blog.posts.length > 0;

function layout({ meta, body, file, head = "" }, route) {
  // route is null for the 404 page, which has no address of its own.
  const title = route === "/" || meta.title.includes("PassBundle") ? meta.title : `${meta.title} · PassBundle`;
  if (meta.layout && !["wide", "frame"].includes(meta.layout)) throw new Error(`${file}: layout can only be "wide" or "frame"`);
  const kind = meta.layout ?? "doc";
  const current = (href) => (route?.startsWith(href) ? ' aria-current="page"' : "");
  const links = NAV.map(([href, label]) => `<a href="${href}"${current(href)}>${label}</a>`).join("\n        ");
  // "Sign in" goes to the hosted web vault (links.vault). Until that's
  // filled in, it goes to Download's Web card, which says when sign-in
  // opens, or, before the hosted server exists, it's Request an invite.
  const [signInHref, signInWords] = invites
    ? ["/invite/", "Request an invite"]
    : [site.links.vault || "/download/#web", "Sign in"];
  // Our own scripts only, by name, from static/: "script: tour" is /tour.js.
  if (meta.script && !/^[a-z-]+$/.test(meta.script)) throw new Error(`${file}: script must be a name like demo`);
  if (meta.script && !fs.existsSync(path.join(staticDir, `${meta.script}.js`))) throw new Error(`${file}: no static/${meta.script}.js`);
  const script = meta.script ? `\n<script src="/${meta.script}.js" defer></script>` : "";
  // "index: no" keeps one page out of search engines whatever site.json's
  // "indexed" says, and out of the sitemap. So does being the 404 page, which
  // has no address of its own either.
  if (meta.index && meta.index !== "no") throw new Error(`${file}: index can only be "no"`);
  const unlisted = meta.index === "no" || route === null ? `\n<meta name="robots" content="noindex">` : "";
  // After its own address, the blog's feed, and what a page brings for its
  // head: a post's structured data.
  const address =
    (route === null ? "" : `\n<link rel="canonical" href="${ORIGIN}${route}">\n<meta property="og:url" content="${ORIGIN}${route}">`) +
    (hasBlog ? FEED_LINK : "") +
    head;
  const structured = route === "/" ? jsonLd(organization) + jsonLd(application(meta.description)) : "";
  // A page made to go in a frame has no header or footer of its own.
  const header = `<a class="skip" href="#main">Skip to content</a>
<header class="site-header">
  <div class="bar">
    <a class="brand" href="/" aria-label="PassBundle home">${brandMark}
    </a>
    <nav class="nav" aria-label="Main">
        ${links}
    </nav>
    ${THEME_BUTTON}
    <div class="header-actions">
      <a class="login" href="${signInHref}">${signInWords}</a>
      <a class="button primary small" href="/download/">Download</a>
    </div>
    <details class="menu">
      <summary><span class="menu-word">Menu</span><svg class="menu-icon" viewBox="0 0 20 20" aria-hidden="true" focusable="false"><path d="M3 5h14M3 10h14M3 15h14"/></svg></summary>
      <nav aria-label="Menu">
        ${links}
        <a href="${signInHref}">${signInWords}</a>
        ${THEME_MENU_BUTTON}
        <a class="button primary" href="/download/">Download</a>
      </nav>
    </details>
  </div>
</header>
`;
  const footer = `<footer class="site-footer">
  <div class="bar footer-grid">
    <div class="footer-brand">
      <a class="brand" href="/" aria-label="PassBundle home">${brandMark}
      </a>
      <p>The password manager for MSPs and every client they look after, for businesses with their own IT, and for everyone at home.</p>
      <p>PassBundle is free and open-source software. The apps, browser extension, and web vault are licensed under the GNU GPLv3, and the server under the GNU AGPLv3.</p>
      <p class="quiet">This site has no cookies and no trackers, and loads nothing from anyone else.</p>
    </div>
    <nav aria-label="Product">
      <h2>Product</h2>
      <a href="/personal/">Personal and families</a>
      <a href="/business/">Business</a>
      <a href="/msp/">For MSPs</a>
      <a href="/#demo">Demo</a>
      <a href="/features/">Features</a>
      <a href="/pricing/">Pricing</a>
      <a href="/download/">Download</a>
    </nav>
    <nav aria-label="Resources">
      <h2>Resources</h2>
      <a href="/switch/">Switch to PassBundle</a>
      <a href="/help/">Help</a>
      <a href="/security/">Security</a>
      <a href="${GITHUB}">Source code</a>
    </nav>
    <nav aria-label="Company">
      <h2>Company</h2>
      <a href="/contact/">Contact</a>${hasBlog ? `\n      <a href="/blog/">Blog</a>` : ""}
      <a href="/partners/">Partners</a>
      <a href="/privacy/">Privacy</a>
      <a href="/terms/">Terms</a>
    </nav>
  </div>
  <div class="bar legal">
    <p>© ${YEAR} ${escape(site.legalName)}, doing business as PassBundle. Built on the open-source Bitwarden clients and Vaultwarden. PassBundle isn't affiliated with Bitwarden, Inc. Bitwarden is a trademark of Bitwarden, Inc.</p>
  </div>
</footer>
`;
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<script>${THEME_SCRIPT}</script>
<title>${escape(title)}</title>
<meta name="description" content="${escape(meta.description)}">${unlisted}
<meta name="theme-color" content="#FAFAF8" media="(prefers-color-scheme: light)">
<meta name="theme-color" content="#0B0D0E" media="(prefers-color-scheme: dark)">
<meta name="color-scheme" content="light dark">
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="preload" href="/fonts/google-sans-flex-latin.woff2" as="font" type="font/woff2" crossorigin>
<link rel="stylesheet" href="/styles.css">${address}
<meta property="og:type" content="website">
<meta property="og:site_name" content="PassBundle">
<meta property="og:locale" content="en_US">
<meta property="og:title" content="${escape(meta.title)}">
<meta property="og:description" content="${escape(meta.description)}">
<meta property="og:image" content="${ORIGIN}/${SOCIAL.file}">
<meta property="og:image:width" content="${SOCIAL.width}">
<meta property="og:image:height" content="${SOCIAL.height}">
<meta property="og:image:alt" content="${escape(SOCIAL_ALT)}">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:image:alt" content="${escape(SOCIAL_ALT)}">${structured}${script}
</head>
<body>
${kind === "frame" ? "" : header}<main id="main" class="${kind}">
${kind === "wide" ? expand(body.trim(), file) : `<div class="paper">\n${expand(body.trim(), file)}\n</div>`}
</main>
${kind === "frame" ? "" : footer}</body>
</html>
`;
}

/**
 * pages/index.html is "/", pages/help.html is "/help/", pages/404.html stays
 * 404.html. In a folder: pages/test/index.html is "/test/", and
 * pages/test/sign-in.html is "/test/sign-in/".
 */
function routeOf(rel) {
  const name = rel.replace(/\.html$/, "");
  if (!/^([a-z0-9-]+\/)*[a-z0-9-]+$/.test(name)) throw new Error(`pages/${rel}: a page's file and folder names are lower case, digits, and hyphens`);
  if (name === "index") return "/";
  if (name === "404") return null;
  if (name.endsWith("/index")) return `/${name.slice(0, -"index".length)}`;
  return `/${name}/`;
}

function copyDir(from, to) {
  fs.mkdirSync(to, { recursive: true });
  for (const entry of fs.readdirSync(from, { withFileTypes: true })) {
    const src = path.join(from, entry.name);
    const dst = path.join(to, entry.name);
    if (entry.isDirectory()) copyDir(src, dst);
    else fs.copyFileSync(src, dst);
  }
}

fs.rmSync(dist, { recursive: true, force: true });
copyDir(staticDir, dist);

// The light or dark button: every dark-mode rule also answers to the
// visitor's pick (theme.mjs), and the CSP allows the inline theme script by
// its hash and nothing else inline.
const cssFile = path.join(dist, "styles.css");
fs.writeFileSync(cssFile, themeable(fs.readFileSync(cssFile, "utf8")));
const themeHash = crypto.createHash("sha256").update(THEME_SCRIPT).digest("base64");
const headersFile = path.join(dist, "_headers");
let headers = fs.readFileSync(headersFile, "utf8");
if (headers.split("script-src 'self';").length !== 2) throw new Error("_headers: expected one script-src 'self'; in the CSP");
headers = headers.replace("script-src 'self';", `script-src 'self' 'sha256-${themeHash}';`);
// Search engines follow "indexed" in site.json. While it's false, every path
// is served with X-Robots-Tag: noindex. The rest is below, with the pages.
if (typeof site.indexed !== "boolean") throw new Error('site.json: "indexed" has to be true or false');
if (!site.indexed) {
  if (headers.split("\n/*\n").length !== 2) throw new Error("_headers: expected one /* block, for every path");
  headers = headers.replace("\n/*\n", "\n/*\n  X-Robots-Tag: noindex\n");
}
// The CSP for every path, which pages with frames and pages made to go in
// them (below) start from.
const baseCsp = headers.match(/^\/\*\n(?:[ \t]+.*\n)*?[ \t]+Content-Security-Policy: (.+)$/m)?.[1];
if (!baseCsp || !baseCsp.endsWith("frame-ancestors 'none'") || baseCsp.includes("frame-src")) {
  throw new Error("_headers: expected the /* block's CSP to end with frame-ancestors 'none', and to have no frame-src");
}
for (const made of ["robots.txt", "sitemap.xml", SOCIAL.file, LOGO.file]) {
  if (fs.existsSync(path.join(dist, made))) throw new Error(`static/${made}: the build writes this file`);
}
// The pictures for link previews and the homepage's structured data.
fs.writeFileSync(path.join(dist, SOCIAL.file), socialCard(MARK));
fs.writeFileSync(path.join(dist, LOGO.file), logo(MARK));
const routes = [];
const redirects = [];
let pages = 0;
// What each page frames (its route, and the sources its <iframe>s load
// from), the pages made to go in a frame, and the pages the <iframe>s load.
const framing = new Map();
const frameRoutes = new Set();
const framed = new Map();
const pageFiles = fs
  .readdirSync(pagesDir, { recursive: true })
  .map((f) => String(f).split(path.sep).join("/"))
  .filter((f) => f.endsWith(".html"))
  .sort();
for (const rel of pageFiles) {
  const route = routeOf(rel);
  const page = parse(path.join(pagesDir, rel));
  // "only: invites": built only while links.invites counts. Otherwise its
  // address goes to Download's Web card, which says how to sign in then.
  if (page.meta.only && page.meta.only !== "invites") throw new Error(`${page.file}: only can only be "invites"`);
  if (page.meta.only === "invites" && !invites) {
    const from = route.replace(/\/$/, "");
    redirects.push(`${from} /download/#web 302`, `${from}/ /download/#web 302`);
    continue;
  }
  const html = layout(page, route);
  if (page.meta.layout === "frame") frameRoutes.add(route);
  // An <iframe> loads one of this site's pages made to go in a frame, from
  // this site or from testPages.otherSite, which serves the same files.
  const sources = new Set();
  for (const [, src] of html.matchAll(/<iframe\b[^>]*\ssrc="([^"]*)"/g)) {
    const from = src.startsWith("/") ? "'self'" : src.startsWith(`${otherSite}/`) ? otherSite : null;
    if (!from || route == null) throw new Error(`${page.file}: an <iframe> can only load this site's pages, or testPages.otherSite's: ${src}`);
    sources.add(from);
    framed.set(from === "'self'" ? src : src.slice(otherSite.length), page.file);
  }
  if (html.split("<iframe").length - 1 !== [...html.matchAll(/<iframe\b[^>]*\ssrc="/g)].length) throw new Error(`${page.file}: every <iframe> needs a src`);
  if (sources.size > 0) framing.set(route, sources);
  const out = route == null ? path.join(dist, "404.html") : path.join(dist, route, "index.html");
  fs.mkdirSync(path.dirname(out), { recursive: true });
  fs.writeFileSync(out, html);
  if (route != null && page.meta.index !== "no") routes.push(route);
  pages++;
}
// Pages with frames may load them, and pages made to go in a frame may be
// framed by this site and by testPages.otherSite (and its other addresses,
// such as the preview's). Each gets the CSP for every path with that one
// directive changed, detached and set again: Cloudflare joins two of one
// header with a comma, and a browser then enforces both. Every other page
// keeps frame-ancestors 'none' and loads no frames (default-src 'none').
for (const [src, file] of framed) {
  if (!frameRoutes.has(src.split(/[?#]/)[0])) throw new Error(`${file}: an <iframe> loads ${src}, which isn't a page with "layout: frame"`);
}
const frameBlocks = [
  ...[...framing].map(([route, sources]) => [route, `${baseCsp}; frame-src ${[...sources].join(" ")}`, false]),
  ...[...frameRoutes].map((route) => [
    route,
    baseCsp.replace(/frame-ancestors 'none'$/, `frame-ancestors 'self' ${ORIGIN} ${otherSite} https://*.${new URL(otherSite).host}`),
    true,
  ]),
];
if (frameBlocks.length > 0) {
  headers += `\n# Pages with frames, and pages made to go in one (build.mjs, "layout: frame").\n`;
  for (const [route, csp, inFrame] of frameBlocks) {
    headers += `${route}\n  ! Content-Security-Policy\n${inFrame ? "  ! X-Frame-Options\n" : ""}  Content-Security-Policy: ${csp}\n\n`;
  }
}
fs.writeFileSync(headersFile, headers);
if (redirects.length > 0) {
  const redirectsFile = path.join(dist, "_redirects");
  const note = "# Pages that are built only before the hosted server exists (build.mjs, \"only: invites\").";
  fs.appendFileSync(redirectsFile, `${note}\n${redirects.join("\n")}\n`);
}
// The blog: the list, its posts, and the feed. Their days go in the sitemap.
const changed = new Map();
const image = `${ORIGIN}/${SOCIAL.file}`;
for (const post of blogPages(blog.posts, { escape, jsonLd, origin: ORIGIN, organization, image })) {
  const out = path.join(dist, post.route, "index.html");
  fs.mkdirSync(path.dirname(out), { recursive: true });
  fs.writeFileSync(out, layout(post.page, post.route));
  routes.push(post.route);
  changed.set(post.route, post.changed);
  pages++;
}
if (hasBlog) fs.writeFileSync(path.join(dist, "blog", "feed.xml"), feed(blog.posts, { expand, origin: ORIGIN }));
// robots.txt lets crawlers in either way. While the site isn't indexed they
// have to fetch a page to see its noindex header: turned away here, they'd
// never see it, and a search engine could still list an address it found
// linked somewhere else. Once the site is indexed, robots.txt also points at
// sitemap.xml, which lists every page but the 404 and those with "index: no".
if (site.indexed) {
  const lastmod = (route) => (changed.has(route) ? `<lastmod>${changed.get(route)}</lastmod>` : "");
  const urls = routes.sort().map((route) => `  <url><loc>${ORIGIN}${route}</loc>${lastmod(route)}</url>`);
  fs.writeFileSync(
    path.join(dist, "sitemap.xml"),
    `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${urls.join("\n")}\n</urlset>\n`,
  );
  fs.writeFileSync(path.join(dist, "robots.txt"), `User-agent: *\nAllow: /\n\nSitemap: ${ORIGIN}/sitemap.xml\n`);
} else {
  fs.writeFileSync(path.join(dist, "robots.txt"), "User-agent: *\nAllow: /\n");
}
console.log(`built ${pages} pages into ${path.relative(process.cwd(), dist) || dist}`);
if (placeholders.length > 0) {
  console.log(`screenshots not made yet, shown as placeholders (${placeholders.length}):\n  ${placeholders.join("\n  ")}`);
}
if (blog.drafts.length > 0) console.log(`blog drafts, not built (${blog.drafts.length}):\n  ${blog.drafts.join("\n  ")}`);
