// check.mjs's part for the blog (blog.mjs): what the build wrote against the
// posts in site/blog, read again here rather than taken from the build.
// Nothing of a draft is on the site; every post has its page, its place in
// the list, its structured data, its sitemap date, and its item in the feed;
// the feed is XML a reader can take, reads in full away from the site, and
// comes out the same from a build on any other day.
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const FEED = "/blog/feed.xml";
const MONTHS = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];
const ENTITIES = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'" };
const unescape = (s) => s.replace(/&(amp|lt|gt|quot|apos);/g, (_, e) => ENTITIES[e]);
const words = (html) => unescape(html.replace(/<(?:"[^"]*"|'[^']*'|[^'">])*>/g, " ")).replace(/\s+/g, " ").trim();

/** Reads XML, and throws on anything that isn't well formed. { name, attrs, children, text } */
export function parseXml(bytes) {
  const xml = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  const bad = xml.match(/[^\t\n\r\u0020-\uD7FF\uE000-\uFFFD\u{10000}-\u{10FFFF}]/u);
  if (bad) throw new Error(`a character XML doesn't allow, at ${bad.index}`);
  const name = "[A-Za-z_][\\w.-]*(?::[A-Za-z_][\\w.-]*)?";
  const value = `"[^"<]*"|'[^'<]*'`;
  const token = new RegExp(
    `<\\?(?<pi>${name})(?:\\s(?:(?!\\?>)[^])*)?\\?>|<!--(?:(?!--)[^])*-->|<!\\[CDATA\\[(?<cdata>(?:(?!\\]\\]>)[^])*)\\]\\]>|` +
      `</(?<close>${name})\\s*>|<(?<open>${name})(?<attrs>(?:\\s+${name}\\s*=\\s*(?:${value}))*)\\s*(?<empty>/?)>|(?<text>[^<]+)`,
    "uy",
  );
  const plain = (s, where) => {
    if (/&(?!(?:amp|lt|gt|quot|apos|#\d+|#x[\da-fA-F]+);)/.test(s) || s.includes("]]>")) throw new Error(`text that isn't escaped, ${where}`);
    return unescape(s);
  };
  const top = { name: "", attrs: {}, children: [], text: "", spaces: { xml: true } };
  const open = [top];
  while (token.lastIndex < xml.length) {
    const from = token.lastIndex;
    const line = `on line ${xml.slice(0, from).split("\n").length}`;
    const found = token.exec(xml)?.groups;
    if (!found) throw new Error(`markup that isn't XML, ${line}`);
    const node = open.at(-1);
    if (found.pi?.toLowerCase() === "xml" && from !== 0) throw new Error(`an XML declaration that isn't at the start, ${line}`);
    if (found.cdata != null || found.text != null) {
      const text = found.cdata ?? plain(found.text, line);
      if (node === top && (found.cdata != null || text.trim() !== "")) throw new Error(`text outside the document, ${line}`);
      node.text += text;
    } else if (found.close) {
      if (node.name !== found.close) throw new Error(`</${found.close}> where </${node.name}> belongs, ${line}`);
      open.pop();
    } else if (found.open) {
      if (node === top && top.children.length > 0) throw new Error(`a second document, ${line}`);
      const attrs = {};
      for (const [, key, quoted] of found.attrs.matchAll(new RegExp(`(${name})\\s*=\\s*(${value})`, "gu"))) {
        if (key in attrs) throw new Error(`${key} twice on one tag, ${line}`);
        attrs[key] = plain(quoted.slice(1, -1), line);
      }
      const spaces = { ...node.spaces };
      for (const key of Object.keys(attrs)) if (key.startsWith("xmlns:")) spaces[key.slice("xmlns:".length)] = true;
      for (const used of [found.open, ...Object.keys(attrs)]) {
        const [prefix, rest] = used.split(":");
        if (rest && prefix !== "xmlns" && !spaces[prefix]) throw new Error(`${used}, whose namespace isn't declared, ${line}`);
      }
      const child = { name: found.open, attrs, children: [], text: "", spaces };
      node.children.push(child);
      if (!found.empty) open.push(child);
    }
  }
  if (open.length > 1) throw new Error(`<${open.at(-1).name}> is never closed`);
  if (top.children.length === 0) throw new Error("there's nothing in it");
  return top.children[0];
}

/** The posts' files: what each says at its top. */
function sources(dir) {
  const names = fs.existsSync(dir) ? fs.readdirSync(dir).filter((f) => f.endsWith(".html")) : [];
  return names.map((name) => {
    const top = fs.readFileSync(path.join(dir, name), "utf8").match(/^<!--\n([\s\S]*?)\n-->/)[1];
    const get = (key) => top.match(new RegExp(`^${key}:[ \\t]*(.*)$`, "m"))?.[1].trim();
    return { name, route: `/blog/${name.replace(/\.html$/, "")}/`, title: get("title"), description: get("description"), date: get("date"), updated: get("updated"), draft: get("draft") != null };
  });
}

const textFiles = (dir) =>
  fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const p = path.join(dir, e.name);
    return e.isDirectory() ? textFiles(p) : /\.(html|xml|txt|css|js)$|^_/.test(e.name) ? [p] : [];
  });

/** The site built again as if on another day, so a feed that reads the clock comes out different. */
function builtAgain(here) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "passbundle-site-"));
  try {
    const clock = "const D = Date; globalThis.Date = class extends D { constructor(...a) { super(...(a.length ? a : [D.UTC(2001, 1, 3)])); } static now() { return D.UTC(2001, 1, 3); } };";
    const out = path.join(tmp, "dist");
    const run = spawnSync(process.execPath, ["--import", `data:text/javascript,${encodeURIComponent(clock)}`, path.join(here, "build.mjs"), "--out", out], { encoding: "utf8" });
    if (run.status !== 0) throw new Error(`build.mjs didn't build a second time: ${run.stderr}`);
    const feed = path.join(out, FEED);
    return fs.existsSync(feed) ? fs.readFileSync(feed) : null;
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

/** Adds what's wrong with the blog to problems, and returns a line that says what's on it. */
export function checkBlog({ here, dist, origin, pages, structuredData, sitemap, resolves, problems }) {
  const all = sources(path.join(here, "blog"));
  const posts = all.filter((p) => !p.draft).sort((a, b) => b.date.localeCompare(a.date) || a.route.localeCompare(b.route));
  const drafts = all.filter((p) => p.draft);
  const draftsLine = drafts.length > 0 ? `, and ${drafts.length} ${drafts.length === 1 ? "draft that isn't" : "drafts that aren't"} (${drafts.map((d) => d.name).join(", ")})` : "";

  for (const file of textFiles(dist)) {
    const text = unescape(fs.readFileSync(file, "utf8"));
    for (const draft of drafts) {
      if (text.includes(draft.route) || text.includes(draft.description)) problems.push(`${path.relative(dist, file)}: has something of the draft blog/${draft.name}`);
    }
  }
  const folder = path.join(dist, "blog");
  const built = fs.existsSync(folder) ? fs.readdirSync(folder, { withFileTypes: true }).filter((e) => e.isDirectory()).map((e) => `/blog/${e.name}/`) : [];
  for (const route of built) if (!posts.some((p) => p.route === route)) problems.push(`${route}: is on the site, and isn't a published post`);

  // Cloudflare's files, whether or not there's a post yet.
  const redirects = fs.readFileSync(path.join(dist, "_redirects"), "utf8");
  for (const from of ["/feed", "/rss", "/rss.xml"]) {
    if (!redirects.split("\n").includes(`${from} ${FEED} 301`)) problems.push(`_redirects: ${from} doesn't lead to ${FEED}`);
  }
  const headers = fs.readFileSync(path.join(dist, "_headers"), "utf8");
  if (!new RegExp(`^${FEED}\\n  Content-Type: text/xml; charset=utf-8$`, "m").test(headers)) problems.push(`_headers: ${FEED} isn't served as text/xml, which readers take and browsers show`);

  if (posts.length === 0) {
    if (fs.existsSync(folder)) problems.push("blog: no post is published, and there's a /blog/");
    for (const { rel, html } of pages) if (/href="\/blog\//.test(html)) problems.push(`${rel}: links to the blog, and no post is published`);
    if (sitemap?.includes("/blog/")) problems.push("sitemap.xml: lists the blog, and no post is published");
    return `blog: no published posts${draftsLine}, so the site has no /blog/, no feed, and no link to either`;
  }

  const page = new Map(pages.map(({ rel, html }) => [`/${rel.split(path.sep).join("/").replace(/index\.html$/, "")}`, html]));
  const today = new Date().toISOString().slice(0, 10);
  const spell = (iso) => `${MONTHS[Number(iso.slice(5, 7)) - 1]} ${Number(iso.slice(8))}, ${iso.slice(0, 4)}`;
  const time = (iso) => `<time datetime="${iso}">${spell(iso)}</time>`;
  for (const { name, date, updated } of posts) {
    for (const iso of [date, updated ?? date]) {
      const day = new Date(`${iso}T00:00:00Z`);
      if (Number.isNaN(day.getTime()) || day.toISOString().slice(0, 10) !== iso) problems.push(`blog/${name}: ${iso} isn't a real day`);
      else if (iso > today) problems.push(`blog/${name}: ${iso} is in the future`);
    }
  }

  // Every page says where the feed is, and has the blog in its footer, not
  // its header, which is full.
  for (const { rel, html } of pages) {
    const tags = html.match(/<link rel="alternate" type="application\/rss\+xml"[^>]*>/g) ?? [];
    if (tags.length !== 1 || !tags[0].includes(`href="${FEED}"`)) problems.push(`${rel}: needs one <link rel="alternate"> to the feed`);
    const footer = html.match(/<footer[\s\S]*?<\/footer>/)?.[0];
    if (footer && !footer.includes('<a href="/blog/">Blog</a>')) problems.push(`${rel}: has no Blog link in its footer`);
    if (html.match(/<header[\s\S]*?<\/header>/)?.[0].includes('href="/blog/"')) problems.push(`${rel}: has the blog in its header, which is full`);
  }

  // The list: every post, newest first, each with its day and description.
  const list = (page.get("/blog/") ?? "").match(/<main[\s\S]*<\/main>/)?.[0] ?? "";
  if (!list.includes(`<a href="${FEED}">RSS feed</a>`)) problems.push("blog/index.html: has no RSS feed link to see");
  const entries = list.split("<h2>").slice(1);
  if (entries.map((e) => e.match(/<a href="([^"]+)">/)?.[1]).join(" ") !== posts.map((p) => p.route).join(" ")) {
    problems.push("blog/index.html: doesn't list every post, newest first");
  } else {
    posts.forEach((p, i) => {
      for (const [what, has] of [["title", words(entries[i]).startsWith(p.title)], ["date", entries[i].includes(time(p.date))], ["description", words(entries[i]).includes(p.description)]]) {
        if (!has) problems.push(`blog/index.html: ${p.route} is listed without its ${what}`);
      }
    });
  }

  // Each post's page, its structured data, and its date in the sitemap.
  const texts = new Map();
  posts.forEach((p, i) => {
    const rel = `${p.route.slice(1)}index.html`;
    const html = page.get(p.route);
    if (html == null) return problems.push(`${rel}: isn't built, and the post is published`);
    const main = html.match(/<main[\s\S]*<\/main>/)?.[0] ?? "";
    const meta = main.match(/<p class="meta">([\s\S]*?)<\/p>/)?.[1];
    if (meta !== `${time(p.date)}${p.updated ? `, updated ${time(p.updated)}` : ""}`) problems.push(`${rel}: doesn't say its date`);
    for (const [way, other] of [["prev", posts[i + 1]], ["next", posts[i - 1]]]) {
      if (main.match(new RegExp(`<a href="([^"]+)" rel="${way}">`))?.[1] !== other?.route) problems.push(`${rel}: its ${way} link should be ${other?.route ?? "missing"}`);
    }
    texts.set(p.route, words(main.match(/<p class="meta">[\s\S]*?<\/p>([\s\S]*)<nav class="post-nav"/)?.[1] ?? ""));
    const data = structuredData.get(path.join(...rel.split("/"))) ?? [];
    const [d] = data;
    const us = (o) => o?.["@type"] === "Organization" && o.name === "PassBundle";
    if (data.length !== 1 || d["@type"] !== "BlogPosting" || d.headline !== p.title || d.description !== p.description || d.url !== `${origin}${p.route}` || d.datePublished !== p.date || d.dateModified !== (p.updated ?? p.date)) {
      problems.push(`${rel}: needs one BlogPosting in its structured data, with the post's title, description, address, and dates`);
    } else if (!us(d.author) || !us(d.publisher)) problems.push(`${rel}: its author and publisher have to be PassBundle`);
    if (sitemap != null && !sitemap.includes(`<loc>${origin}${p.route}</loc><lastmod>${p.updated ?? p.date}</lastmod>`)) problems.push(`sitemap.xml: doesn't have ${p.route} with its date`);
  });

  // The feed.
  const feedFile = path.join(dist, FEED);
  const bytes = fs.existsSync(feedFile) ? fs.readFileSync(feedFile) : null;
  const say = (why) => problems.push(`blog/feed.xml: ${why}`);
  if (bytes == null) say("isn't there");
  let rss = null;
  try {
    if (bytes) rss = parseXml(bytes);
  } catch (e) {
    say(`isn't well-formed XML: ${e.message}`);
  }
  if (rss) {
    const each = (node, name) => node.children.filter((c) => c.name === name);
    const text = (node, name) => (each(node, name).length === 1 ? each(node, name)[0].text : "");
    const [channel] = each(rss, "channel");
    if (rss.name !== "rss" || rss.attrs.version !== "2.0" || !channel) say("isn't RSS 2.0 with a channel");
    else {
      for (const name of ["title", "link", "description", "language", "lastBuildDate"]) if (!text(channel, name)) say(`its channel needs one ${name}`);
      if (text(channel, "link") !== `${origin}/blog/`) say(`its link should be ${origin}/blog/`);
      if (text(channel, "language") !== "en-us") say("its language should be en-us");
      const self = each(channel, "atom:link");
      if (rss.attrs["xmlns:atom"] !== "http://www.w3.org/2005/Atom" || self.length !== 1 || self[0].attrs.rel !== "self" || self[0].attrs.href !== `${origin}${FEED}`) say("needs one atom:link to itself, rel self");
      if (rss.attrs["xmlns:content"] !== "http://purl.org/rss/1.0/modules/content/") say("doesn't declare the content: namespace as RSS has it");
      const noon = (iso) => new Date(`${iso}T12:00:00Z`).toUTCString();
      const newest = posts.map((p) => p.updated ?? p.date).sort().at(-1);
      if (text(channel, "lastBuildDate") !== noon(newest)) say(`its lastBuildDate should be the day of the newest post or change, ${noon(newest)}`);

      const items = each(channel, "item");
      if (items.map((i) => text(i, "link")).join(" ") !== posts.map((p) => `${origin}${p.route}`).join(" ")) say("its items aren't the published posts, newest first");
      const guids = items.map((i) => text(i, "guid"));
      if (new Set(guids).size !== guids.length) say("two items have the same guid");
      for (const item of items) {
        const link = text(item, "link");
        const which = `the item ${link || "with no link"}`;
        for (const name of ["title", "link", "guid", "pubDate", "description", "content:encoded"]) if (!text(item, name).trim()) say(`${which} needs one ${name}`);
        if (!link.startsWith(`${origin}/`) || !resolves(link.slice(origin.length))) say(`${which} isn't a page on the site`);
        const post = posts.find((p) => `${origin}${p.route}` === link);
        if (!post) continue;
        if (text(item, "title") !== post.title || text(item, "description") !== post.description) say(`${which} has another title or description than its post`);
        if (text(item, "guid") !== link || each(item, "guid")[0]?.attrs.isPermaLink === "false") say(`${which}: its guid isn't its address, which never changes`);
        if (text(item, "pubDate") !== noon(post.date)) say(`${which}: its pubDate should be ${noon(post.date)}`);
        for (const name of ["author", "dc:creator"]) if (each(item, name).some((a) => a.text !== "PassBundle")) say(`${which} names an author who isn't PassBundle`);
        const whole = text(item, "content:encoded");
        if (words(whole) !== texts.get(post.route)) say(`${which} doesn't have the whole post`);
        for (const [tag] of whole.matchAll(/<[a-z](?:"[^"]*"|'[^']*'|[^'">])*>/gi)) {
          if (/^<script\b/i.test(tag)) say(`${which} has a script`);
          for (const [, name, quoted] of tag.matchAll(/\s(href|src|srcset|cite|poster|action|data)\s*=\s*("[^"]*"|'[^']*'|[^\s>]+)/gi)) {
            for (const url of quoted.replace(/^["']|["']$/g, "").split(/,\s+/)) {
              if (!/^(https?:\/\/|mailto:)/.test(url)) say(`${which} has an address that only works on the site: ${name}="${url}"`);
              else if (/^(src|srcset|poster|data)$/i.test(name) && !url.startsWith(`${origin}/`)) say(`${which} loads ${url}, which isn't ours`);
            }
          }
        }
      }
    }
    const again = builtAgain(here);
    if (!again?.equals(bytes)) say("comes out different when the site is built again");
  }
  return `blog: ${posts.length} published ${posts.length === 1 ? "post" : "posts"} and the feed${draftsLine}`;
}
