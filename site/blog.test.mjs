// The blog's build and checks, on a copy of the site with made-up posts, so
// they're tested while no post is published too. Each check in blog-check.mjs
// is shown failing: one thing in the built copy is broken, and check.mjs has
// to say so. Run: node --test site/blog.test.mjs
import assert from "node:assert/strict";
import { execFile, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, test } from "node:test";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "passbundle-blog-"));
after(() => fs.rmSync(tmp, { recursive: true, force: true }));
const site = path.join(tmp, "site");
const dist = path.join(site, "dist");
fs.cpSync(here, site, { recursive: true, filter: (from) => from !== path.join(here, "dist") });

const FEED = "blog/feed.xml";
const MIDDLE = "blog/second-post/index.html";
const POSTS = {
  "first-post": ["title: The first post", "description: What the first post is about.", "date: 2026-11-02"],
  "second-post": ["title: Folders & <tags> in a title", 'description: The second post, with "quotes" & more.', "date: 2026-11-20", "updated: 2026-12-01"],
  "third-post": ["title: The third post", "description: What the third post is about.", "date: 2026-11-20"],
  unfinished: ["title: An unfinished post", "description: Words only the draft has.", "date: 2026-11-30", "draft: yes"],
};
const BODY = `<p>See <a href="/help/">Help</a>, <a href="#more">more</a>, <a href="mailto:hello@passbundle.com">us</a>, and <a href="https://example.com/a?b=1&amp;c=2">a site</a>.</p>
<p><x-tile icon="console" tone="sapphire"></x-tile>A tile, and <code>&lt;a href="#as-typed"&gt; ]]&gt;</code>.</p>
<x-shot name="msp-console" alt="A screenshot"></x-shot>
<h2 id="more">More</h2>
<p>The end.</p>`;

const run = (script, ...args) => spawnSync(process.execPath, [path.join(site, script), ...args], { encoding: "utf8" });
/** Writes the copy's posts, with some replaced (null leaves one out), and builds it. */
function build(changes = {}, body = BODY) {
  fs.rmSync(path.join(site, "blog"), { recursive: true, force: true });
  fs.mkdirSync(path.join(site, "blog"));
  for (const [name, top] of Object.entries({ ...POSTS, ...changes })) {
    if (top) fs.writeFileSync(path.join(site, "blog", `${name}.html`), `<!--\n${top.join("\n")}\n-->\n${body}\n`);
  }
  return run("build.mjs");
}
const read = (file) => fs.readFileSync(path.join(dist, file), "utf8");
const passes = (result) => assert.equal(result.status, 0, result.stderr);

test("a blog with posts builds and passes", () => {
  passes(build());
  const result = run("check.mjs");
  passes(result);
  assert.match(result.stdout, /^blog: 3 published posts and the feed, and 1 draft that isn't \(unfinished\.html\)$/m);
  assert.equal(fs.existsSync(path.join(dist, "blog/unfinished")), false);
  assert.deepEqual([...read(FEED).matchAll(/<link>[^<]*\/blog\/([a-z-]+)\/<\/link>/g)].map((m) => m[1]), ["second-post", "third-post", "first-post"]);
});

test("the build says which drafts it skipped", () => {
  fs.rmSync(dist, { recursive: true });
  assert.match(run("build.mjs").stdout, /blog drafts, not built \(1\):\n {2}unfinished\.html/);
});

test("the feed's addresses are whole, and what's typed as code stays as typed", () => {
  const feed = read(FEED);
  for (const whole of ['<a href="https://passbundle.com/help/">', '<a href="https://passbundle.com/blog/second-post/#more">', 'src="https://passbundle.com/shots/msp-console-light.webp"', 'srcset="https://passbundle.com/shots/msp-console-dark.webp"', '&lt;a href="#as-typed"&gt;', "a?b=1&amp;c=2"]) {
    assert.ok(feed.includes(whole), whole);
  }
  assert.ok(!feed.includes("<svg"));
});

test("with only a draft, there's no blog and no link to one", () => {
  passes(build({ "first-post": null, "second-post": null, "third-post": null }));
  const result = run("check.mjs");
  passes(result);
  assert.match(result.stdout, /^blog: no published posts, and 1 draft/m);
  assert.equal(fs.existsSync(path.join(dist, "blog")), false);
  fs.mkdirSync(path.join(dist, "blog"));
  fs.appendFileSync(path.join(dist, "help/index.html"), '<a href="/blog/">Blog</a>');
  fs.writeFileSync(path.join(dist, "sitemap.xml"), read("sitemap.xml").replace("/help/", "/blog/"));
  const { stderr } = run("check.mjs");
  for (const why of [/there's a \/blog\//, /help.index\.html: links to the blog, and no post/, /sitemap\.xml: lists the blog/]) assert.match(stderr, why);
});

for (const [why, changes, message, body] of [
  ["a line it doesn't know, so a misspelled draft isn't published", { unfinished: [...POSTS.unfinished.slice(0, 3), "drafts: yes"] }, /a post has no "drafts"/],
  ["a draft that isn't yes", { unfinished: [...POSTS.unfinished.slice(0, 3), "draft: no"] }, /draft can only be "yes"/],
  ["an author", { "first-post": [...POSTS["first-post"], "author: Somebody"] }, /a post has no "author"/],
  ["no date", { "first-post": POSTS["first-post"].slice(0, 2) }, /date has to be a real day/],
  ["a day that isn't real", { "first-post": [...POSTS["first-post"].slice(0, 2), "date: 2026-02-30"] }, /date has to be a real day/],
  ["an updated before its date", { "first-post": [...POSTS["first-post"], "updated: 2026-11-01"] }, /updated is before date/],
  ["a name that can't be an address", { "First Post": POSTS["first-post"] }, /a post's file name is its address/],
  ["its own <h1>", {}, /writes a post's <h1>/, "<h1>Twice</h1>"],
  ["a script", {}, /a post has no scripts/, '<script src="/tour.js" defer></script>'],
  ["a link that's relative to the page", {}, /isn't a whole address/, '<p><a href="../help/">Help</a></p>'],
]) {
  test(`the build refuses a post with ${why}`, () => {
    const result = build(changes, body);
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, message);
  });
}

test("--out won't empty a folder that's there", () => {
  build();
  const keep = path.join(tmp, "keep");
  fs.mkdirSync(keep);
  assert.match(run("build.mjs", "--out", keep).stderr, /is there already/);
  assert.ok(fs.existsSync(keep));
});

test("a post dated tomorrow fails", () => {
  const tomorrow = new Date(Date.now() + 864e5).toISOString().slice(0, 10);
  passes(build({ "third-post": [...POSTS["third-post"].slice(0, 2), `date: ${tomorrow}`] }));
  assert.match(run("check.mjs").stderr, /blog\/third-post\.html: \S+ is in the future/);
});

// [what's broken, the file, what to replace, with what, what check.mjs says]
const swap = (from, to) => (text) => {
  const broken = text.replace(from, to);
  assert.notEqual(broken, text, `nothing to break: ${from}`);
  return broken;
};
const item = (from, to) => swap(new RegExp(`(<link>[^<]*/second-post/</link>[\\s\\S]*?)${from}`), `$1${to}`);
const BROKEN = [
  ["a draft's words on a page", "help/index.html", swap("</main>", "Words only the draft has.</main>"), /help.index\.html: has something of the draft blog\/unfinished\.html/],
  ["a draft's address in the sitemap", "sitemap.xml", swap("/help/", "/blog/unfinished/"), /sitemap\.xml: has something of the draft/],
  ["a page for a draft", "blog/unfinished/index.html", () => "<html></html>", /\/blog\/unfinished\/: is on the site, and isn't a published post/],
  ["a page without the feed's link", "404.html", swap(/<link rel="alternate"[^>]*>/, ""), /404\.html: needs one <link rel="alternate">/],
  ["a page without Blog in its footer", "pricing/index.html", swap('<a href="/blog/">Blog</a>', ""), /pricing.index\.html: has no Blog link in its footer/],
  ["Blog in the header", "pricing/index.html", swap('<a href="/features/">', '<a href="/blog/">Blog</a><a href="/features/">'), /pricing.index\.html: has the blog in its header/],
  ["no RSS feed link to see", "blog/index.html", swap(">RSS feed<", "><"), /has no RSS feed link to see/],
  ["the list out of order", "blog/index.html", swap(/(<h2><a href="\/blog\/second[\s\S]*?)(<h2>[\s\S]*?)(?=<h2>)/, "$2$1"), /doesn't list every post, newest first/],
  ["the list without a date", "blog/index.html", swap(/<time [\s\S]*?<\/time>/, ""), /\/blog\/second-post\/ is listed without its date/],
  ["the list without a description", "blog/index.html", swap("What the first post is about.", ""), /\/blog\/first-post\/ is listed without its description/],
  ["a post without its date", MIDDLE, swap("November 20, 2026", "November 21, 2026"), /second-post.index\.html: doesn't say its date/],
  ["a wrong link to the next post", "blog/first-post/index.html", swap('third-post/" rel="next"', 'second-post/" rel="next"'), /first-post.index\.html: its next link should be \/blog\/third-post\//],
  ["a missing link to the previous post", MIDDLE, swap(/<a [^>]*rel="prev">.*<\/a>/, ""), /its prev link should be \/blog\/third-post\//],
  ["structured data with another date", MIDDLE, swap('"datePublished":"2026-11-20"', '"datePublished":"2026-11-21"'), /needs one BlogPosting/],
  ["a person as the author", MIDDLE, swap(/"author":\{[^}]*\}/, '"author":{"@type":"Person","name":"Somebody"}'), /author and publisher have to be PassBundle/],
  ["the sitemap without a post's date", "sitemap.xml", swap("<lastmod>2026-12-01</lastmod></url>\n  <url><loc>https://passbundle.com/blog/third", "</url>\n  <url><loc>https://passbundle.com/blog/third"), /sitemap\.xml: doesn't have \/blog\/second-post\/ with its date/],
  ["no /rss", "_redirects", swap("/rss /blog/feed.xml 301", ""), /_redirects: \/rss doesn't lead to/],
  ["the feed's content type", "_headers", swap("Content-Type: text/xml", "Content-Type: text/plain"), /_headers: \/blog\/feed\.xml isn't served as text\/xml/],
  ["no feed", FEED, () => null, /feed\.xml: isn't there/],
  ["a feed with a bare &", FEED, swap("Folders &amp; ", "Folders & "), /isn't well-formed XML: text that isn't escaped/],
  ["a feed with a tag left open", FEED, swap("</item>", ""), /isn't well-formed XML: <\/channel> where <\/item> belongs/],
  ["a feed with a control character", FEED, swap("The third post", "The \u0008third post"), /isn't well-formed XML: a character XML doesn't allow/],
  ["a feed without its namespace", FEED, swap(/ xmlns:content="[^"]*"/, ""), /content:encoded, whose namespace isn't declared/],
  ["the wrong version", FEED, swap('version="2.0"', 'version="0.91"'), /isn't RSS 2\.0/],
  ["a channel without a description", FEED, swap(/<description>[^<]*<\/description>/, ""), /its channel needs one description/],
  ["another language", FEED, swap("en-us", "fr"), /its language should be en-us/],
  ["a self link to somewhere else", FEED, swap(/(rel="self"[^>]*)feed\.xml/, "$1other.xml"), /needs one atom:link to itself/],
  ["a lastBuildDate from the clock", FEED, (t) => swap(/(<lastBuildDate>)[^<]*/, `$1${new Date().toUTCString()}`)(t), /its lastBuildDate should be the day of the newest post or change, Tue, 01 Dec 2026/],
  ["a post missing from the feed", FEED, swap(/ *<item>[\s\S]*?<\/item>\n/, ""), /its items aren't the published posts/],
  ["an item whose page isn't there", FEED, swap("<link>https://passbundle.com/blog/second-post/", "<link>https://passbundle.com/blog/gone/"), /\/blog\/gone\/ isn't a page on the site/],
  ["two items with one guid", FEED, item("second-post/</guid>", "first-post/</guid>"), /two items have the same guid/],
  ["a guid from the title", FEED, item("https://[^<]*</guid>", "folders-tags</guid>"), /its guid isn't its address/],
  ["an item without a pubDate", FEED, item("<pubDate>[^<]*</pubDate>", ""), /second-post\/ needs one pubDate/],
  ["a pubDate on the wrong weekday", FEED, item("<pubDate>Fri", "<pubDate>Mon"), /its pubDate should be Fri, 20 Nov 2026 12:00:00 GMT/],
  ["an item with another title", FEED, swap("<title>The third post", "<title>Third"), /has another title or description than its post/],
  ["a person as an item's author", FEED, item("<pubDate>", "<author>Somebody</author><pubDate>"), /names an author who isn't PassBundle/],
  ["half a post", FEED, item("<p>The end.</p>", ""), /doesn't have the whole post/],
  ["a relative address left in a post", FEED, item('href="https://passbundle.com/help/"', 'href="/help/"'), /has an address that only works on the site: href="\/help\/"/],
  ["a picture from somebody else", FEED, item('src="https://passbundle.com/', 'src="https://example.com/'), /loads https:\/\/example\.com\/\S+, which isn't ours/],
  ["a feed that isn't what the build writes again", FEED, swap("</rss>\n", "</rss>\n\n"), /comes out different when the site is built again/],
];
// Each in its own copy of the built site, four at a time.
test("check.mjs catches", { concurrency: 4 }, async (t) => {
  passes(build());
  await Promise.all(
    BROKEN.map(([what, file, change, message], i) =>
      t.test(what, async () => {
        const copy = path.join(tmp, `broken-${i}`);
        await fs.promises.cp(site, copy, { recursive: true });
        const at = path.join(copy, "dist", file);
        const broken = change(fs.existsSync(at) ? fs.readFileSync(at, "utf8") : "");
        fs.mkdirSync(path.dirname(at), { recursive: true });
        if (broken == null) fs.rmSync(at);
        else fs.writeFileSync(at, broken);
        const [code, stderr] = await new Promise((done) => execFile(process.execPath, [path.join(copy, "check.mjs")], (e, _, err) => done([e?.code ?? 0, err])));
        fs.rmSync(copy, { recursive: true });
        assert.equal(code, 1, "check.mjs passed");
        assert.match(stderr, message);
      }),
    ),
  );
});
