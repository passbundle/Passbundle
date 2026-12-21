// The blog: each file in site/blog is a post at /blog/<its name>/, in the
// same form as a page (a comment with its title and description, then HTML),
// with a "date", and an "updated" once it changes. "draft: yes" keeps a post
// out of everything build.mjs writes. Here are the list, the posts, and the
// feed at /blog/feed.xml; build.mjs puts them in the site's layout, and
// blog-check.mjs checks them. README.md, "Blog", says how to write one.
import fs from "node:fs";
import path from "node:path";

const NAME = "PassBundle blog";
const ABOUT = "What's new in PassBundle, and what we're working on.";
const FEED = "/blog/feed.xml";

/** On every page once there's a post: where feed readers find the feed. */
export const FEED_LINK = `\n<link rel="alternate" type="application/rss+xml" title="${NAME}" href="${FEED}">`;

const escapeXml = (s) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
const at = (iso, time) => new Date(`${iso}T${time}Z`);

/** "2026-12-18" as "December 18, 2026", in a <time>. */
const time = (iso) =>
  `<time datetime="${iso}">${at(iso, "00:00:00").toLocaleDateString("en-US", { timeZone: "UTC", dateStyle: "long" })}</time>`;

/** The posts, newest first (two of one day by name), and the drafts' files. */
export function readBlog(dir, parse) {
  const posts = [];
  const drafts = [];
  const names = fs.existsSync(dir) ? fs.readdirSync(dir).filter((f) => f.endsWith(".html")) : [];
  for (const name of names.sort()) {
    const { meta, body, file } = parse(path.join(dir, name));
    const refuse = (why) => {
      throw new Error(`${file}: ${why}`);
    };
    const slug = name.slice(0, -".html".length);
    if (!/^[a-z0-9]+(-[a-z0-9]+)*$/.test(slug)) refuse("a post's file name is its address: lower case, digits, and hyphens");
    // A line this doesn't know stops the build, so a misspelled "draft"
    // can't publish a post.
    for (const key of Object.keys(meta)) {
      if (!["title", "description", "date", "updated", "draft"].includes(key)) refuse(`a post has no "${key}"`);
    }
    if ("draft" in meta && meta.draft !== "yes") refuse('draft can only be "yes": to publish the post, take the line out');
    for (const key of ["date", "updated"]) {
      if (key === "updated" && !(key in meta)) continue;
      const iso = meta[key] ?? "";
      const real = /^\d{4}-\d\d-\d\d$/.test(iso) && !Number.isNaN(at(iso, "00:00:00").getTime());
      if (!real || at(iso, "00:00:00").toISOString().slice(0, 10) !== iso) refuse(`${key} has to be a real day, like 2026-12-18`);
    }
    if (meta.updated < meta.date) refuse("updated is before date");
    if (/<h1\b/i.test(body)) refuse("the build writes a post's <h1> from its title");
    if (/<script\b/i.test(body)) refuse("a post has no scripts");
    if (meta.draft) drafts.push(name);
    else posts.push({ meta, body, file, route: `/blog/${slug}/`, changed: meta.updated ?? meta.date });
  }
  posts.sort((a, b) => b.meta.date.localeCompare(a.meta.date) || a.route.localeCompare(b.route));
  return { posts, drafts };
}

/** The day anything on the blog last changed, never the build's clock. */
const lastChanged = (posts) => posts.map((p) => p.changed).sort().at(-1);

/** What a post is, for search engines. Its author is PassBundle, never a person. */
function posting({ meta, route, changed }, { origin, organization, image }) {
  const { "@type": type, "@id": id, name, url, logo } = organization;
  const passbundle = { "@type": type, "@id": id, name, url, logo };
  return {
    "@context": "https://schema.org",
    "@type": "BlogPosting",
    headline: meta.title,
    description: meta.description,
    url: `${origin}${route}`,
    mainEntityOfPage: `${origin}${route}`,
    image,
    datePublished: meta.date,
    dateModified: changed,
    inLanguage: "en-US",
    author: passbundle,
    publisher: passbundle,
  };
}

/** The list and each post, for build.mjs's layout: { page, route, changed }. */
export function blogPages(posts, { escape, jsonLd, ...about }) {
  if (posts.length === 0) return [];
  const link = (post, rel, words) => (post ? `\n  <a href="${post.route}" rel="${rel}">${words}: ${escape(post.meta.title)}</a>` : "");
  const list = posts.map(
    ({ meta, route }) => `
<h2><a href="${route}">${escape(meta.title)}</a></h2>
<p class="meta">${time(meta.date)}</p>
<p>${escape(meta.description)}</p>`,
  );
  return [
    {
      route: "/blog/",
      changed: lastChanged(posts),
      page: {
        file: "blog.mjs",
        meta: { title: "Blog", description: ABOUT },
        body: `<h1>Blog</h1>\n<p class="lead">${ABOUT}</p>\n<p class="meta"><a href="${FEED}">RSS feed</a></p>\n${list.join("\n")}`,
      },
    },
    ...posts.map((post, i) => ({
      route: post.route,
      changed: post.changed,
      page: {
        file: post.file,
        meta: { title: post.meta.title, description: post.meta.description },
        head: jsonLd(posting(post, about)),
        body: `<h1>${escape(post.meta.title)}</h1>
<p class="meta">${time(post.meta.date)}${post.meta.updated ? `, updated ${time(post.meta.updated)}` : ""}</p>
${post.body.trim()}
<nav class="post-nav" aria-label="More posts">${link(posts[i + 1], "prev", "Previous")}${link(posts[i - 1], "next", "Next")}
  <a href="/blog/">All posts</a>
</nav>`,
      },
    })),
  ];
}

/** A post's text as a feed reader shows it, away from the site: every address whole, and no decorative drawings, which need the site's styles. */
function feedText({ body, file, route }, expand, origin) {
  const whole = (url) => {
    if (/^(https?:|mailto:)/.test(url)) return url;
    if (url.startsWith("#")) return `${origin}${route}${url}`;
    if (/^\/(?!\/)/.test(url)) return `${origin}${url}`;
    throw new Error(`${file}: ${url} isn't a whole address, or one from the top of the site (/help/)`);
  };
  return expand(body.trim().replace(/<x-(tile|mark|art)\b[^>]*><\/x-\1>/g, ""), file).replace(/<[a-z](?:"[^"]*"|[^">])*>/gi, (tag) =>
    tag.replace(/(\s(?:href|src|srcset|cite)=")([^"]*)"/g, (_, before, url) => `${before}${url.split(/,\s+/).map(whole).join(", ")}"`),
  );
}

/**
 * /blog/feed.xml, RSS 2.0. A post's guid is its address, which is its file's
 * name, so editing its title never makes it a new post to a reader. Its time
 * is noon UTC, the same day everywhere people read it. feed.css is for
 * somebody who opens the feed in a browser.
 */
export function feed(posts, { expand, origin }) {
  const when = (iso) => at(iso, "12:00:00").toUTCString();
  const items = posts.map(
    (post) => `    <item>
      <title>${escapeXml(post.meta.title)}</title>
      <link>${origin}${post.route}</link>
      <guid isPermaLink="true">${origin}${post.route}</guid>
      <pubDate>${when(post.meta.date)}</pubDate>
      <description>${escapeXml(post.meta.description)}</description>
      <content:encoded><![CDATA[${feedText(post, expand, origin).replaceAll("]]>", "]]]]><![CDATA[>")}]]></content:encoded>
    </item>`,
  );
  return `<?xml version="1.0" encoding="UTF-8"?>
<?xml-stylesheet type="text/css" href="/feed.css"?>
<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom" xmlns:content="http://purl.org/rss/1.0/modules/content/">
  <channel>
    <title>${NAME}</title>
    <link>${origin}/blog/</link>
    <atom:link rel="self" type="application/rss+xml" href="${origin}${FEED}"/>
    <description>${escapeXml(ABOUT)}</description>
    <language>en-us</language>
    <lastBuildDate>${when(lastChanged(posts))}</lastBuildDate>
${items.join("\n")}
  </channel>
</rss>
`;
}
