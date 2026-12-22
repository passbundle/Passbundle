// A stand-in for a payment provider, for the tests of how the server learns
// who has paid (DESIGN.md, "Plans and billing", "Learning who has paid";
// tests/api/billing.spec.ts). It answers the few calls the server's stand-in
// adapter makes (passbundle-server, src/keykeeper_billing/standin.rs), from
// what a test tells it through /control, and sends webhooks signed with
// Stripe's published scheme (docs.stripe.com, "Verify webhook signatures
// manually") under a secret made up for the run. No real provider, account,
// or key is involved, and it listens on 127.0.0.1 only. No dependencies.
//
// The server's calls, each with `Authorization: Bearer <KK_BILLING_API_KEY>`:
//   POST /pay {whose, plan, customer, back, attempt} -> {url, customer, session,
//        expiresAt}, a page to pay; the same page again for the same attempt
//   POST /expire {session}                   -> {}, the page takes no payment after;
//        a 400 for one that was paid, as Stripe answers
//   POST /page {session}                     -> {state, subscription, mode}: open,
//        complete (paid once, and never again, with what it bought; a pool's
//        page, mode setup, puts a card on file and names nothing), or expired
//        (asked to, or past its date)
//   POST /manage {customer, back}            -> {url}, a page to manage
//   POST /invoices {customer, month, lines, key} -> {id}, once for each key
//   GET  /customers/<id>                     -> the customer's standing, or
//        {plan: null} for nothing, or 404 for a customer it never made; a
//        standing a test sets may also say whether anything can still charge
//        them (collectible), that a renewal's payment failed (failed), with
//        nothing paid now, when a plan paid for ended (ended), and what it
//        holds that's over for good: canceled, however it was paid (overForGood)
//   POST /cancel {customer}                  -> {canceled}, how many it ended,
//        when whoever the customer pays for is deleted
//
// The pages it answers are on a port of their own, over HTTPS with a
// throwaway certificate, since the apps open only https pages. The page to
// pay has a button that pays for a year (or for a pool, puts a card on file),
// and the page to manage one that cancels at the period's end; each sends
// the server a webhook and goes back where the server asked.
//
// A test's controls (/control/...): reset, refuse every call, hold the
// answers about one customer's standing for a while (each as it stood when
// asked), read the customers and the calls made, set a customer's standing,
// send a webhook, lose the webhooks its pages send (as a provider's that
// never arrive), read each payment taken (one of the plan, the period it's
// paid through, and whether it was refunded), refund the latest payment,
// canceling what it bought, turn down the next pages asked for (a 400, as
// a provider that made nothing answers), lose the answers to the next
// pages asked for (made, and a 503 sent instead), fail the next pages asked
// for before anything is made (a 503), fail the next reads of a customer's
// standing (a 503), and answer the next page asked for only after a wait
// (made at once, answered late, as a slow provider does).
import { execFileSync } from "node:child_process";
import { createHmac, randomUUID } from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

/** Stripe's scheme: hex HMAC-SHA256 of the timestamp, a period, and the body, keyed with the secret as written. */
export function sign(secret, timestamp, body) {
  return createHmac("sha256", Buffer.from(secret, "utf8"))
    .update(Buffer.concat([Buffer.from(`${timestamp}.`, "utf8"), Buffer.from(body)]))
    .digest("hex");
}

/** The header the stand-in's webhooks carry their signatures in. */
export const SIGNATURE_HEADER = "Standin-Signature";

/** The header for `body` signed now (or at `timestamp`) with each of `secrets`. */
export function signatureHeader(secrets, body, timestamp = Math.floor(Date.now() / 1000)) {
  return [`t=${timestamp}`, ...secrets.map((secret) => `v1=${sign(secret, timestamp, body)}`)].join(",");
}

/** A certificate for the pages, made for this run and thrown away after. */
function throwawayCertificate() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "keykeeper-billing-standin-"));
  const key = path.join(dir, "key.pem");
  const cert = path.join(dir, "cert.pem");
  execFileSync(
    "openssl",
    ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-keyout", key, "-out", cert, "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1"],
    { stdio: "ignore" },
  );
  const pair = { key: fs.readFileSync(key), cert: fs.readFileSync(cert) };
  fs.rmSync(dir, { recursive: true, force: true });
  return pair;
}

const escape = (s) =>
  String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);

/** What paying for a plan comes to at the stand-in: a year ahead, or a pool's card on file. */
export function paidStanding(plan) {
  return plan === "msp" || plan === "business"
    ? { plan, standing: "open", renews: true, billed: "by_the_day", subscription: `sub_${randomUUID().slice(0, 8)}` }
    : {
        plan,
        standing: "until",
        until: new Date(Math.floor(Date.now() / 1000 + 365 * 86400) * 1000).toISOString(),
        renews: true,
        billed: "prepaid",
        subscription: `sub_${randomUUID().slice(0, 8)}`,
      };
}

/** Starts the stand-in, with its pages on `pagesPort`. Resolves once both listen. */
export async function startStandin({ port, pagesPort, apiKey, webhookSecret }) {
  const base = `http://127.0.0.1:${port}`;
  const pages = `https://127.0.0.1:${pagesPort}`;
  /** id -> { whose, plan, standing } */
  const customers = new Map();
  /** Each payment taken on a page, and whether it was refunded since. */
  const payments = [];
  /** Pages to pay: id -> { customer, back, expired, paid } */
  const checkouts = new Map();
  /** attempt -> the page made for it */
  const attempts = new Map();
  /** Whether the webhooks the pages send are lost on the way. */
  let quiet = false;
  /** key -> invoice id */
  const invoices = new Map();
  /** Every call the server made: { method, path, customer }. */
  const calls = [];
  let refuse = false;
  /** How many of the next pages asked for are turned down, and how many made with their answers lost. */
  let refusePages = 0;
  let losePages = 0;
  /** How many of the next pages asked for, and reads of a standing, fail with nothing done. */
  let failPages = 0;
  let failReads = 0;
  /** How long the next page asked for waits before it's answered, in milliseconds. */
  let delayPage = 0;
  /** customer -> how long an answer about their standing waits, in milliseconds */
  const holds = new Map();
  let next = 0;
  const id = (prefix) => `${prefix}_${(next += 1)}${randomUUID().slice(0, 8)}`;

  const json = (res, status, body) => {
    res.writeHead(status, { "Content-Type": "application/json", "Cache-Control": "no-store" });
    res.end(JSON.stringify(body));
  };

  async function readJson(req) {
    let text = "";
    for await (const chunk of req) text += chunk;
    return text ? JSON.parse(text) : {};
  }

  /** Sends a webhook to the server, signed with the run's secret. */
  function send(url, event) {
    const body = JSON.stringify({ id: id("evt"), object: "event", livemode: false, type: "customer.subscription.updated", ...event });
    return new Promise((resolve, reject) => {
      const request = https.request(
        url,
        {
          method: "POST",
          rejectUnauthorized: false,
          headers: {
            "Content-Type": "application/json",
            "Content-Length": Buffer.byteLength(body),
            [SIGNATURE_HEADER]: signatureHeader([webhookSecret], body),
          },
        },
        (response) => {
          response.resume();
          response.on("end", () => resolve({ status: response.statusCode, id: JSON.parse(body).id }));
        },
      );
      request.on("error", reject);
      request.end(body);
    });
  }

  async function control(req, res, path) {
    if (path === "/control/reset" && req.method === "POST") {
      payments.length = 0;
      customers.clear();
      invoices.clear();
      checkouts.clear();
      attempts.clear();
      quiet = false;
      calls.length = 0;
      refuse = false;
      refusePages = 0;
      losePages = 0;
      failPages = 0;
      failReads = 0;
      delayPage = 0;
      holds.clear();
      return json(res, 200, {});
    }
    if (path === "/control/quiet" && req.method === "POST") {
      quiet = !!(await readJson(req)).quiet;
      return json(res, 200, { quiet });
    }
    if (path === "/control/checkouts" && req.method === "GET") {
      return json(res, 200, [...checkouts].map(([id, checkout]) => ({ id, ...checkout })));
    }
    if (path === "/control/refuse" && req.method === "POST") {
      refuse = !!(await readJson(req)).refuse;
      return json(res, 200, { refuse });
    }
    if (path === "/control/refuse-pages" && req.method === "POST") {
      refusePages = Math.max(0, Number((await readJson(req)).times) || 0);
      return json(res, 200, { refusePages });
    }
    if (path === "/control/fail-pages" && req.method === "POST") {
      failPages = Math.max(0, Number((await readJson(req)).times) || 0);
      return json(res, 200, { failPages });
    }
    if (path === "/control/delay-page" && req.method === "POST") {
      delayPage = Math.max(0, Number((await readJson(req)).ms) || 0);
      return json(res, 200, { delayPage });
    }
    if (path === "/control/fail-reads" && req.method === "POST") {
      failReads = Math.max(0, Number((await readJson(req)).times) || 0);
      return json(res, 200, { failReads });
    }
    if (path === "/control/lose-pages" && req.method === "POST") {
      losePages = Math.max(0, Number((await readJson(req)).times) || 0);
      return json(res, 200, { losePages });
    }
    if (path === "/control/hold" && req.method === "POST") {
      const { customer, ms } = await readJson(req);
      const hold = Math.max(0, Number(ms) || 0);
      if (hold > 0) holds.set(customer, hold);
      else holds.delete(customer);
      return json(res, 200, { hold });
    }
    if (path === "/control/payments" && req.method === "GET") {
      return json(res, 200, payments);
    }
    if (path === "/control/refund" && req.method === "POST") {
      // Refunds a customer's latest payment and cancels what it bought at
      // once, as an operator does by hand: what the customer is told from
      // then on is over, and when it stopped (`at`, now if not said).
      const { customer, at } = await readJson(req);
      const paid = payments.filter((p) => p.customer === customer && !p.refunded).at(-1);
      if (!customers.has(customer) || !paid) {
        return json(res, 404, { error: "nothing to refund" });
      }
      paid.refunded = true;
      customers.get(customer).standing = {
        plan: paid.plan,
        standing: "none",
        renews: false,
        billed: "prepaid",
        subscription: paid.subscription,
        ended: at ?? new Date().toISOString(),
      };
      return json(res, 200, paid);
    }
    if (path === "/control/customers" && req.method === "GET") {
      return json(res, 200, [...customers].map(([id, customer]) => ({ id, ...customer })));
    }
    if (path === "/control/calls" && req.method === "GET") {
      return json(res, 200, calls);
    }
    if (path === "/control/standing" && req.method === "POST") {
      const { customer, standing } = await readJson(req);
      if (!customers.has(customer)) {
        return json(res, 404, { error: "no such customer" });
      }
      customers.get(customer).standing = standing;
      return json(res, 200, {});
    }
    if (path === "/control/send" && req.method === "POST") {
      const { url, event } = await readJson(req);
      return json(res, 200, await send(url, event));
    }
    return json(res, 404, { error: "no such control" });
  }

  async function api(req, res, path) {
    if (req.headers.authorization !== `Bearer ${apiKey}`) {
      return json(res, 401, { error: "wrong key" });
    }
    const body = req.method === "POST" ? await readJson(req) : {};
    const customerInPath = path.startsWith("/customers/") ? decodeURIComponent(path.slice("/customers/".length)) : null;
    calls.push({ method: req.method, path, customer: customerInPath ?? body.customer ?? null });
    if (refuse) {
      return json(res, 503, { error: "refusing every call" });
    }
    if (path === "/pay" && req.method === "POST") {
      if (refusePages > 0) {
        refusePages -= 1;
        return json(res, 400, { error: "this page can't be made" });
      }
      if (failPages > 0) {
        failPages -= 1;
        return json(res, 503, { error: "the page wasn't made" });
      }
      if (body.attempt && attempts.has(body.attempt)) {
        return json(res, 200, attempts.get(body.attempt));
      }
      let customer = body.customer;
      if (customer === null || customer === undefined) {
        customer = id("cus");
        customers.set(customer, { whose: body.whose, plan: body.plan, standing: null });
      } else if (!customers.has(customer)) {
        return json(res, 404, { error: "no such customer" });
      }
      customers.get(customer).plan = body.plan;
      const checkout = id("cs");
      const expiresAt = Date.now() + 86_400_000;
      checkouts.set(checkout, { customer, plan: body.plan, back: body.back, expired: false, paid: false, expiresAt });
      const page = {
        url: `${pages}/checkout/${checkout}`,
        customer,
        session: checkout,
        expiresAt: new Date(expiresAt).toISOString(),
      };
      if (body.attempt) attempts.set(body.attempt, page);
      if (losePages > 0) {
        losePages -= 1;
        return json(res, 503, { error: "the answer was lost" });
      }
      if (delayPage > 0) {
        const wait = delayPage;
        delayPage = 0;
        await new Promise((resolve) => setTimeout(resolve, wait));
      }
      return json(res, 200, page);
    }
    if (path === "/expire" && req.method === "POST") {
      const checkout = checkouts.get(body.session);
      if (!checkout) {
        return json(res, 404, { error: "no such page" });
      }
      if (checkout.paid) {
        return json(res, 400, { error: "this page was paid" });
      }
      checkout.expired = true;
      return json(res, 200, {});
    }
    if (path === "/page" && req.method === "POST") {
      const checkout = checkouts.get(body.session);
      if (!checkout) {
        return json(res, 404, { error: "no such page" });
      }
      const state = checkout.paid ? "complete" : checkout.expired || Date.now() > checkout.expiresAt ? "expired" : "open";
      const setup = checkout.plan === "msp" || checkout.plan === "business";
      return json(res, 200, {
        state,
        subscription: checkout.paid && !setup ? checkout.subscription : null,
        mode: setup ? "setup" : "subscription",
      });
    }
    if (path === "/manage" && req.method === "POST") {
      if (!customers.has(body.customer)) {
        return json(res, 404, { error: "no such customer" });
      }
      return json(res, 200, { url: `${pages}/portal/${body.customer}?back=${encodeURIComponent(body.back)}` });
    }
    if (path === "/cancel" && req.method === "POST") {
      const customer = customers.get(body.customer);
      if (!customer) {
        return json(res, 404, { error: "no such customer" });
      }
      const paid = customer.standing !== null && customer.standing.standing !== "none";
      if (paid) {
        customer.standing = { plan: customer.standing.plan, standing: "none", renews: false, billed: customer.standing.billed };
      }
      return json(res, 200, { canceled: paid ? 1 : 0 });
    }
    if (path === "/invoices" && req.method === "POST") {
      if (!customers.has(body.customer)) {
        return json(res, 404, { error: "no such customer" });
      }
      if (!invoices.has(body.key)) {
        invoices.set(body.key, id("in"));
      }
      return json(res, 200, { id: invoices.get(body.key) });
    }
    if (customerInPath !== null && req.method === "GET") {
      const customer = customers.get(customerInPath);
      if (!customer) {
        return json(res, 404, { error: "no such customer" });
      }
      if (failReads > 0) {
        failReads -= 1;
        return json(res, 503, { error: "the standing couldn't be read" });
      }
      // The answer as it stands now, sent once any hold is over: a change
      // meanwhile isn't in it, as with a provider that's slow to answer.
      const answer = customer.standing ?? { plan: null };
      const wait = holds.get(customerInPath) ?? 0;
      if (wait > 0) {
        await new Promise((resolve) => setTimeout(resolve, wait));
      }
      return json(res, 200, answer);
    }
    return json(res, 404, { error: "no such call" });
  }

  const page = (res, title, body) => {
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" });
    res.end(`<!doctype html><html lang="en"><head><meta charset="utf-8"><title>${escape(title)}</title></head><body><h1>${escape(title)}</h1>${body}</body></html>`);
  };
  /** Goes back to the server, after telling it with a webhook that something changed. */
  async function backAfter(res, customer, back) {
    if (!quiet) {
      await send(`${new URL(back).origin}/api/keykeeper/billing/events/standin`, { customer });
    }
    res.writeHead(303, { Location: back });
    res.end();
  }

  /** The pages people are sent to. */
  async function provider(req, res, url) {
    const [, kind, which, action] = url.pathname.split("/");
    if (kind === "checkout" && checkouts.has(which)) {
      const { customer, back, expired, paid, expiresAt } = checkouts.get(which);
      const plan = customers.get(customer)?.plan;
      // Pages take one payment, and none once they've expired, by their date too.
      if (paid) {
        return page(res, "This page was paid already", "<p>Nothing more can be paid here.</p>");
      }
      if (expired || Date.now() > expiresAt) {
        return page(res, "This page has expired", "<p>Nothing can be paid here any more.</p>");
      }
      if (action === "pay" && req.method === "POST") {
        const standing = paidStanding(plan);
        Object.assign(checkouts.get(which), { paid: true, subscription: standing.subscription });
        customers.get(customer).standing = standing;
        // What's charged: one of the plan, for the period it's paid through.
        payments.push({ customer, page: which, plan, quantity: 1, subscription: standing.subscription, until: standing.until ?? null, refunded: false });
        return backAfter(res, customer, back);
      }
      return page(
        res,
        "Stand-in payment page",
        `<p>Paying for ${escape(plan)}, for ${escape(customers.get(customer).whose)}.</p><form method="post" action="/checkout/${escape(which)}/pay"><button type="submit">Pay</button></form><p><a href="${escape(back)}">Back without paying</a></p>`,
      );
    }
    if (kind === "portal" && customers.has(which)) {
      const back = url.searchParams.get("back") ?? "";
      const customer = customers.get(which);
      if (action === "cancel" && req.method === "POST") {
        if (customer.standing?.standing === "until") {
          customer.standing = { ...customer.standing, renews: false };
        } else if (customer.standing) {
          customer.standing = { plan: customer.standing.plan, standing: "none", renews: false, billed: customer.standing.billed };
        }
        return backAfter(res, which, back);
      }
      return page(
        res,
        "Stand-in billing portal",
        `<p>${escape(customer.standing ? `${customer.standing.plan}, ${customer.standing.standing}` : "Nothing paid yet")}.</p><form method="post" action="/portal/${escape(which)}/cancel?back=${encodeURIComponent(back)}"><button type="submit">Cancel</button></form><p><a href="${escape(back)}">Back</a></p>`,
      );
    }
    return page(res, "Not found", "<p>There's no such page.</p>");
  }

  const pagesServer = https.createServer(throwawayCertificate(), async (req, res) => {
    try {
      return await provider(req, res, new URL(req.url, pages));
    } catch (e) {
      res.writeHead(500, { "Content-Type": "text/plain" });
      return res.end(String(e));
    }
  });
  await new Promise((resolve) => pagesServer.listen(Number(pagesPort), "127.0.0.1", resolve));

  const server = http.createServer(async (req, res) => {
    const path = new URL(req.url, base).pathname;
    try {
      if (path === "/alive") {
        return json(res, 200, {});
      }
      if (path.startsWith("/control/")) {
        return await control(req, res, path);
      }
      return await api(req, res, path);
    } catch (e) {
      return json(res, 500, { error: String(e) });
    }
  });
  return new Promise((resolve) => server.listen(Number(port), "127.0.0.1", () => resolve(server)));
}

// Run on its own: node billing-standin.mjs, with KK_BILLING_STANDIN_PORT,
// KK_BILLING_STANDIN_PAGES_PORT, KK_BILLING_API_KEY, and
// KK_BILLING_WEBHOOK_SECRET, which the tests make up.
if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const {
    KK_BILLING_STANDIN_PORT: port,
    KK_BILLING_STANDIN_PAGES_PORT: pagesPort,
    KK_BILLING_API_KEY: apiKey,
    KK_BILLING_WEBHOOK_SECRET: webhookSecret,
  } = process.env;
  if (!port || !pagesPort || !apiKey || !webhookSecret) {
    console.error(
      "billing-standin: KK_BILLING_STANDIN_PORT, KK_BILLING_STANDIN_PAGES_PORT, KK_BILLING_API_KEY, and KK_BILLING_WEBHOOK_SECRET are needed",
    );
    process.exit(1);
  }
  await startStandin({ port, pagesPort, apiKey, webhookSecret });
  // Stop with whatever started us.
  const parent = process.ppid;
  setInterval(() => {
    try {
      process.kill(parent, 0);
    } catch {
      process.exit(0);
    }
  }, 1000).unref();
}
