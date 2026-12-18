# Password change recipes

Assisted password change works on a standard change-password form without anything per site (DESIGN.md, "Assisted password change"). A recipe is the per-site help for a site where that isn't enough: where the form is, what to press first, which fields and button are which, and how the site says it worked. None ship yet. This page says how to write one and how to check it, and what the public documentation of the 20 sites a small business most often shares logins for says about each, so the hands-on work can start where it pays off.

Everything below about the 20 sites comes from the vendors' public help pages, read on screen in December 2026, and from Apple's list of change-password pages that the clients vendor (`site-change-password-urls.data.ts`). Nobody signed in to any of these sites for it, and none of it has been checked by hand. Treat every cell as a lead, not a fact, until the checks in "Before a recipe ships" are done.

## What a recipe can say

A recipe is data, never code, in `libs/common/src/tools/keykeeper/site-password-change-recipes.data.ts` (passbundle-clients), keyed by domain; an entry covers the domain's subdomains. `password-change-recipes.ts` reads it and ignores the whole recipe if any part isn't clean data of the right kind.

| Key | What it is | Limits |
|---|---|---|
| `start` | The change-password page. | https, no user name or password in the address. It's used only when it's the item's own site (rule 3): the same origin as the item's website, or a match by the person's match settings. |
| `steps` | Buttons or links to press first, in order, as CSS selectors. | At most 5. One per read of the page, each only if it's there. |
| `fields` | CSS selectors for `current`, `new`, and `confirm`. | `current: null` for a form that doesn't ask for the current password; `confirm: null` for one without a confirm field. Each must still be a password field. |
| `submit` | The button that submits the form. | A selector. It's pressed only under every rule a generic change follows. |
| `changed`, `refused` | How the site says it worked, or didn't. | A `selector` that shows, a `text` that shows (200 characters at most), or the `path` the tab lands on. |
| `rules` | Password rules in Apple's password rules language. | Only for a site Apple's list doesn't have; at most 500 characters, and it must parse. |

Selectors are at most 300 characters and can't hold `<`, `>`, `{`, `}`, or `javascript:`. A selector that matches nothing hands the change over to the person, as a page the extension doesn't recognize does. Every rule of an assisted change still holds on a site with a recipe: saved first, only the item's own site in the tab it opened while in front, never past a CAPTCHA or a code, and a positive sign before "changed".

## When a site needs one

Try it without a recipe first. A site needs one only when generic mode can't do it safely:

- **The page isn't found:** the site has no `/.well-known/change-password`, Apple's list doesn't have it (or its entry points at another domain, which isn't used), and the item's website isn't the page. A recipe's `start` fixes that.
- **The form is behind a button:** "Edit" or "Change" opens the form in place. A recipe's `steps` press it.
- **The fields can't be told apart:** no autocomplete tokens and no words that say current, new, or confirm, in an order that isn't current, new, confirm. A recipe's `fields` name them.
- **The form has no current-password field** because the site asked for the password again just before (Google, GoDaddy, Squarespace below). Generic mode stops there on purpose: such a form can be someone else's account or a sign-up form. A recipe can say `current: null`, but only for a page that is certainly the person's own change form, reached after the site checked who they are.
- **The result is only in words the generic check doesn't know,** or in another language. A recipe's `changed` and `refused` give the site's own sign.
- **The site's rules aren't in Apple's list** and the generic password breaks them. A recipe's `rules` carry them.

Some sites can't be helped by a recipe at all. A site whose change runs through a link in an email (Dropbox, Slack) has no form in the tab to fill. A site that signs in only through single sign-on has no password to change. A change-password form inside a frame isn't recognized (DESIGN.md, "Not yet").

## Writing one

1. Do the hands-on checks below, with a test account the business owns. Write down every page, field, and message on the way, and take screenshots, without anything secret on them.
2. Reduce what you found to the smallest pattern that reproduces it, in our own markup: a fixture page in `e2e/change-password-site.mjs` (or a new test site beside it) under a test host, never a copy of the site's page (CLEAN_ROOM.md, "Test fixtures").
3. Write the recipe with the fewest keys that work. Prefer the site's stable hooks (ids, `name`, `autocomplete`, `data-` attributes meant for testing) over class names and positions, which change with every redesign.
4. Add the entry to `site-password-change-recipes.data.ts`, and change the spec that says none ship (`password-change-recipes.spec.ts`) to name the ones that do. Add a unit test that reads it, and an e2e test in `e2e/tests/password-change.spec.ts` that runs it against the fixture: changed, and refused.
5. Say in DESIGN.md ("Recipes") which sites have one and when each was last checked by hand.

## Before a recipe ships: the hands-on checks

Each is done by a person, on the real site, with a test account the business owns and nothing else on it. Never a customer's or a colleague's account, never a trial made for this, and never with anything an automated tool signs in to.

1. **Reaching the page.** From a fresh sign-in, the `start` address shows the form in the same tab, at an address on the item's own site by domain. Note every redirect, and any page that asks to sign in again first.
2. **Single sign-on.** Note whether accounts that sign in through the company's identity provider (or with Google, Apple, or Microsoft) have a password here at all, and what the page shows them. The recipe must lead nowhere for them.
3. **The form.** Which fields there are, with their `autocomplete`, `id`, `name`, and labels; whether generic mode finds the form by itself (then no recipe is needed for it); whether the form is drawn late, in a dialog, in a shadow root, or in a frame (a frame isn't supported).
4. **What stands in the way:** asking for the password again, a two-step code, an emailed or texted link or code, a CAPTCHA or a bot check, security questions. Note whether each comes before the form or after the press. A recipe never gets past one: the change saves first, fills, and hands over.
5. **The rules.** The new password's rules as the site enforces them (length, kinds of characters, what's refused: sequences, the old password, breached passwords), compared with Apple's list. Try one the site refuses, to see how it says so.
6. **The result.** What the page shows when the change works, and when it's refused, checked both ways (a refusal is easy to cause with a password the site's rules refuse). Each must be something only that outcome shows: a message, an element, or the address the tab lands on.
7. **After the change.** Whether the site signs everyone out, and what the tab shows then. A sign-in page afterward reads as "can't tell", which is right.
8. **Two full runs with the recipe,** in a development build: one that changes the password and one the site refuses, each ending with the item and the site agreeing, and the refused one putting the old password back with one click.
9. **Again later.** Sites change. Each recipe names the date it was last checked; check it again when it starts handing over, and at least twice a year.

## The 20 sites

What their public help pages say, December 2026. "Same site" is rule 3's question: whether the change page is on the same domain as the sign-in page people usually keep in a login's website, so the extension may open it for that item. "Apple's list" is the vendored entry, if any, and whether it's on the same domain. "Not documented" means the public pages don't say; it doesn't mean no.

| Site | Change page (as documented) | Same site | With single sign-on | What would stop an automatic change | Apple's list |
|---|---|---|---|---|---|
| Microsoft 365 (work account) | mysignins.microsoft.com, Password; or myaccount.microsoft.com, Change password | Only for items on microsoft.com; not for login.microsoftonline.com | No password to change for federated accounts, or synced ones without password writeback | The current password by default; signing in again after the change | microsoft.com and office.com point at account.live.com (consumer accounts, another domain): not used |
| Google Workspace | myaccount.google.com, Security, Password | Yes, google.com | Users are sent to the company's identity provider when the admin set one (not super admins) | Signing in again first; the form then has no current-password field | myaccount.google.com, same domain |
| AWS (root and IAM users) | Console: account name, Security credentials; root: Account settings, Password, Edit | Yes for console.aws.amazon.com items | IAM Identity Center users with an outside identity provider: no; centralized root access: no root password | Root: signing in again; single-page console, form details not documented | amazonaws.com points at console.aws.amazon.com: another domain for amazonaws.com items |
| QuickBooks Online | accounts.intuit.com, Account manager, Sign in & security, Password | Yes, intuit.com | Not documented | A code by email or text may be asked; current password field comes after new and confirm | intuit.com, same domain |
| Xero | Not verified (the help article needs script to show) | Probably, xero.com | Not documented | Not documented | xero.com points at identity.xero.com, same domain |
| Gusto | app.gusto.com, Settings, Account, Change next to password | Yes, gusto.com | Google sign-in can be linked; other single sign-on not documented | Current password; every session signs out after the change, so the result reads as "can't tell" | None |
| GoDaddy | sso.godaddy.com/security, Password, Change Password | Yes, godaddy.com | Not documented | May ask to sign in again; the form documented has new and confirm only, no current password | sso.godaddy.com/security/password, same domain |
| Namecheap | Profile, Security, Access, Edit next to Password | Yes, namecheap.com | Not documented | The form opens behind Edit; new twice, then the current password | ap.www.namecheap.com/settings/security, same domain |
| Cloudflare | dash.cloudflare.com, Profile, Authentication, Change Password | Yes | No: an admin's single sign-on locks these settings | Form and checks not documented; opens behind a button | dash.cloudflare.com/profile/authentication, same domain |
| Dropbox | Settings, Security, Change password | Yes | Some team members need their admin | The change goes through a link Dropbox emails; no form to fill in the tab | www.dropbox.com/account/security, same domain |
| Zoom | zoom.us, Profile, Sign In, Edit next to Sign-In Password | Yes | No password for single sign-on, Google, Apple, or Facebook accounts | Form behind Edit; rules the rules language can't say (no repeated or consecutive characters) can refuse a generated password | zoom.us/profile, same domain |
| Slack | Account settings, Password, reset by email | Yes | No Password option when single sign-on is required | Email link only; no form to fill in the tab | None |
| Adobe | account.adobe.com, Sign-in and security, Password, Change | Yes, adobe.com | Federated accounts change it at their identity provider | Current password; possibly a code by phone with two-step on; a box to sign out other sessions | account.adobe.com/security, same domain |
| Canva | Settings, Account & security (or Login & security), Password, Update | Yes | Organization-managed and single sign-on accounts may have none | Current password; an email confirmation afterward (information only) | www.canva.com/login?redirect=/settings/login-and-security, same domain |
| Mailchimp | Profile, change password | Yes, mailchimp.com (data-center subdomains match by domain) | Accounts made through QuickBooks sign in with Intuit | Current password; not documented beyond that | None |
| Shopify | Store admin, profile, Sign-in methods, Password, Change | For shopify.com items; not for a store's myshopify.com address | Single sign-on through SAML: the identity provider's | Current password and new once (no confirm); more checks with two-step on | shopify.com points at accounts.shopify.com/lookup, a sign-in page rather than the form; myshopify.com's points at another domain |
| Squarespace | account.squarespace.com/settings/security, Change Password | Yes, squarespace.com | Social sign-in accounts change it at their provider | Checks who you are first (current password, two-step, or an emailed code); the form then has no current-password field | account.squarespace.com/settings/security/password, same domain |
| Stripe | dashboard.stripe.com/settings/user, Personal details, Change Password | Yes | Required single sign-on: no password sign-in | Step-up checks (a code, a passkey, an email link) Stripe can't turn off; form not documented | None |
| PayPal | Settings, Security, Password, Update | Yes, paypal.com | A business's secondary users: the owner changes theirs | Current password, new twice; other checks not documented | www.paypal.com/myaccount/security/password/change, same domain |
| Facebook (for a business Page) | Accounts Center, Password and security, Change password, pick the account | Yes, facebook.com | Not documented | Current password; a code by email may be asked; a large single-page app | accountscenter.facebook.com/password_and_security/password/change, same domain |

### Where to start

- **Worth a recipe first,** since the page is documented, on the item's own site, and asks only for the current password: Namecheap (a step for Edit), Zoom (a step, and its rules), Gusto, PayPal, Canva, Adobe, Mailchimp, Cloudflare (a step), QuickBooks Online (hands over when Intuit sends a code).
- **Need `current: null` after the site checks who you are,** which needs the most care: Google, GoDaddy, Squarespace. Only where the hands-on check shows the form can be reached no other way.
- **Need a `start` because Apple's entry or the domain doesn't fit:** Microsoft 365 work accounts (Apple's entry is for consumer accounts), AWS for amazonaws.com items, Shopify.
- **Hand over at once or can't be helped:** Dropbox and Slack (email links), Stripe (step-up checks), and any account that signs in only through single sign-on.
- **Not verified at all:** Xero.

The sites above whose help says the change sends a code (QuickBooks Online, Squarespace, Stripe, Facebook) or goes through an emailed link (Dropbox, Slack) are also data in passbundle-clients (`libs/common/src/tools/keykeeper/password-change-asks.ts`): "Change several" counts them on its confirm screen as probably needing the person. Change both together.

### Sources

Public help pages, December 2026:

- Microsoft: support.microsoft.com, "Change your work or school account password using security info" and "Change your work or school account password"; learn.microsoft.com, "Manage Microsoft 365 passwords", "Reset a user's password" (Entra), "How self-service password reset works", and "Password policies" (Entra).
- Google: support.google.com/accounts/answer/41078 and answer/32040; knowledge.workspace.google.com, "Set up SSO".
- AWS: docs.aws.amazon.com, IAM User Guide, "Change the root user password", "Change your own IAM user password", "Set an account password policy"; IAM Identity Center, "Reset your password".
- Intuit: quickbooks.intuit.com/learn-support, "Change your email, user ID, or password" and "Manage your Intuit Account"; accountants.intuit.com/support, password and multi-factor articles.
- Xero: www.xero.com/about/common-questions (the change-password article on central.xero.com couldn't be read without script).
- Gusto: support.gusto.com, "Manage your personal account settings as an admin", "Sign in to Gusto or fix sign-in issues", "Prevent fraud on your Gusto account".
- GoDaddy: www.godaddy.com/help, "Change my GoDaddy account password" (7561) and "Password requirements" (7565).
- Namecheap: www.namecheap.com/support/knowledgebase, "How do I change the password for my account?".
- Cloudflare: developers.cloudflare.com, "Change password or email" and "Dashboard SSO".
- Dropbox: help.dropbox.com, "Password reset" and "Password control".
- Zoom: support.zoom.com, KB0061483 and KB0062436.
- Slack: slack.com/help/articles/201909068, "Change your password".
- Adobe: helpx.adobe.com, "Reset your Adobe password" (read through a search summary; the page refused the request).
- Canva: www.canva.com/help, "Change password", "Log in with SSO", "Login verification" (through a search summary; the page refused the request).
- Mailchimp: mailchimp.com/help, "Manage account login and profile".
- Shopify: help.shopify.com, "Reset your password" and "Manage your account".
- Squarespace: support.squarespace.com, "Resetting your Squarespace password".
- Stripe: support.stripe.com, "Change an existing Stripe password" and "Why do I need to verify my identity in the Dashboard"; docs.stripe.com, "Single sign-on".
- PayPal: securepayments.paypal.com/us/cshelp, help676 (password and security questions), help274 (managing users), help684 (secure passwords).
- Facebook: www.facebook.com/help, 213395615347144, 435436952657792, and 124904560921566.
- `/.well-known/change-password`: web.dev, "A well-known URL for changing passwords", which names Google and Facebook among these sites; none of the vendors' own pages mention it. The extension tries it for every site anyway (DESIGN.md, "How it goes").
