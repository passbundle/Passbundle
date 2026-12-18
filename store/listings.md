# The extension in the browsers' stores

What to paste and upload when the extension goes to the Edge Add-ons store (hidden listing) and Firefox Add-ons (unlisted, signed by Mozilla), and the clicks that do it. The owner and the lead submit by hand; no workflow submits anything. DESIGN.md, "The extension in the stores", has the why.

Owner decision, December 18, 2026: Edge hidden and Firefox unlisted now, for invite-only customers, so the reviews start. Nothing public until the owner says so. Chrome waits.

## What goes where

Each extension release (the Extension release workflow, started by hand from main) has these files, with their SHA-256 in `release.json` and `SHA256SUMS`:

| File | Where it goes |
|---|---|
| `passbundle-extension-chromium-store.zip` | Edge Partner Center, Packages. The Chromium build without its manifest key; the store gives its copy an ID. Later the Chrome Web Store takes the same file. |
| `passbundle-extension-firefox-amo.zip` | Firefox Add-ons, Upload Version. |
| `passbundle-extension-firefox-source.zip` | Firefox Add-ons, the source code step. The commit's source with `BUILD-FIREFOX.md` and `build-firefox.sh`, which rebuild the package above file for file. |

The screenshots and the Edge logo come from the Store screenshots workflow's run (artifact `store-shots`); see Screenshots below.

## The stores' rules we found

Checked December 18, 2026.

**Edge Add-ons** ([Publish a Microsoft Edge extension](https://learn.microsoft.com/en-us/microsoft-edge/extensions/publish/publish-extension), updated November 23, 2026; [developer policies](https://learn.microsoft.com/en-us/legal/microsoft-edge/extensions/developer-policies), August 13, 2026; [alternative ways to distribute](https://learn.microsoft.com/en-us/microsoft-edge/extensions/developer-guide/alternate-distribution-options)):

- The package is a .zip with the manifest. No size limit is published. The store assigns the extension's ID ("generated automatically, and it cannot be customized"), so the package carries no `key`. An extension "must be updated only through Partner Center", so no `update_url`.
- Visibility **Hidden** keeps it out of search and browsing; people install it from the listing's URL, which we share. Hidden can be changed to Public later, and installs keep their updates.
- The name and the short description come from the manifest and can't be edited in Partner Center: the name is `extName`, the short description `extDesc` ("Saves your passwords and passkeys and fills them in on websites.").
- Properties: Category (required), Website, Support contact (a URL or an email), Mature content.
- Privacy page: a single-purpose statement, a justification for each permission in the manifest, whether it runs remote code, the kinds of user data it collects with three certifications, and the privacy policy's URL (required when it handles personal information).
- Each language in the package needs a Description (250 to 10,000 characters) and a logo (1:1, 300 by 300 recommended, at least 128 by 128). Up to 6 screenshots, 640 by 480 or 1280 by 800. Optional: a 440 by 280 tile, a 1400 by 560 tile, a YouTube video, up to 7 search terms of up to 30 characters (21 words in all).
- Notes for certification: test account and steps. Policy 1.3.1 requires a test account for anything behind a sign-in, and 1.3.2 a working server.
- Policies that touch our text: describe all functionality and limits (1.1.2), don't reference other browsers (1.1.2), disclose dependence on other software or services (1.2.3), disclose paid features and their price range (1.8.2), only the permissions it needs (1.6), no obfuscated code (1.1.7).
- Certification takes up to seven business days.

**Firefox Add-ons** ([Submitting an add-on](https://extensionworkshop.com/documentation/publish/submitting-an-add-on/), May 10, 2026; [signing and distribution](https://extensionworkshop.com/documentation/publish/signing-and-distribution-overview/); [self-distribution](https://extensionworkshop.com/documentation/publish/self-distribution/); [source code submission](https://extensionworkshop.com/documentation/publish/source-code-submission/); [built-in data consent](https://extensionworkshop.com/documentation/develop/firefox-builtin-data-consent/); [add-on policies](https://extensionworkshop.com/documentation/publish/add-on-policies/), December 1, 2026; [data consent announcement](https://blog.mozilla.org/addons/2025/10/23/data-collection-consent-changes-for-new-firefox-extensions/)):

- "On your own" is the unlisted choice: upload, automatic validation, then signing within 24 hours (longer if picked for manual review, which can happen to any add-on at any time). There's no listing step; the signed .xpi is downloaded from the version's page. Up to 200 MB a file.
- The add-on ID is the manifest's `browser_specific_settings.gecko.id`, `extension@passbundle.com`.
- Since November 3, 2025, a new add-on must have `browser_specific_settings.gecko.data_collection_permissions`, or it can't be submitted for signing. Firefox shows it from version 140, so the package asks for 140 or later. Once a version has it, every later one must.
- Source code: required for code made by minifiers, bundlers such as webpack, or other generators, with a README of build steps, the OS and tool versions, the lockfile, and every command. Reviewers build it (by default on Ubuntu 24.04 ARM64 with Node 24.14.0 and npm 11.9.0) and diff it against the package: "There must be no differences." The source can be up to 200 MB. The flow asks both listed and unlisted submissions whether there's source to upload.
- An unlisted add-on updates only from its own `update_url` or from a listed version on Firefox Add-ons. Ours has no `update_url`, so a signed copy is updated by installing the next one.
- Policies: listed and self-distributed add-ons follow the same policies; anything behind an account needs test credentials for reviewers; no obfuscated code.

## Listing text

US English. The Edge form gets the Description; Firefox's summary and description are for when the add-on is listed (an unlisted submission asks for none of it).

**Name** (from the manifest, both stores): PassBundle Password Manager

**Edge short description** (from the manifest, `extDesc`): Saves your passwords and passkeys and fills them in on websites.

**Firefox summary** (at most 250 characters; 230):

> Fills your logins, passkeys, cards, and addresses on websites from a vault that's encrypted on your device. Works with a PassBundle account on our hosted service (by invitation for now) or on your own server. Free and open source.

**Description** (Edge requires 250 to 10,000 characters; this is 2,758):

> PassBundle keeps your logins, passkeys, cards, and addresses in a vault that's encrypted on your device, and fills them in on websites.
>
> On a sign-in page, select the username or password field and pick your login from the menu that opens in it. When you sign in with a login PassBundle doesn't have yet, it offers to save it, and when you change a password, it offers to update the saved one. A one-time code you type into a sign-in page is never saved as your password.
>
> If a site has a field PassBundle doesn't fill on its own, right-click it and choose what goes there: the username, the password, the one-time code, one of the login's custom fields, or nothing. PassBundle remembers the choice on that login, on every device.
>
> It also:
> - makes passwords and passphrases with its generator
> - saves passkeys and signs in with them
> - shows two-step login codes for logins that have them
> - fills cards and addresses on checkout pages
> - reminds you before a saved license or certificate expires
> - locks after the time you choose, and unlocks with your master password or a PIN
>
> Your vault is encrypted on your device with a key made from your master password, which never leaves it. The server keeps only the encrypted vault, so we can't read your passwords.
>
> What it sends: your encrypted vault, to the server you sign in to. To show a site's icon next to a login, it asks that server for the icon, so the server learns which sites you have logins for; you can turn icons off. When you check a password against known breaches, it sends only the first five characters of the password's SHA-1 hash to Have I Been Pwned. Site fixes, which share how to fill a site's fields with other people on your server, are off until you turn them on, and a problem report is sent only when you click Send. In an organization, it also tells the server when you use a shared item, if the organization keeps an event log, and how many of your own passwords are weak or reused, never which, if the organization asks for those numbers. Details: https://passbundle.com/privacy/
>
> You need a PassBundle account, on PassBundle's hosted service (open by invitation for now) or on a PassBundle server that you or your organization run. If your organization set PassBundle up for you, the server is already filled in.
>
> The Free plan covers every password on every device. There's nothing to buy yet. When paid plans start on the hosted service, Premium will be $15 a year, for two-step login codes, file attachments, and file Sends; the other plans' prices are on https://passbundle.com/pricing/. Plans are bought on the website, not in the extension.
>
> PassBundle is free and open-source software under the GNU GPLv3. Its source is at https://github.com/passbundle/passbundle-clients.

The prices are site.json's (`prices.premium`); change them here when they change there.

**Category:** Edge: Productivity. Firefox, when listed: Privacy & Security.

**Website:** https://passbundle.com/

**Support:** hello@passbundle.com (Edge takes one support contact; Firefox, when listed, also takes https://passbundle.com/help/)

**Privacy policy URL:** https://passbundle.com/privacy/

**Search terms** (Edge, 7 at most): password manager, passkeys, autofill, password generator, two-step codes, open source, encrypted vault

**License** (Firefox, when listed): GNU General Public License v3.0

### Edge's Privacy page

**Single purpose:**

> PassBundle is a password manager: it keeps a person's logins, passkeys, cards, and addresses in their encrypted PassBundle vault and fills them in on websites.

**Permission justifications** (Partner Center lists the manifest's permissions; paste each):

| Permission | Justification |
|---|---|
| Host permissions (all http and https sites) | Finds sign-in, card, and address forms on the sites the person visits, fills them when asked, and offers to save a new login after a sign-in. |
| activeTab | Fills the current tab when the person uses the popup, the keyboard shortcut, or the right-click menu. |
| alarms | Runs the timers for the lock timeout, clearing a copied password from the clipboard, and syncing the vault. |
| clipboardRead | Before clearing the clipboard after the time the person set, checks that it still holds the password PassBundle copied, so it never clears something else. |
| clipboardWrite | Copies a username, password, or two-step code when the person chooses Copy. |
| contextMenus | The right-click menu on a page: fill a login, card, or address, copy a password, generate one, or choose what fills a field. |
| idle | Locks the vault when the computer is idle or locked, if the person chose that lock timeout. |
| nativeMessaging | Talks to the PassBundle desktop app, when installed, to unlock with the computer's own sign-in (Windows Hello, Touch ID). |
| notifications | Tells the person when a saved item is about to expire, and when the install command their organization ran has added them to it. |
| offscreen | Reads and writes the clipboard and the vault's local storage from the background, which Manifest V3 allows only through an offscreen document. |
| privacy | Turns off the browser's own password saving, and card and address autofill, when the person or their organization chooses, so two password managers don't compete. |
| scripting | Adds PassBundle's fill script to a page and its frames to find the forms and fill them. |
| storage | Keeps the encrypted vault and the settings on the device. |
| tabs | Reads the current tab's address to show the logins for that site, and opens PassBundle's pages in a tab. |
| unlimitedStorage | Keeps a large vault's encrypted copy on the device. |
| webNavigation | Fills forms in frames and after the page changes, and follows a sign-in across pages to offer saving it. |
| webRequest | Notices that a sign-in form was sent, to offer to save or update the login. |
| webRequestAuthProvider | Fills a site's own sign-in prompt (HTTP authentication) with a saved login. |

**Are you using remote code?** No, I am not using remote code.

**Data usage** (tick these; they match the privacy policy and what Firefox's manifest declares):

- Personally identifiable information: the account's email address and name.
- Authentication information: the sign-in, and the saved logins (encrypted).
- Financial and payment information: saved cards (encrypted). PassBundle never sees payment card details for its own plans; Stripe does.
- Web history: the sites of saved logins, when the server is asked for their icons, and a site's host when the person shares a site fix or sends a problem report.
- Website content: the names and labels of a page's fields, only in a shared site fix or a problem report.
- User activity is the one to decide: in an organization with an event log, the extension records when a person views, copies, or fills a shared item. It doesn't record clicks, scrolling, or typing.
- Leave the rest unticked: health, personal communications, location.
- Certify all three: not sold to third parties, not used for anything unrelated to the single purpose, not used for creditworthiness or lending.

**Privacy policy URL:** https://passbundle.com/privacy/

### Firefox's data collection

Nothing to fill in: the manifest declares it (`brand/apply.mjs` in passbundle-clients), and Firefox Add-ons reads it. Required, so Firefox shows them before installing: authentication information, personally identifying information, financial and payment information, browsing activity, and website content.

### Notes for the reviewers

For Edge's Notes for certification, and Firefox's notes to the reviewer if the form offers them. The owner fills in the account; never commit it here.

> PassBundle is a password manager. It needs an account on a PassBundle server; this test account is on our hosted service, PassBundle's default, with sample logins in its vault.
>
> Email: [owner fills in]
> Master password: [owner fills in]
>
> To sign in: select PassBundle in the toolbar, choose Sign in, keep PassBundle selected under "Where's your vault?", enter the email, choose Continue, enter the master password, and choose Sign in.
>
> To see it fill: open [a site's sign-in page with a saved login in this account], select the username field, and pick the login from the menu that opens in the field. Signing in on a site with no saved login shows the prompt to save it.
>
> The desktop app is optional (it unlocks the extension with Windows Hello); the extension works without it. The source is at https://github.com/passbundle/passbundle-clients.

## Screenshots

The Store screenshots workflow (`.github/workflows/store-shots.yml`) takes them from the real extension on the test server, with the website's made-up family, at 1280 by 800. Download the run's `store-shots` artifact. Upload in this order; Edge takes 6 at most.

| File | What it shows |
|---|---|
| `store-1-fill.png` | The menu inside the username field on a bank's sign-in page, with the bank's login. |
| `store-2-vault.png` | The popup's list of items, over that page. |
| `store-3-login.png` | The bank's login in the popup, with its two-step code. |
| `store-4-generator.png` | The password generator. |
| `store-5-save.png` | The prompt to save a new login after signing in on a library's site. |
| `store-logo.png` | Edge's Extension logo, 300 by 300 (not a screenshot). |

If the workflow can't run, take the same five by hand in a 1280 by 800 window with a test account, never a real one.

## The extension's IDs

Edge assigns the store copy's ID at the first upload; it's at the end of the listing's URL and on the extension's Overview page. Until it's known, nothing changes. Then one linked change, made by an agent: brand.json's `extension.edgeStoreId` (passbundle-clients), the server's `PASSBUNDLE_EXTENSION_IDS`, and the Edge placeholder in the install scripts and their tests. Tier 1 fails until all of them agree. Machines get it when the install command runs again; from then on it force-installs the store copy in Edge, gives it the install command's settings, and lets it reach the desktop app. Someone who also has the copy loaded by hand removes that one. Firefox Add-ons keeps `extension@passbundle.com`, so nothing changes for Firefox.

## Owner's steps

Before either store: merge the passbundle-clients pull request, then this one, and start the Extension release workflow from main (Actions, Extension release, Run workflow). Download the three store files from the new release, and the `store-shots` artifact from the newest Store screenshots run.

### Edge Add-ons (owner)

1. Open Partner Center (https://partner.microsoft.com/dashboard/microsoftedge/), Edge, Overview, and choose **Create new extension**.
2. Drag `passbundle-extension-chromium-store.zip` onto the page. Wait for it to pass validation, then **Continue**.
3. **Availability:** Visibility **Hidden**. Markets: leave all markets, unless you'd rather start with the United States. **Save & Continue**.
4. **Properties**, **Privacy**, and **Store listings**: the lead fills these in (below), or you paste them from this file.
5. **Store listings:** each language row must say Complete. For every row but English (United States), choose **Remove**. If Partner Center won't remove a language the package has, the lead pastes the English description and uses **Duplicate** for the logo and screenshots in each.
6. Choose **Publish**. In **Notes for certification**, paste the reviewers' notes with the test account's email and master password, then **Publish**.
7. When it's certified (up to seven business days), copy the extension's ID from its Overview page and send it to the lead.

### Firefox Add-ons (owner)

1. Sign in to PassBundle's developer account at https://addons.mozilla.org/developers/, and choose **Submit a New Add-on**.
2. Read the Firefox Add-on Distribution Agreement and the Add-on Policies, and accept them (only the first time).
3. **How to Distribute this Version:** choose **On your own**, then **Continue**.
4. **Upload Version:** select `passbundle-extension-firefox-amo.zip`. Compatible platforms: Firefox only (untick Firefox for Android). Wait for validation: warnings don't stop it; errors do, and go to the lead. **Continue**.
5. **Source code:** answer **Yes** and upload `passbundle-extension-firefox-source.zip`. **Continue**.
6. If the form offers notes to the reviewer, paste the reviewers' notes with the test account. **Submit Version**.
7. When Mozilla's email says it's signed (up to a day), open the add-on, **View All** versions, the version, and save the .xpi from its file link. Send it to the lead to put where invitees get it.

### What the lead can do

Everything in Edge's Properties, Privacy, and Store listings pages, from this file: Category, Website, Support contact, Mature content (no), the single purpose, each permission's justification, remote code (No), the data usage ticks and certifications, the privacy policy URL, the Description, the logo, the screenshots, and the search terms. Removing the extra language rows. Checking the validation messages of both uploads. After Edge's ID arrives, the linked ID change. The owner accepts agreements, chooses the visibility and distribution, enters the test account, and presses Publish and Submit.
