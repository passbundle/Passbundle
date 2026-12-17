# The command-line tool

`passbundle` reads and changes your vault from a terminal or a script: pull a password into a deployment script, create items from a template while setting up a client, or check what a folder lets you do. It's PassBundle's build of the open-source Bitwarden command-line tool (passbundle-clients, `apps/cli`), so its commands are the ones Bitwarden's documents, under PassBundle's name, with PassBundle's rules on top: folder permissions, item templates, item history, and the sign-in rules your organization sets.

It runs on macOS (Apple silicon and Intel), Linux (x64 and arm64), and 64-bit Windows, as one program with nothing else to install.

## Install

No release has been published yet. Until the first one, build it yourself ("Building it yourself" below). Releases will be at https://github.com/passbundle/Passbundle/releases?q=cli-v&expanded=true (tagged `cli-v0.1.N`), each with one archive per platform:

| File | For |
|---|---|
| `passbundle-<version>-macos-arm64.tar.gz` | Macs with Apple silicon |
| `passbundle-<version>-macos-x64.tar.gz` | Intel Macs |
| `passbundle-<version>-linux-x64.tar.gz` | 64-bit Intel and AMD Linux |
| `passbundle-<version>-linux-arm64.tar.gz` | 64-bit ARM Linux |
| `passbundle-<version>-windows-x64.zip` | 64-bit Windows 10 and 11 |

macOS and Linux, for yourself:

```sh
version=0.1.5   # the release you picked
curl -LO "https://github.com/passbundle/Passbundle/releases/download/cli-v$version/passbundle-$version-linux-x64.tar.gz"
curl -LO "https://github.com/passbundle/Passbundle/releases/download/cli-v$version/SHA256SUMS"
shasum -a 256 -c SHA256SUMS --ignore-missing
mkdir -p ~/.local/bin && tar -xzf "passbundle-$version-linux-x64.tar.gz" -C ~/.local/bin passbundle
passbundle --version
```

For everyone on the computer, extract it into `/usr/local/bin` instead (with `sudo`). On a Mac, a copy downloaded with a browser is quarantined and Gatekeeper stops it (it's signed ad hoc, not by Apple yet): download with `curl` as above, or run `xattr -d com.apple.quarantine passbundle` once.

Windows (PowerShell): extract the zip, put `passbundle.exe` in a folder of your own such as `%LOCALAPPDATA%\Programs\PassBundle`, and add that folder to your PATH. SmartScreen may warn the first time (it isn't code-signed yet): More info, then Run anyway.

### Checking a download

`SHA256SUMS` lists each file's SHA-256, and `manifest.json` names each archive with its size and SHA-256 and the passbundle-clients commit it was built from. When a release has `manifest.json.csig`, it's the base64 of the manifest's signature with the CLI release key: ML-DSA-87 and ECDSA P-384 together (RFC 10073's composite signature, with the ctx `PassBundle CLI release v2`; DESIGN.md, "Quantum-safe encryption", "Signatures"), over the manifest's exact bytes. Both halves must check. The CLI release key is its own key, not the desktop apps' update key. Its public key is:

```
(not made yet: until it is, a release has no manifest.json.csig, so check it against SHA256SUMS)
```

To check a signature, from a checkout of this repository, with Rust installed (the tool builds the first time; it reads `manifest.json.csig` beside the manifest):

```sh
cargo run --release --locked --manifest-path tools/release-signing/Cargo.toml -- \
  verify --use cli --public-key '<the CLI release key's public key>' manifest.json
```

Then check your archive's SHA-256 against the manifest's.

### Updates

`passbundle update --check` says whether there's a newer release, and `passbundle update` installs it in place of the program you ran. Nothing checks by itself: a script's tool never changes under it. `passbundle --version` prints the version you have.

```sh
passbundle update --check          # says what's available; changes nothing
passbundle update --check --raw    # only the newer version, or nothing
passbundle update
```

Until the CLI release key is made (below), releases aren't signed, and both say updates aren't available yet: install the newest release the way you installed this one.

What `update` checks before it changes anything (DESIGN.md, "Command-line tool", "Updating itself"):

- It asks GitHub's API for this repository's releases tagged `cli-v...` that are newer than your copy, and takes files only from GitHub's own addresses over HTTPS, never anywhere a redirect points elsewhere.
- The release's `manifest.json` must be signed with the CLI release key, which is compiled into the tool: both halves of its ML-DSA-87 and ECDSA P-384 signature (`manifest.json.csig`). A release without `manifest.json.csig` is refused as unsigned.
- The manifest must be the command-line tool's, for that release's tag and version, newer than your copy, and name exactly one archive for your computer. The archive must have the manifest's size and SHA-256, and hold only the program, `LICENSE.txt`, and `README.txt`.
- The new program must start and say it's that version.

Where it puts it:

- **macOS and Linux:** it writes the new program next to the old one and renames it over the old one in one step, keeping the old one's permissions. A copy that's running keeps running.
- **Windows:** a running program can't be replaced, so it renames `passbundle.exe` to `passbundle.exe.old` and puts the new one in its place; the next time the tool starts, it deletes the `.old` file. If an earlier update's `.old` is still running, `update` stops and says so: close it and run `update` again.

Where it won't, it says how to update instead and changes nothing: when you run it as root (or `sudo`), or as an administrator on Windows; when the program is in a system or package manager's place (`/usr/local/bin`, `/opt`, Homebrew's, Program Files, Scoop's, and the like); or when the program or its folder isn't yours alone (someone else owns it, or others can change it). Install the new release there the way you installed this one. So a copy you installed for yourself (`~/.local/bin`, `%LOCALAPPDATA%\Programs\PassBundle`) updates itself, and one installed for everyone on the computer is updated by whoever installed it. `update --check` still reports in either case.

It goes through `https_proxy` (or `http_proxy`) when one is set, and sends no GitHub token.

## Sign in

The tool talks to PassBundle's own service, `https://vault.passbundle.com`, unless you point it at your MSP's or your own server:

```sh
passbundle config server https://vault.example.com
passbundle config server                    # shows the server it uses
passbundle config server vault.passbundle.com   # back to PassBundle's
```

Sign out first to change it. A server with a certificate from a private certificate authority needs that authority's certificate: `export NODE_EXTRA_CA_CERTS=/path/to/ca.pem`.

### With an API key (for scripts)

Each person's API key is under Settings, Security, Keys, View API key in the web vault. It signs in without the master password or two-step login, but the vault stays locked until the master password unlocks it:

```sh
export PASSBUNDLE_CLIENTID='user.xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx'
export PASSBUNDLE_CLIENTSECRET='...'
passbundle login --apikey
export PASSBUNDLE_SESSION="$(passbundle unlock --passwordenv PB_MASTER_PASSWORD --raw)"
```

`--passwordenv` names the variable that holds the master password, and `--passwordfile` a file whose first line it is, so neither shows up in your shell history or the process list. Typed as an argument instead (`passbundle unlock <password>`), it still works, and the tool warns that other programs on the computer can read it.

### With your email and master password

```sh
passbundle login ana@example.com                       # asks for the password and the code
passbundle login ana@example.com --passwordenv PB_MASTER_PASSWORD --method 0 --code 123456
```

`--method` is the two-step login method (0 an authenticator app, 1 email); `--code` its code.

### With another device's approval

On a computer where the tool has signed in to your account before, it can sign in again without your master password: a device where you're signed in with your master password or your organization's single sign-on (the web vault, the browser extension, or PassBundle's app) approves it.

```sh
passbundle login ana@example.com --device
```

The tool prints a fingerprint phrase first (five words), then waits up to 15 minutes. On the other device, open the request (in the web vault: Settings, Security, Devices, then the device with "Request pending"; the extension and the app show it themselves), and approve it only if it shows the same phrase and you started this sign-in yourself. Approving asks you to confirm it's you first: your master password, or biometrics where they're set up. The tool then signs in and unlocks, and prints your session key as a password sign-in does. Ctrl-C stops it; nothing is signed in, and the request expires on the server.

- It works only on a computer where the tool signed in to your account before (with your password or an API key) and kept its data folder, as the web vault and the extension only offer it on a browser that signed in before. Elsewhere it says to sign in once first.
- Two-step login still applies: the tool asks for its code as after a password (`--method` and `--code` in a script).
- If your organization requires single sign-on, an approval doesn't stand in for it: the device approving is told to sign in with single sign-on here instead, and sends nothing, so run `passbundle login --sso <identifier>`. (An approval from before your organization required it gets the tool to say so itself.)
- If your role requires two-step login and you haven't set up a method that counts (an authenticator app, a security key or passkey, or Duo), the device approving is told to set it up in the web vault first, and sends nothing; once it's set up, approve the same request again, and the tool asks for the code. (An approval from before your role required it gets the tool to print the server's message.)
- A session the tool starts this way can't approve another device's sign-in.

### With your organization's single sign-on

If your organization signs you in with Microsoft Entra ID, link your account once in the web vault (the organization's menu, Link SSO), then:

```sh
passbundle login --sso contoso      # your organization's SSO identifier
```

The tool opens your browser to the web vault's sign-in page, which says it's for the command-line tool: press Continue. Then PassBundle's server asks once more, on a page of its own naming the organization and the address the sign-in goes back to: press Continue to Microsoft, sign in, and the browser hands the sign-in back to the tool, which listens on `http://localhost` (the first free port of 8065 to 8070) on the computer you run it on. The tool also prints the first address, for when no browser opens; open it in a browser on the same computer. Your master password still unlocks your vault: `passbundle unlock`.

Neither page goes on by itself, whatever the link that opened it says (an organization's identifier, or your email), and the server's Continue works only from its own page, in the browser it was shown in, once, within ten minutes. So a link someone sends you can't sign in the tool, or something else listening on that port (another person's program, on a shared server), without your two clicks: press Continue only for a sign-in you just started.

### What your organization's rules do here

- **Require single sign-on:** your password sign-in is sent to single sign-on. In a terminal, the tool opens it for you; with `--nointeraction` it says to run `passbundle login --sso <identifier>`. If your account isn't linked yet, it says to link it in the web vault first. An API key still signs in, as Bitwarden's does; your organization's Single sign-on page can replace members' API keys when it turns the requirement on.
- **Two-step login for admins** (DESIGN.md, "Two-step login for admins"): where your organization requires it of your role (owners, admins, custom roles that manage members, groups, shared folders, policies, or account recovery, and an MSP's staff; or every member, where it requires it of everyone, DESIGN.md "Two-step login for everyone"), a password sign-in needs an authenticator app, a security key, or Duo; email codes don't count. With one set up, `passbundle login` asks for its code (`--method 0 --code ...` for an authenticator app). Without one, the server refuses, and the tool prints its message, which says to set it up in the web vault; the tool can't set it up. Your organization's own single sign-on meets the requirement for admins and custom roles, never for owners or an MSP's staff. An API key skips two-step login, as Bitwarden's does, so it's refused for someone the rule covers who has no method that counts; once they have one it signs in, but the server refuses its session any admin work (`list org-members`, `confirm org-member`, creating or editing an organization's collections, the MSP console's own endpoints) with a 401. Your own vault's items and folders work as usual. For admin work, sign in with your password and two-step login.
- **Your vault timeout** doesn't apply: a session lasts until you `passbundle lock` or `passbundle logout`, or the server ends it.
- **Master password re-prompt:** an item marked for it asks for your master password again in the tool too ("Items that ask for the master password again" below).

## Sessions and environment variables

`unlock` prints a session key; every command that reads your vault needs it, from `PASSBUNDLE_SESSION`. Anyone with the key and your data folder can read your vault, so keep it in a variable of the script that needs it, never in a file or on a command line, and `passbundle lock` when you're done (which makes it useless). Give the session key and the master password through variables only: the tool still takes `--session <key>` and a password typed as an argument, and warns each time, since other programs on the computer can read a command line and your shell may keep it.

| Variable | What it does |
|---|---|
| `PASSBUNDLE_SESSION` | The session key from `unlock` |
| `PASSBUNDLE_CLIENTID`, `PASSBUNDLE_CLIENTSECRET` | Your API key, for `login --apikey` |
| `PASSBUNDLE_NOINTERACTION` | `true`: never wait for someone to type (or `--nointeraction`); set it in every script |
| `PASSBUNDLE_RAW`, `PASSBUNDLE_RESPONSE`, `PASSBUNDLE_PRETTY`, `PASSBUNDLE_QUIET`, `PASSBUNDLE_CLEANEXIT` | `true`: as `--raw`, `--response`, `--pretty`, `--quiet`, `--cleanexit` |
| `PASSBUNDLE_APPDATA_DIR` | Where the tool keeps its data (below) |
| `PASSBUNDLE_TOKEN` | A script token, for `script get` ("Script access" below); the PowerShell module reads the same one |
| `PASSBUNDLE_SERVER` | The server `script get` asks, unless `--server` says another |
| `PASSBUNDLE_DEBUG` | `true`: log more |

Scripts written for the Bitwarden tool work once `bw` becomes `passbundle` and `BW_` becomes `PASSBUNDLE_`. The tool ignores Bitwarden's own `BW_` variables, so a Bitwarden session or API key left in a shell is never sent to a PassBundle server.

Its data is in `~/Library/Application Support/PassBundle CLI` on a Mac, `$XDG_CONFIG_HOME/PassBundle CLI` or `~/.config/PassBundle CLI` on Linux, and `%AppData%\PassBundle CLI` on Windows, or wherever `PASSBUNDLE_APPDATA_DIR` says (one per account to run several at once). Its `data.json` holds the server's address, your encrypted vault, your session's tokens, and, after `login --apikey`, your API key's client secret, readable as it is. Anyone who can read it can sign in as you without your master password (and read your vault with your session key too), so:

- The tool refuses a data folder someone else owns, or that others can change (Mac and Linux), and says how to fix it. It makes a new one yours alone (0700 on Mac and Linux; on Windows, an access list for you alone), and sets `data.json` to 0600 every time it starts.
- Replace your API key (Settings, Security, Keys, Rotate API key) if a copy of the folder may have got out, and `passbundle logout` on a computer you're done with.
- There's no portable mode: a folder next to the program isn't used.

## Common scripting

Everything prints JSON (`--pretty` to read it, `--raw` for a single value, `--response` for `{"success": ..., "data": ...}` with errors as JSON too). A command that fails exits with 1, unless `--cleanexit`.

```sh
export PASSBUNDLE_NOINTERACTION=true

# A password into a variable, by id, or by a search that finds one item.
db_password="$(passbundle get password 7cbd0d22-87c5-4c6d-b2a1-ae6f0115d1a3)"
db_password="$(passbundle get password 'SQL prod')"

# The username and a one-time code.
passbundle get username 'SQL prod'
passbundle get totp 'Domain admin'

# Every item in a shared folder, as names and usernames (with jq).
passbundle list items --collectionid "$folder_id" | jq -r '.[] | [.name, .login.username] | @tsv'

# A custom field's value.
passbundle get item 'Router' | jq -r '.fields[] | select(.name == "Wi-Fi password") | .value'

# What you can do in each shared folder.
passbundle list collections | jq '.[] | {name, permissions}'

# A new item from one of your templates, into a client's folder.
passbundle list templates | jq -r '.[] | [.id, .group, .name] | @tsv'
passbundle get template "Wi-Fi network" \
  | jq --arg org "$org_id" --arg folder "$folder_id" \
      '.name = "Office Wi-Fi" | .organizationId = $org | .collectionIds = [$folder]
       | (.fields[] | select(.name == "Network name")).value = "Contoso-Guest"
       | (.fields[] | select(.name == "Password")).value = "correct horse staple"' \
  | passbundle encode | passbundle create item

# Generate a password and change an item's.
new="$(passbundle generate --length 24 -ulns)"
passbundle get item "$id" | jq --arg p "$new" '.login.password = $p' | passbundle encode | passbundle edit item "$id"

# An item's earlier versions (who changed it and when; the old values where you may see them).
passbundle get history "$id" | jq '.[] | {revisionDate, savedBy, password: .item.login.password}'

passbundle sync     # get changes made elsewhere since unlocking
passbundle lock
```

PowerShell:

```powershell
$env:PASSBUNDLE_NOINTERACTION = 'true'
$env:PASSBUNDLE_SESSION = passbundle unlock --passwordenv PB_MASTER_PASSWORD --raw
$item = passbundle get item 'SQL prod' | ConvertFrom-Json
$cred = [pscredential]::new($item.login.username, (ConvertTo-SecureString $item.login.password -AsPlainText -Force))
```

## Items that ask for the master password again

An item marked "Master password re-prompt" (in the web vault's or the app's item editor) asks for your master password before the tool shows or changes its secrets: `get item`, `get password`, `get totp`, `get notes`, `get exposed`, `get attachment`, and `edit item`, and an `export` that would write one. In a terminal, the tool asks once for the command; a wrong password refuses.

```sh
passbundle get password 'Domain admin'          # in a terminal: asks for the master password
passbundle get password 'Domain admin' --reprompt-ok   # a script approved to read such items
```

- **In a script** (with `--nointeraction` or `PASSBUNDLE_NOINTERACTION`, or when its input or error output isn't a terminal, as under cron, CI, or an RMM), it can't ask, so it refuses and says so. Add `--reprompt-ok` to each command of a script that was approved to read or change such items. There's no environment variable for it, so it can't be switched on for a whole shell by accident.
- **Everywhere else** (`list items`, `get history`, and the item `create` and `edit` answer with), such an item shows its plain values only, as an item you can't see the passwords of does (below), and its notes empty too.
- **`serve`** never asks: it refuses those routes for such an item, and lists its plain values only, unless you start it with `passbundle serve --reprompt-ok`. A request can't turn that on.
- An account without a master password (one that unlocks with a key connector) isn't asked, as in the web vault.

Re-prompt is a second check against someone using your unlocked session, not encryption: anyone with your session key and data folder could decrypt the item with their own tools.

## Script access

A script that needs a credential but shouldn't hold a person's account uses a script token (docs/script-access.md): an organization's owners and admins, its MSP's admins, and its MSP's technicians with script access make one in the web vault (Settings, Joining and security, Script access), granting it chosen fields of chosen items. On Windows the PowerShell module reads it; on a Mac or Linux, `passbundle script get` does the same, with nothing else: no sign-in, no session, and no data folder (it doesn't read or write one).

```sh
# Your RMM's secret variable, and your MSP's server (unless it's vault.passbundle.com).
export PASSBUNDLE_TOKEN='pbs1_...'
export PASSBUNDLE_SERVER='https://vault.example.com'

admin_password="$(passbundle script get 'Domain admin')"
admin_user="$(passbundle script get 'Domain admin' --field username)"
code="$(passbundle script get 'Domain admin' --field totp)"
api_key="$(passbundle script get 0d1e2f3a-4b5c-4d6e-8f70-819a2b3c4d5e --field 'API key')"
```

- **The item:** its id, or its name among the token's items (case doesn't matter; if two have the name, ask by id). The settings page shows the first item's id when it shows the token.
- **`--field`:** `username`, `password` (when `--field` is left out), `totp` (a current one-time code, made on this computer from the copied secret), or a custom field's name. Anything the token wasn't granted is refused: "This token wasn't granted 'PIN' of Domain admin."
- **The token:** from `PASSBUNDLE_TOKEN`, or else the first line on stdin (`printf '%s\n' "$token" | passbundle script get 'Domain admin'`). It's the variable the settings page names and the PowerShell module reads, so an RMM sets one secret variable for Windows, Mac, and Linux scripts alike. Upstream's code reads no variable of that name, and the tool doesn't copy it to one. `--token <token>` works too, with a warning on stderr: other programs on the computer can read a command line, and your shell may keep it.
- **The server:** `--server`, else `PASSBUNDLE_SERVER`, else PassBundle's own service; https only. A private certificate authority's certificate goes in `NODE_EXTRA_CA_CERTS`, as for the rest of the tool.
- **What it prints:** the value alone (with no newline when it goes to another program, so `$(...)` gets it exactly), or `{"success": true, "data": {"object": "string", "data": ...}}` with `--response`. A refusal goes to stderr and exits with 1, unless `--cleanexit`: a revoked or expired token, one whose maker no longer manages the organization, or one used from a network it isn't allowed on ("The server refused the token: ..."), an item it can't read, a field it wasn't granted, or more than 60 reads in a minute.
- **What it checks:** the copy is decrypted on this computer with a key from the token, which the server never has; one that doesn't open with it, or that was made for another token or item, is refused, so a server can't hand the script something else.

## The local API

`passbundle serve` answers the same commands over HTTP (`--port`, default 8087), for tools that would rather call an API. Whatever reaches it can read and change your vault while it's unlocked, without your session key or master password, so:

- It listens only where this computer alone can reach it: `localhost` (the default), `127.x.x.x`, `::1`, or a Unix socket (`--hostname unix:///path`). Any other address, every interface (`all`) included, needs `--unsafe-network`, and is your call: only behind something else that limits who reaches it.
- Even on `localhost`, every program and every person on the computer can reach it while it runs, so start it only where that's fine (not on a shared server or jump box) and stop it when you're done. It refuses requests from web pages (their `Origin`) and to host names it doesn't expect.
- It never asks for the master password: an item marked "Master password re-prompt" gives its plain values only, and its secrets are refused, unless you start it with `--reprompt-ok` (above).

## See passwords

A shared folder can let someone use its items' passwords without seeing them (the "Can view but not see passwords" preset, or "See passwords" off in a custom grid; DESIGN.md, "Folders and permissions"). The tool follows the same rule as the web vault, the extension, and the apps, from the same list of what's plain (`libs/common/src/vault/keykeeper/hidden-secrets.ts`): only an item that says you may see its passwords shows them.

For an item you can't see the passwords of:

- `get item`, `list items`, and `serve` give its plain values only: its name, notes, websites, username, a card's holder, brand, and expiry, an identity's name and contact details, an SSH key's public key, and the like. Its secrets (password, one-time code, card number and code, SSN, passport and license numbers, private key, bank account number, PIN, IBAN, SWIFT, hidden fields, linked fields that fill a secret) are empty, and its passkeys and password history aren't there at all. Hidden fields stay listed by name, without values.
- `get password`, `get totp`, and `get exposed` refuse it: "You can't see this item's passwords: the shared folder it's in lets you use them, not see them."
- `edit item` keeps its secrets as they are: send them back empty, as `get item` shows them, and they're kept. A request with any value for one is refused, even its real value (so an edit can't be used to check a guess), and so is adding or removing a hidden field, or changing the item's type.
- `report password-health` leaves it out, so it can't tell you whether its password is weak, breached, or the same as one of yours.
- `get history` shows when it changed and by whom, never earlier values.
- `export` never puts it in a file: your own export holds only your own items, and an organization's export (`export --organizationid`) holds only the items in its folders where you have the export permission, which only comes with see passwords. Owners, admins, and a custom role with import and export and access to all items, who see everything, export the whole organization. Someone who can export none of its folders is told so, with no file.
- Item templates made from it come without its hidden defaults.
- Its attachments still download (`get attachment`), as in the web vault and the extension: they're part of seeing the item, which the server decides, not of seeing its passwords.

Breach checks: `get exposed` and `report password-health` ask Have I Been Pwned's Pwned Passwords service (`api.pwnedpasswords.com`) about passwords you can see, sending only the first 5 characters of each one's SHA-1 hash (k-anonymity); `report password-health --no-check-exposed` sends nothing.

Anyone who can decrypt an item can take it apart with their own tools, which is why the server enforces what it can (who reaches a folder, and who can edit, delete, or read history there) and the apps enforce the rest; see DESIGN.md, "What the server enforces, and what the apps do".

## Templates and history

- `passbundle list templates` lists what the web vault's "New item from a template" offers: each MSP's templates, each organization's, your own, then the built-in ones (API key, server, database, Wi-Fi network, router, software license, domain, certificate, email account, membership). `passbundle get template <id or name>` gives a new item from one, to fill in and `create`. Upstream's JSON templates (`get template item`, `get template folder`) are still there.
- `passbundle get history <item>` lists an item's earlier versions, newest first, with when and by whom (by name where you may list the organization's members). The server shows them only where a folder lets you view the item's history. Restoring or deleting versions is in the web vault and the extension.

## What it doesn't do

- Checking for updates by itself (`passbundle update` does when you run it; see Updates).
- Secrets Manager: upstream's separate tool isn't part of PassBundle. Script access tokens, for scripts that shouldn't hold a person's account, are `script get` ("Script access" above) and the PowerShell module (docs/script-access.md).
- Approving another device's sign-in (it only asks), and unlocking with a key connector or a trusted device (PassBundle has neither yet).
- Making accounts or organizations, and organization administration beyond what upstream's tool does (listing and confirming members, folders and their access).

## Building it yourself

From a passbundle-clients checkout with its dependencies installed (`npm ci`), and this repository's `tools/cli` with its own (`npm ci --ignore-scripts`):

```sh
tools/cli/pack.sh ../passbundle-clients 0.1.0-local macos-arm64 out
```

It applies the brand with that version (`BRAND_CLI_VERSION`, for `brand/apply.mjs`), builds `apps/cli` for production, packs it with Node.js 24 for the platform (with pkg, as upstream packs its open-source build, at a version pinned in `tools/cli/package-lock.json`; pkg downloads its Node.js build from its own GitHub releases and checks its SHA-256; Node 24.20.0 with pkg-fetch 3.6.6, and it must stay 24.5 or later, whose OpenSSL offers post-quantum key agreement, X25519MLKEM768, first: `e2e/tests/cli/cli-tls.spec.ts` checks the packed program), checks the program's version and help, and puts the brand back. Platforms are `linux-x64`, `linux-arm64`, `macos-x64`, `macos-arm64`, and `win-x64`, each built on a computer of that kind. Without packing, `npm run build:oss:prod` in `apps/cli` after `node brand/apply.mjs` gives `apps/cli/build/bw.js`, which runs with `node`.

## Releases

`.github/workflows/cli-release.yml`, started by hand from main with the passbundle-clients branch or commit to build (by default `keykeeper`; it refuses anything that isn't on `keykeeper`, whose tier 1 checks have passed): a plan job, a build per platform with no secrets (Node.js 24.21.0 pinned for the build), a sign job that alone may hold the CLI release key and runs nothing from any repository, and a publish job that alone can write. Releases are tagged `cli-v<major>.<minor>.<run number>`, never marked as this repository's latest, and carry the five archives, `manifest.json`, `SHA256SUMS`, and, once the CLI release key is made, `manifest.json.csig`. No release has been published yet: the first is a run the owner starts.

### The CLI release key

A composite ML-DSA-87 and ECDSA P-384 key of its own, for the command-line tool's releases only (the desktop apps' update key stays theirs). Until it's made, releases go out with `SHA256SUMS` and an unsigned manifest. The owner makes it once, with `tools/release-signing/make-key.sh cli` ("Making the signing keys", below), then:

1. Runs the `gh secret set PASSBUNDLE_CLI_RELEASE_COMPOSITE_KEY ...` command the script prints. It's best in an environment named `cli-release` whose deployment rule allows only `main` (Settings, Environments; then uncomment `environment: cli-release` in the workflow's sign job, and add `--env cli-release` to the command), or as a repository secret as printed.
2. Puts the public key the script printed in the workflow (`CLI_RELEASE_PUBLIC_KEY`) and in "Checking a download" above, in one commit, and in passbundle-clients' `brand/brand.json` (`cli.releaseKeys`, a list), which compiles it into the tool for `passbundle update`. Tier 1 checks the workflow's key is in that list, that the list is empty while the workflow pins none, and that neither is ever one of the test vectors' keys. A secret without that pin, or that doesn't match it, stops the release rather than signing. Copies built before the key was in `releaseKeys` say updates aren't available: install the first signed release by hand.
3. Keeps the key file offline, with a backup (a password manager's attachment or an encrypted drive), and deletes it from the computer it was made on.

Replacing it: make a new one the same way. First add its public key to `cli.releaseKeys` in passbundle-clients (keeping the old one) and release that, signed with the old key, so copies learn the new key. Once copies have had time to update, change the secret and both pins in one commit. Drop the old key from `cli.releaseKeys` in a later release. Releases signed with the old key still check with the old public key, which "Checking a download" should then list as the key for releases before the change. If the key leaks, do it all at once: a release signed with the old key that lists only the new one.

## Making the signing keys

Every key PassBundle signs its software with is a composite ML-DSA-87 and ECDSA P-384 key (RFC 10073; DESIGN.md, "Quantum-safe encryption", "Signatures"), and every check takes a signature only when both halves check. No key is made by CI or by anyone but the owner, and the test vectors' keys (`docs/vectors/signed-releases-v2.json`) are never one: every repository has a test that a build trusts none of them.

`tools/release-signing/make-key.sh <which>` makes one, on the computer it runs on, with this repository's offline signing tool (`tools/release-signing`, which the script builds with Rust's cargo the first time; RustCrypto's ML-DSA and P-384, and the OS's random source). It writes the private key to a new file that only you can read, in `~/.config/passbundle/keys` (or `$PASSBUNDLE_KEYS_DIR`), never over one that's there, and prints only the public key, a long line of base64, and where that goes. For a key a release workflow signs with, it prints the `gh secret set` command for you to run yourself, which reads the file into the secret without printing it. A key file is RFC 10073's private key in base64 (ML-DSA-87's 32-byte seed, then P-384's ECPrivateKey), which is also what the release workflows read from their secrets.

| `make-key.sh` | The key | Its file | Where it's used | Where its public key goes |
|---|---|---|---|---|
| `desktop-test` | The Windows and Linux test releases' composite test release key | `desktop-update-composite.key` | The `PASSBUNDLE_DESKTOP_UPDATE_COMPOSITE_KEY` secret of passbundle-apps, which its release workflows sign `manifest.json.csig` with | `UPDATE_COMPOSITE_PUBLIC_KEY` in passbundle-apps' `windows-release.yml` and `linux-release.yml`, and `PINNED_KEYS` in its `core/src/updates/mod.rs`, in one commit (its CI checks they agree) |
| `cli` | The command-line tool's release key | `cli-release.key` | The `PASSBUNDLE_CLI_RELEASE_COMPOSITE_KEY` secret here ("The CLI release key", above) | `CLI_RELEASE_PUBLIC_KEY` in `cli-release.yml`, "Checking a download" above, and `cli.releaseKeys` in passbundle-clients' `brand/brand.json` |
| `agent` | The desktop agent's update key, offline | `agent-update.key` | Signing the update task's manifests by hand (passbundle-apps `agent/README.md`, "The update key") | passbundle-apps' `agent/update-key.pub`, its only line |
| `site-rules-root` | The site rules feed's root, offline: it only certifies signing keys | `site-rules-root.key` | `release-signing certify`, below | `PASSBUNDLE_SITE_RULES_KEYS` in passbundle-clients' `apps/browser/src/autofill/keykeeper/site-rules-keys.ts` |
| `site-rules-signing` | A site rules feed signing key, which the root certifies for a time | `site-rules-signing.key` | `tools/site-rules/sign.mjs --key` | Nowhere in the code: each feed's manifest names it, with the root's certificate |

**The desktop test release key, first.** The Windows and Linux test releases update themselves, and builds from the one that reads `manifest.json.csig` take nothing else. So, in this order: run `make-key.sh desktop-test`; run the `gh secret set` it prints; put its public key in the two workflows and in `PINNED_KEYS`, in one passbundle-apps commit. Until then its release workflows stop at their sign job and say so, and publish nothing a build couldn't check. The first release after that carries both `manifest.json.sig` (with the Ed25519 test key's secret, `PASSBUNDLE_DESKTOP_UPDATE_KEY`, which builds out there now check) and `manifest.json.csig`, so those builds update to it, and every build from then on reads only `manifest.json.csig`. Once that release has had time to reach copies (they check daily), the Ed25519 secret can go: the workflows then sign only `manifest.json.csig`, and say so. For launch, the release key moves offline, rotated in as "Desktop updates" in DESIGN.md says (a build pins a list).

**Keys kept offline** (the agent's update key and the site rules root) are best made on a computer that's never online: build the tool on another computer (`cargo build --release --locked --manifest-path tools/release-signing/Cargo.toml`), copy `tools/release-signing/target/release/release-signing` over, and run `release-signing new-key <file>` there, which is what the script runs. Keep two copies in two places (DESIGN.md, "Fill rules for everyone", "Who signs").

**Certifying a feed's signing key** with the root, for a time no longer than you'll want it trusted:

```sh
release-signing certify --root site-rules-root.key --key '<the signing key's public key>' \
  --start 2027-01-01T00:00:00Z --end 2027-04-01T00:00:00Z > signing-key.json
node tools/site-rules/sign.mjs --key ~/.config/passbundle/keys/site-rules-signing.key \
  --signing-key signing-key.json --rules rules.json --out feed --sequence 1
```

The extension takes a feed only when a root it has built in certified the key that signed it, and both its clock and the feed's `issued` are within the key's start and end (both included). A root never signs a feed itself. An operator's own feed needs no certificate: its server names its key (`SITE_RULES_FEED_KEY`, the public key of a `make-key.sh site-rules-signing` key, or any composite key).

**Signing by hand** (the agent's manifests, say): `release-signing sign --use <desktop|agent|cli|site-rules> --key <file> --public-key '<its public key>' <file>` writes `<file>.csig`, deterministically (ML-DSA's deterministic variant and RFC 6979's nonces), after checking it with the public key alone; `release-signing verify` checks one as the apps do.

## Tests

Jest in passbundle-clients for everything PassBundle changes in the tool (`apps/cli/src/keykeeper/*.spec.ts`, and upstream's specs for the commands it touches; `script-access.spec.ts` checks `script get` against `docs/vectors/script-access-v1.json`, a copy of which sits next to it, through the tool's own code: the token, the auth secret and key, each refused copy, each field, RFC 6238's codes, where the token comes from, and the server's refusals), and tier 1 here, which builds the tool as a release does (`tools/cli/pack.sh`, Linux x64) and runs `e2e/tests/cli` against the test server: `script get` with a token made through the API reads each field from the variable, stdin, and `--token` (which warns), writes nothing in an empty home folder, refuses another item's copy, a forged one, and a field it wasn't granted, and is refused once the token is revoked (`script-access.spec.ts`); a member signs in with an API key, unlocks, lists items, gets a password from a folder where she may see passwords and is refused one where she may not (by id, by search, its code, its breach count), gets that item's plain values, each folder's permissions, item history with and without earlier values, and templates; Bitwarden's variables are ignored and the brand's work; every command's help names PassBundle, never Bitwarden; every kind of item's plain values only, through `get`, `list`, `serve`, and export; an organization's export by role (`organization-export.spec.ts`: the whole organization for its owner and a custom role with access to all items, only the folders where they can export for a member and a custom role without it, who stay signed in, and a refusal with no file for a member who can export nothing); `serve` refusing to listen beyond this computer; a warning for a session key on the command line; a data folder others can change refused; single sign-on through the web vault's page and the server's own page and the Entra stand-in back to the tool's listener (on the next port when the first is taken), and a link with only an email never starting it; and, with Require single sign-on, what a script is told, and an API key still signing in; a sign-in the web vault approves (`login --device`), after which the tool lists items; an item marked "Master password re-prompt" refused to a script's `get password` and given with `--reprompt-ok`; and `update` saying updates aren't available while no key is made, with the workflow's key and the tool's agreeing. Jest covers each of `update`'s checks against a stand-in for GitHub (never a real release) and its test vectors (`docs/vectors/cli-update-v1.json`), putting the program in place on macOS, Linux, and Windows with a stand-in file system, the device sign-in's phrase, waits, denial, expiry, and Ctrl-C, and re-prompt in each command and in `serve`. `e2e/tests/api/sso.spec.ts` checks the server takes the tool's listener for the tool only, and that its authorize answers with a page, never Microsoft, whose Continue works only same-origin, with its cookie, once.
