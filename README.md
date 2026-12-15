# PassBundle

A password manager for individuals, families, and the managed service providers (MSPs) who run IT for small businesses.

PassBundle is built for MSPs first: one console for every client, with staff and technician access, default policies every client follows, item templates every client gets, onboarding through an RMM install command, custom roles for a client's point of contact, and an audit log. Vaults are end-to-end encrypted, and the server never holds a key that can decrypt one.

It's built on two widely used open-source codebases: the [Bitwarden clients](https://github.com/bitwarden/clients) and [Vaultwarden](https://github.com/dani-garcia/vaultwarden). We follow their releases and their security fixes.

> PassBundle is in development and not ready for production use.

## Repositories

| Repo | Based on | License | What |
|---|---|---|---|
| [Passbundle](https://github.com/passbundle/Passbundle) (this one) | | AGPL-3.0 | Design, tests, installers, infrastructure, and the website (`site/`) |
| [passbundle-clients](https://github.com/passbundle/passbundle-clients) | [bitwarden/clients](https://github.com/bitwarden/clients) | GPL-3.0 | Web vault, browser extension, CLI |
| [passbundle-server](https://github.com/passbundle/passbundle-server) | [dani-garcia/vaultwarden](https://github.com/dani-garcia/vaultwarden) | AGPL-3.0 | Server |
| [passbundle-apps](https://github.com/passbundle/passbundle-apps) | | GPL-3.0 | Our own apps for Windows, macOS, Linux, Android, and iOS (one Flutter app on a Rust core), and the desktop agent |

They were under github.com/PimpinPumpkin until December 14, 2026; GitHub still sends the old addresses here, but use these.

Start with [DESIGN.md](DESIGN.md). Before contributing, read [CLEAN_ROOM.md](CLEAN_ROOM.md).

PassBundle isn't affiliated with or endorsed by Bitwarden, Inc. or the Vaultwarden project. Bitwarden is a trademark of Bitwarden, Inc.
