#!/usr/bin/env bash
# Makes one of PassBundle's signing keys on this computer (docs/cli.md,
# "Making the signing keys"; DESIGN.md, "Quantum-safe encryption",
# "Signatures"): a composite ML-DSA-87 and ECDSA P-384 key (RFC 10073), from
# the OS's random source, with this folder's tool (release-signing, built here
# with cargo the first time). It writes the private key to a new file that only
# you can read, in ~/.config/passbundle/keys (or $PASSBUNDLE_KEYS_DIR), prints
# only the public key, and says where that goes; for a key a release workflow
# signs with, it prints the `gh secret set` command for you to run yourself. It
# never prints, copies, or uploads the private key, and never replaces a key
# that's there.
#
#   tools/release-signing/make-key.sh desktop-test
#       the composite test release key for the Windows and Linux test
#       releases (passbundle-apps' release workflows)
#   tools/release-signing/make-key.sh cli
#       the command-line tool's release key (this repo's cli-release.yml)
#   tools/release-signing/make-key.sh agent
#       the desktop agent's update key, kept offline
#   tools/release-signing/make-key.sh site-rules-root
#       the site rules feed's root, kept offline: it only certifies signing keys
#   tools/release-signing/make-key.sh site-rules-signing
#       a site rules feed signing key, which the root certifies
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
kind=${1:-}
secret=
repo=
case "$kind" in
  desktop-test)
    name=desktop-update-composite
    secret=PASSBUNDLE_DESKTOP_UPDATE_COMPOSITE_KEY
    repo=passbundle/passbundle-apps
    where="UPDATE_COMPOSITE_PUBLIC_KEY in passbundle-apps' .github/workflows/windows-release.yml and linux-release.yml, and PINNED_KEYS in its core/src/updates/mod.rs (its CI checks they agree)" ;;
  cli)
    name=cli-release
    secret=PASSBUNDLE_CLI_RELEASE_COMPOSITE_KEY
    repo=passbundle/Passbundle
    where="CLI_RELEASE_PUBLIC_KEY in this repo's .github/workflows/cli-release.yml, cli.releaseKeys in passbundle-clients' brand/brand.json (tier 1 checks they agree), and docs/cli.md, \"Checking a download\"" ;;
  agent)
    name=agent-update
    where="passbundle-apps' agent/update-key.pub, its only line" ;;
  site-rules-root)
    name=site-rules-root
    where="PASSBUNDLE_SITE_RULES_KEYS in passbundle-clients' apps/browser/src/autofill/keykeeper/site-rules-keys.ts" ;;
  site-rules-signing)
    name=site-rules-signing
    where="no file: the root certifies it (release-signing certify, docs/cli.md), and each feed's manifest names it" ;;
  *)
    echo "usage: make-key.sh desktop-test | cli | agent | site-rules-root | site-rules-signing" >&2
    exit 2 ;;
esac

dir=${PASSBUNDLE_KEYS_DIR:-$HOME/.config/passbundle/keys}
file="$dir/$name.key"
if [ -e "$file" ]; then
  echo "There's a key at $file already: this script never replaces one." >&2
  exit 1
fi
umask 077
mkdir -p "$dir"
chmod 700 "$dir"

cargo build --quiet --release --locked --manifest-path "$here/Cargo.toml"
tool="$here/target/release/release-signing"
"$tool" new-key "$file"

echo
echo "Your $kind key is made. Its private half is $file, readable only by you:"
echo "keep it, with a backup, where only you can reach it, and never commit it."
echo "Its public key, the long line above, goes in: $where."
if [ -n "$secret" ]; then
  echo
  echo "For the release workflow to sign with it, run this yourself. It reads the"
  echo "file into the repository's secret, and prints nothing of it:"
  echo
  echo "  gh secret set $secret --repo $repo < \"$file\""
fi
