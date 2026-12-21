#!/bin/sh
# Sets PassBundle up on a Linux machine: the app and browser policies.
#
# Run as root, typically from an RMM, with the app's bundle in a "passbundle"
# folder next to this script (the RMM package). It installs the app to
# /opt/passbundle with a desktop entry and icon, so it's in the applications
# menu and opens passbundle:// links (Duo's way back at sign-in) for everyone
# on the computer, replacing an older one. For each browser (Chrome and Edge) it:
#   - force-installs the PassBundle extension (IDs are fixed in this script, never passed in),
#   - pins it to the toolbar, where people see whether PassBundle is locked,
#     unless --no-pin (a run with --no-pin takes back the pin an earlier run set),
#   - turns off the browser's own password saving and filling,
#   - optionally turns off card and address autofill,
#   - optionally gives the extension its server address and the client's
#     enrollment token, join secret, and organization key fingerprint, so
#     people join the client after they sign in (the extension asks first,
#     and checks the organization's key against the fingerprint). A PassBundle
#     extension loaded by hand gets the same settings, under PassBundle's own
#     ID, which is fixed in this script too and never force-installed.
# Firefox gets the same password, card, and address policies, and nothing
# else: no extension (ours isn't signed by Mozilla yet). The password ones are
# Firefox's PasswordManagerEnabled and OfferToSaveLogins, both off unless
# --keep-browser-password-manager. They go in Firefox's system-wide policies
# file (FIREFOX_POLICY below says which Firefox builds read it).
# Without the app's folder, it sets the policies only. Where the app's .deb
# or .rpm installed it (passbundle-apps' Linux packages, which install the
# same files), the package manager has the app: this script says so, leaves
# it alone, and sets the policies. The policies are a file of our own in
# each browser's managed policies folder; other vendors' files are left
# alone, but for the pin: a browser takes ExtensionSettings from one file
# only, so where another vendor's file sets it, our pins are added to theirs
# (with python3) and nothing of theirs is changed. Firefox reads only one
# policies file, so when another vendor's is there, ours are added to it
# (with python3, where the computer has it), and nothing of theirs is
# changed. When there's none but a Firefox
# installation has a policies file in its own folder, which ours would hide,
# Firefox is left as it is, with a warning.
# With a server address, a key fingerprint, or --allow-local-vaults, it also
# writes the app's own policy (/etc/passbundle/policy.json) with each of
# them, the last as LocalVaults "on". Where the server or the fingerprint is
# set, the computer is managed, and the app doesn't allow vaults that are
# only on it without that (DESIGN.md, "The managed setting (piece 6)"). A
# run without the flag takes an earlier one's "on" away.
# The desktop agent isn't installed: on Linux it has no tray and no biometric
# unlock yet. Running it again changes nothing. --remove takes away what this
# script put there, and leaves a package's app to its package manager.
#
#   sudo ./install-passbundle.sh --browsers chrome,edge --disable-card-autofill
#   sudo ./install-passbundle.sh --server-url https://vault.example.com --enrollment-token <token> \
#     --join-secret <secret> --org-key <fingerprint>
#   (the MSP console's install command has all three)
#   sudo ./install-passbundle.sh --server-url https://vault.example.com --enrollment-token <token> \
#     --join-secret <secret> --org-key <fingerprint> --allow-local-vaults
#   (people may make vaults that are only on their computer; the console adds it when asked)
#   sudo ./install-passbundle.sh --no-pin   # the extension isn't pinned to the toolbar
#   sudo ./install-passbundle.sh --remove

set -eu

APP_SOURCE="$(cd "$(dirname "$0")" && pwd)/passbundle"
APP="/opt/passbundle"
APP_ID="com.passbundle.app"
# The app's desktop entry, named for its application ID as the app expects
# (passbundle-apps, app/linux/CMakeLists.txt). It also takes passbundle://
# links, which Duo's way back at sign-in opens (DESIGN.md, "Two-step login in
# the apps"): the system's applications folder registers them for everyone
# here, through update-desktop-database's cache, and the app leaves them alone
# when Duo starts, since they open it already. xdg-mime default only sets one
# person's choice (root's, here), so this script doesn't run it.
DESKTOP_ENTRY="/usr/share/applications/$APP_ID.desktop"
LINKS="x-scheme-handler/passbundle"
ICON="/usr/share/icons/hicolor/256x256/apps/$APP_ID.png"
POLICY_FILE="passbundle.json"
# The app's own policy: the server it signs in to (docs/core.md, "Servers"),
# the organization key fingerprint, the one key it enrolls people's account
# recovery to at unlock (DESIGN.md, "Enrolling at unlock", "Our apps"), and
# whether vaults that are only on this computer are allowed ("The managed
# setting (piece 6)"). The app reads it only while root owns it and no one
# else can write it.
APP_POLICY="/etc/passbundle/policy.json"
CHROME_POLICIES="/etc/opt/chrome/policies/managed"
EDGE_POLICIES="/etc/opt/edge/policies/managed"
# Firefox's system-wide policies file, the one Mozilla documents for Linux.
# Firefox reads one policies file: this one whenever it exists, and only
# otherwise the one in its installation's distribution folder, which this one
# then hides (Firefox's EnterprisePoliciesParent.sys.mjs,
# _getLocalConfigurationFile). So ours is written whole only where there's
# none or it's ours, and never while a Firefox installation below has a
# policies file of its own. Another vendor's file here gets our policies
# added to it, and nothing of theirs is changed. The Flatpak build can't read
# this file (it reads policies from a folder of its own under
# /var/lib/flatpak, which this script doesn't write); the Snap asks to read
# /etc/firefox.
FIREFOX_POLICY="/etc/firefox/policies/policies.json"
# The Firefox policies this script added to another vendor's policies file,
# one name per line, so that it takes back only those.
FIREFOX_ADDED="/etc/passbundle/firefox-policies-added"
# Firefox installation folders whose distribution/policies.json the file above
# would hide: where Mozilla's .deb and .rpm packages install each channel
# (/usr/lib/firefox, -esr, -beta, -nightly, -devedition), distributions' own
# packages, where people unpack Mozilla's download, and the Snap's. A Firefox
# unpacked anywhere else isn't found.
FIREFOX_INSTALLS="/usr/lib/firefox /usr/lib64/firefox /usr/lib/firefox-esr /usr/lib64/firefox-esr /usr/lib/firefox-beta /usr/lib/firefox-nightly /usr/lib/firefox-devedition /opt/firefox /usr/local/firefox /snap/firefox/current/usr/lib/firefox"
# The only extensions this can ever force-install, the same as
# Install-PassBundle.ps1's. Placeholders until the store listings exist.
CHROME_EXTENSION="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
CHROME_UPDATE_URL="https://clients2.google.com/service/update2/crx"
EDGE_EXTENSION="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
EDGE_UPDATE_URL="https://edge.microsoft.com/extensionwebstorebase/v1/crx"
# PassBundle's own extension ID, which a Chrome or Edge build loaded by hand
# has (from the public key in its manifest; passbundle-clients' brand.json,
# extension.chromiumId). It gets the extension's settings, like the store
# IDs. It is never force-installed: it has no update URL. A browser gives this
# ID to anything loaded by hand with our public key, which takes developer
# mode and the person's own action on this machine; the same is true of a
# store ID. See DESIGN.md, "PassBundle's extension IDs".
OWN_EXTENSION="cenoidjoogmoieibpcokkafjnaabhokg"
# Our extension pinned to the toolbar: the field and value of each browser's
# ExtensionSettings entry, Chrome's toolbar_pin and Edge's toolbar_state. Our
# entry for an extension ID is this and nothing else, so it never installs,
# allows, or blocks anything. See DESIGN.md, "Pinned to the toolbar".
CHROME_PIN_FIELD="toolbar_pin"
CHROME_PIN_VALUE="force_pinned"
EDGE_PIN_FIELD="toolbar_state"
EDGE_PIN_VALUE="force_shown"

fail() {
  echo "$1" >&2
  exit 1
}

browsers="chrome edge"
card=""
address=""
keep_password_manager=""
server_url=""
token=""
join_secret=""
org_key=""
local_vaults=""
pin=yes
remove=""

# True when $1 has no newline, carriage return, or other control character.
plain() {
  case "$1" in
    *[[:cntrl:]]*) return 1 ;;
  esac
}

# True when all of $2 matches the extended regex $1. grep matches line by
# line, so without plain a value with a newline would pass if one line did.
matches() {
  plain "$2" && printf '%s' "$2" | grep -Eq "$1"
}

# A token, join secret, or key fingerprint: 32 bytes in unpadded base64url.
check_secret() {
  matches '^[A-Za-z0-9_-]{43}$' "$2" || fail "$1 should be 43 letters, digits, - or _ (from the MSP console)."
}

while [ $# -gt 0 ]; do
  case "$1" in
    --browsers)
      [ $# -ge 2 ] || fail "--browsers needs chrome, edge, or chrome,edge."
      plain "$2" || fail "--browsers takes chrome, edge, or chrome,edge."
      browsers=$(printf '%s' "$2" | tr ',' ' ')
      for b in $browsers; do
        case "$b" in
          chrome | edge) ;;
          *) fail "--browsers takes chrome, edge, or chrome,edge, not $b." ;;
        esac
      done
      shift
      ;;
    --disable-card-autofill) card=yes ;;
    --disable-address-autofill) address=yes ;;
    --keep-browser-password-manager) keep_password_manager=yes ;;
    --allow-local-vaults) local_vaults=on ;;
    --no-pin) pin="" ;;
    --server-url)
      [ $# -ge 2 ] || fail "--server-url needs the server's address."
      # HTTPS only, and nothing that could break out of the policy's JSON.
      matches '^https://[A-Za-z0-9.-]+(:[0-9]+)?(/[A-Za-z0-9._~/-]*)?$' "$2" ||
        fail "--server-url must be an https:// address, such as https://vault.example.com"
      server_url=$(printf '%s' "$2" | sed 's:/*$::')
      shift
      ;;
    --enrollment-token)
      [ $# -ge 2 ] || fail "--enrollment-token needs the token."
      check_secret "The enrollment token" "$2"
      token=$2
      shift
      ;;
    --join-secret)
      [ $# -ge 2 ] || fail "--join-secret needs the secret."
      check_secret "The join secret" "$2"
      join_secret=$2
      shift
      ;;
    --org-key)
      [ $# -ge 2 ] || fail "--org-key needs the fingerprint."
      check_secret "The organization key fingerprint" "$2"
      org_key=$2
      shift
      ;;
    --remove) remove=yes ;;
    *) fail "Unknown option: $1" ;;
  esac
  shift
done

[ "$(id -u)" -eq 0 ] || fail "Run this as root (sudo, or the RMM's script step)."

# Set when anything was installed or replaced.
CHANGED=""

# Writes stdin to a root-owned file, readable by all, if it differs from what's there.
put_file() {
  tmp=$(mktemp)
  cat > "$tmp"
  if [ -f "$1" ] && cmp -s "$tmp" "$1"; then
    rm -f "$tmp"
    return 0
  fi
  mkdir -p "$(dirname "$1")"
  chown root:root "$tmp"
  chmod 644 "$tmp"
  mv "$tmp" "$1"
  CHANGED=yes
}

# The package that installed the app in $APP, if one did: its name, and the
# command that updates and removes it. passbundle-apps' .deb and .rpm install
# the same files as this script (its README, "Linux packages"), so that's the
# package manager's app, which this script leaves alone. The app asks the
# same, to say how to update it (its core/src/updates/package.rs).
package_name=""
package_tool=""
find_package() {
  package_name=""
  package_tool=""
  if command -v dpkg-query > /dev/null 2>&1 && owner=$(dpkg-query -S "$APP/passbundle" 2> /dev/null); then
    package_name=${owner%%:*}
    package_tool=apt
  elif command -v rpm > /dev/null 2>&1 && owner=$(rpm -qf --queryformat '%{NAME}' "$APP/passbundle" 2> /dev/null); then
    package_name=$owner
    package_tool=dnf
    if command -v zypper > /dev/null 2>&1; then
      package_tool=zypper
    fi
  fi
  # One package's name, for a message.
  case "$package_name" in
    "" | *[!A-Za-z0-9.+_-]*) [ -z "$package_tool" ] || package_name=passbundle ;;
  esac
}

# The menus' icons, and the cache of what each desktop entry opens
# (mimeinfo.cache), which lists the app for passbundle:// links. Desktops
# without update-desktop-database read the entries themselves.
refresh_menus() {
  if command -v gtk-update-icon-cache > /dev/null 2>&1; then
    gtk-update-icon-cache -q -t /usr/share/icons/hicolor || true
  fi
  if command -v update-desktop-database > /dev/null 2>&1; then
    update-desktop-database -q /usr/share/applications || true
  fi
}

install_app() {
  for file in passbundle lib/libpassbundle_core.so lib/libapp.so "data/$APP_ID.png"; do
    [ -e "$APP_SOURCE/$file" ] ||
      fail "The passbundle folder next to this script is missing $file; use the one from the RMM package."
  done
  if [ -d "$APP" ] && diff -r "$APP_SOURCE" "$APP" > /dev/null 2>&1; then
    :
  else
    # Next to the old one first, so a failed copy leaves the old app working.
    staged="/opt/.passbundle.installing"
    rm -rf "$staged"
    cp -R "$APP_SOURCE" "$staged"
    chown -R root:root "$staged"
    chmod -R go-w,a+rX "$staged"
    pkill -x passbundle 2> /dev/null || true
    rm -rf "$APP"
    mv "$staged" "$APP"
    CHANGED=yes
  fi
  put_file "$ICON" < "$APP/data/$APP_ID.png"
  # %u hands the app a passbundle:// link as its first argument, which it
  # passes to the copy signing in (passbundle-apps, app/lib/main.dart); from
  # the menu, it's nothing.
  put_file "$DESKTOP_ENTRY" << EOF
[Desktop Entry]
Type=Application
Name=PassBundle
GenericName=Password Manager
Comment=Your passwords, on this computer and your others
Exec=$APP/passbundle %u
Icon=$APP_ID
Terminal=false
Categories=Utility;Security;
StartupWMClass=$APP_ID
MimeType=$LINKS;
EOF
  refresh_menus
}

# The options' values are checked again where they go into a policy file: one
# line each, with no control characters.
one_line() { # name value
  plain "$1$2" || fail "$1 has to be on one line, with no control characters."
}

# One extension's settings, by its ID.
extension_entry() { # extension
  printf '\n      "%s": {' "$1"
  sep=""
  if [ -n "$server_url" ]; then
    one_line base "$server_url"
    printf '\n        "environment": { "base": "%s" }' "$server_url"
    sep=","
  fi
  for pair in "enrollmentToken=$token" "joinSecret=$join_secret" "orgKeyFingerprint=$org_key"; do
    name=${pair%%=*}
    value=${pair#*=}
    [ -n "$value" ] || continue
    one_line "$name" "$value"
    printf '%s\n        "%s": "%s"' "$sep" "$name" "$value"
    sep=","
  done
  printf '\n      }'
}

# What the browser hands our extension (chrome.storage.managed): the store's
# extension, and a build loaded by hand, which has our own ID.
extension_settings() { # store-extension
  [ -n "$server_url$token$join_secret$org_key" ] || return 0
  printf ',\n  "3rdparty": {\n    "extensions": {'
  extension_entry "$1"
  printf ','
  extension_entry "$OWN_EXTENSION"
  printf '\n    }\n  }'
}

# Our extensions pinned to the toolbar: an ExtensionSettings entry for the
# store's extension and for our own ID, with the pin and nothing else.
pins() { # store-extension field value
  printf ',\n  "ExtensionSettings": {'
  printf '\n    "%s": { "%s": "%s" },' "$1" "$2" "$3"
  printf '\n    "%s": { "%s": "%s" }' "$OWN_EXTENSION" "$2" "$3"
  printf '\n  }'
}

policy() { # extension update-url [pin-field pin-value]
  printf '{\n  "ExtensionInstallForcelist": ["%s;%s"]' "$1" "$2"
  [ -z "${4:-}" ] || pins "$1" "$3" "$4"
  # Native-messaging hosts from the machine only, not one a program running
  # as the person put in their own profile (enrollment hands it the user key).
  printf ',\n  "NativeMessagingUserLevelHosts": false'
  [ -n "$keep_password_manager" ] || printf ',\n  "PasswordManagerEnabled": false'
  [ -z "$card" ] || printf ',\n  "AutofillCreditCardEnabled": false'
  [ -z "$address" ] || printf ',\n  "AutofillAddressEnabled": false'
  extension_settings "$1"
  printf '\n}\n'
}

# Firefox's policies file as this script writes it for the options given:
# its password manager off unless kept, and card and address autofill as the
# options say. Prints nothing when there's nothing to turn off.
firefox_policy() { # password card address
  [ -n "$1$2$3" ] || return 0
  printf '{\n  "policies": {'
  sep=""
  if [ -n "$1" ]; then
    printf '\n    "PasswordManagerEnabled": false,\n    "OfferToSaveLogins": false'
    sep=","
  fi
  if [ -n "$2" ]; then
    printf '%s\n    "AutofillCreditCardEnabled": false' "$sep"
    sep=","
  fi
  [ -z "$3" ] || printf '%s\n    "AutofillAddressEnabled": false' "$sep"
  printf '\n  }\n}\n'
}

# True when Firefox's policies file is one this script wrote, for any options
# (an earlier version's, with card and address autofill only, included).
firefox_policy_is_ours() {
  [ -f "$FIREFOX_POLICY" ] || return 1
  for p in "" yes; do
    for c in "" yes; do
      for a in "" yes; do
        [ -n "$p$c$a" ] || continue
        if firefox_policy "$p" "$c" "$a" | cmp -s - "$FIREFOX_POLICY"; then
          return 0
        fi
      done
    done
  done
  return 1
}

# The names of the Firefox policies the options ask for, for a message.
firefox_names() { # password card address
  names=""
  [ -z "$1" ] || names="PasswordManagerEnabled, OfferToSaveLogins"
  [ -z "$2" ] || names="${names:+$names, }AutofillCreditCardEnabled"
  [ -z "$3" ] || names="${names:+$names, }AutofillAddressEnabled"
  printf '%s' "$names"
}

# Run by merge_firefox_policy, with python3 -I: arguments are another vendor's
# policies file, FIREFOX_ADDED, and the three options ("yes" or empty). It
# adds each policy the options ask for that the file doesn't have, set to
# false, and lists it in FIREFOX_ADDED. A policy the file already has is
# theirs and stays as it is. It takes back each listed policy the options no
# longer ask for, if it's still false. It writes nothing else: the rest of the
# file keeps its values, in its order, with its owner and mode. A file it
# can't read as Firefox's policies is left alone, with a warning. It prints
# "changed" when it wrote anything.
firefox_merge_program() {
  cat << 'PYTHON'
import json
import os
import sys
import tempfile

path, added_path = sys.argv[1], sys.argv[2]
password, card, address = (flag == "yes" for flag in sys.argv[3:6])
wanted = {
    "PasswordManagerEnabled": password,
    "OfferToSaveLogins": password,
    "AutofillCreditCardEnabled": card,
    "AutofillAddressEnabled": address,
}
asked = ", ".join(name for name in wanted if wanted[name])


def warn(message):
    print("Warning: " + message, file=sys.stderr)


def leave_alone(why):
    if asked:
        warn(f"{path} is another vendor's, and {why}, so it's left alone. Set {asked} to false in it to turn them off in Firefox.")
    elif added:
        warn(f"{path} is another vendor's, and {why}, so PassBundle's policies stay in it: {', '.join(added)}.")
    sys.exit(0)


def replace(target, text, mode, owner=None):
    """Writes text next to target, then moves it into place."""
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(target), prefix=".passbundle-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        if owner:
            os.chown(tmp, *owner)
        os.chmod(tmp, mode)
        os.replace(tmp, target)
    except BaseException:
        os.unlink(tmp)
        raise


def save_added(names):
    if names:
        folder = os.path.dirname(added_path)
        if not os.path.isdir(folder):
            os.mkdir(folder, 0o755)
            os.chmod(folder, 0o755)
        replace(added_path, "".join(name + "\n" for name in names), 0o644)
    elif os.path.lexists(added_path):
        os.remove(added_path)


def refuse_constant(name):
    raise ValueError(name + " isn't JSON")


try:
    with open(added_path, encoding="utf-8") as f:
        added = [name for name in f.read().split() if name in wanted]
except FileNotFoundError:
    added = []

if os.path.islink(path) or not os.path.isfile(path):
    leave_alone("it isn't a plain file")
info = os.stat(path)
try:
    with open(path, encoding="utf-8") as f:
        doc = json.loads(f.read(), parse_constant=refuse_constant)
except (OSError, ValueError, RecursionError):
    leave_alone("it isn't JSON this script can read")
policies = doc.get("policies") if isinstance(doc, dict) else None
if not isinstance(policies, dict):
    leave_alone('it has no "policies" for Firefox')

changed = False
keep = []
for name, on in wanted.items():
    ours = name in added
    if on and name not in policies:
        policies[name] = False
        changed = True
        keep.append(name)
    elif on and policies[name] is False:
        if ours:
            keep.append(name)
    elif on:
        warn(f"{path} sets {name} to {json.dumps(policies[name])}, another vendor's choice, so it's left that way.")
    elif ours and policies.get(name) is False:
        del policies[name]
        changed = True

if changed:
    try:
        text = json.dumps(doc, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
    except ValueError:
        leave_alone("it has a number JSON can't write")
    # Listed before the file has them, so a policy added is never left unlisted.
    save_added([name for name in wanted if name in added or name in keep])
    replace(path, text, info.st_mode & 0o7777, (info.st_uid, info.st_gid))
if changed or keep != added:
    save_added(keep)
    print("changed")
PYTHON
}

# Adds the Firefox policies the options ask for to another vendor's policies
# file, and takes back the ones this script added that they no longer ask for
# (all of them, when none is asked for). Reading and writing JSON takes a
# parser, which a POSIX shell doesn't have, so this uses python3; without it,
# the file is left alone.
merge_firefox_policy() { # password card address
  if ! command -v python3 > /dev/null 2>&1; then
    if [ -n "$1$2$3" ]; then
      echo "Warning: $FIREFOX_POLICY is another vendor's, and adding to it takes python3, which this computer doesn't have, so it's left alone. Set $(firefox_names "$1" "$2" "$3") to false in it to turn them off in Firefox." >&2
    elif [ -f "$FIREFOX_ADDED" ]; then
      echo "Warning: taking PassBundle's policies out of $FIREFOX_POLICY takes python3, which this computer doesn't have, so they stay in it. $FIREFOX_ADDED lists them." >&2
    fi
    return 0
  fi
  if ! merged=$(python3 -I -c "$(firefox_merge_program)" "$FIREFOX_POLICY" "$FIREFOX_ADDED" "$1" "$2" "$3"); then
    echo "Warning: couldn't finish changing $FIREFOX_POLICY; python3 says why above." >&2
    return 0
  fi
  [ "$merged" != changed ] || CHANGED=yes
}

# Takes Firefox's policies file away if it's ours, or takes this script's
# policies back out of another vendor's. Taking ours away only lets Firefox
# read an installation's own policies file again, so it's always safe.
remove_firefox_policy() {
  if firefox_policy_is_ours; then
    rm -f "$FIREFOX_POLICY" "$FIREFOX_ADDED"
    rmdir "$(dirname "$FIREFOX_POLICY")" 2> /dev/null || true
    CHANGED=yes
  elif [ -f "$FIREFOX_POLICY" ] && [ -f "$FIREFOX_ADDED" ]; then
    merge_firefox_policy "" "" ""
  else
    rm -f "$FIREFOX_ADDED"
  fi
}

# The policies files Firefox installations have in their own distribution
# folders, comma-separated, or nothing. A link counts, even a broken one.
firefox_install_policies() {
  found=""
  for dir in $FIREFOX_INSTALLS; do
    file="$dir/distribution/policies.json"
    if [ -e "$file" ] || [ -L "$file" ]; then
      found="${found:+$found, }$file"
    fi
  done
  printf '%s' "$found"
}

# Firefox's policies, as the options say (password card address). Where
# FIREFOX_POLICY is another vendor's, Firefox already reads it instead of any
# installation's own file, so ours are added to it. Where it isn't there (or
# it's ours) and an installation has its own policies file, creating ours
# would switch theirs off, so this leaves Firefox alone (and takes its own file
# away) and says what to set in theirs. Files in installation folders belong
# to a package or another vendor and are never changed.
install_firefox_policy() { # password card address
  installed=$(firefox_install_policies)
  if [ -z "$1$2$3" ]; then
    remove_firefox_policy
  elif [ -f "$FIREFOX_POLICY" ] && ! firefox_policy_is_ours; then
    merge_firefox_policy "$1" "$2" "$3"
  elif [ -n "$installed" ]; then
    remove_firefox_policy
    echo "Warning: Firefox has policies of its own in $installed, and it stops reading them when $FIREFOX_POLICY exists, so this script doesn't write that file and leaves Firefox as it is. Set $(firefox_names "$1" "$2" "$3") to false in $installed to turn them off in Firefox." >&2
  else
    firefox_written=$(mktemp)
    firefox_policy "$1" "$2" "$3" > "$firefox_written"
    put_file "$FIREFOX_POLICY" < "$firefox_written"
    rm -f "$firefox_written" "$FIREFOX_ADDED"
  fi
}

# A list policy set in two files is the browser's pick of one, so say so.
warn_about_others() {
  for other in "$1"/*.json; do
    if [ ! -f "$other" ] || [ "$other" = "$1/$POLICY_FILE" ]; then
      continue
    fi
    if grep -q '"ExtensionInstallForcelist"' "$other"; then
      echo "Warning: $other also force-installs extensions; the browser uses only one file's list. Put ours in it, or theirs in $1/$POLICY_FILE." >&2
    fi
  done
}

# Our pins to the toolbar for one browser, as a list to add by hand.
pin_entries() { # store-extension field value
  printf '"%s": { "%s": "%s" }, ' "$1" "$2" "$3"
  printf '"%s": { "%s": "%s" }' "$OWN_EXTENSION" "$2" "$3"
}

# Run by pins_elsewhere, with python3 -I: arguments are "add" or "remove", a
# browser's managed policies folder, our file's name there, the pin's field
# and value, and our extension IDs. The browser reads every file in that
# folder, and takes a policy that more than one sets from the last of them by
# name (Chromium, components/policy/core/common/config_dir_policy_loader.cc),
# so ExtensionSettings in our own file would hide another vendor's, or theirs
# ours. So:
#   add: where no other file there sets ExtensionSettings, it prints nothing
#     and changes nothing, and our pins go in our own file. Otherwise it
#     prints "theirs", and our pins stay out of our own file: to the last such
#     file, the one the browser reads, it adds an entry for each of our IDs
#     it doesn't have, with the pin and nothing else. An entry it has already
#     is theirs and stays as it is (with a warning, unless it's our pin). A
#     file that sets it in a way this can't read or change (not JSON Python
#     reads, not an object, a link) is left alone, with a warning saying
#     what to add.
#   remove: takes each entry under our IDs that is exactly our pin out of
#     every other file there that sets ExtensionSettings.
# It writes nothing else: the rest of each file keeps its values, in its
# order, with its owner and mode. It prints "changed" when it wrote anything.
pin_merge_program() {
  cat << 'PINS'
import json
import os
import sys
import tempfile

mode, folder, ours, field, value = sys.argv[1:6]
ids = sys.argv[6:]
pin = {field: value}
entries = ", ".join(json.dumps({i: pin})[1:-1] for i in ids)


def warn(message):
    print("Warning: " + message, file=sys.stderr)


def refuse_constant(name):
    raise ValueError(name + " isn't JSON")


def write(path, doc, info):
    """Writes doc next to path, then moves it into place with path's owner
    and mode. False, with a warning, when it can't be written as JSON."""
    try:
        text = json.dumps(doc, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
    except ValueError:
        warn(f"{path} has a number JSON can't write, so it's left alone. Add or take out {entries} in its ExtensionSettings by hand.")
        return False
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".passbundle-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.chown(tmp, info.st_uid, info.st_gid)
        os.chmod(tmp, info.st_mode & 0o7777)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise
    return True


try:
    names = sorted(os.listdir(folder), key=os.fsencode)
except OSError:
    names = []

found = []
unreadable = []
for name in names:
    path = os.path.join(folder, name)
    if name == ours or name.startswith(".passbundle-") or os.path.isdir(path):
        continue
    try:
        with open(path, encoding="utf-8") as f:
            text = f.read()
    except (OSError, ValueError):
        continue
    if '"ExtensionSettings"' not in text:
        continue
    try:
        doc = json.loads(text, parse_constant=refuse_constant)
    except (ValueError, RecursionError):
        unreadable.append(path)
        continue
    if not isinstance(doc, dict) or "ExtensionSettings" not in doc:
        continue
    if os.path.islink(path) or not os.path.isfile(path) or not isinstance(doc["ExtensionSettings"], dict):
        unreadable.append(path)
        continue
    found.append((path, doc, os.stat(path)))

changed = False
if mode == "add":
    if found or unreadable:
        print("theirs")
    if unreadable:
        warn(
            f"{', '.join(unreadable)} set ExtensionSettings in a way this script can't read or change, so "
            "it's left alone, and PassBundle isn't pinned to the toolbar. To pin it, add "
            f"{entries} to the ExtensionSettings the browser reads (in the file last by name), or run this with --no-pin."
        )
    elif found:
        path, doc, info = found[-1]
        settings = doc["ExtensionSettings"]
        added = False
        for i in ids:
            if i not in settings:
                settings[i] = dict(pin)
                added = True
            elif settings[i] != pin:
                warn(
                    f"{path} has settings of its own for PassBundle's extension {i}, which stay as they are, "
                    f'so it isn\'t pinned to the toolbar. Add "{field}": "{value}" to them to pin it.'
                )
        changed = added and write(path, doc, info)
else:
    for path, doc, info in found:
        settings = doc["ExtensionSettings"]
        mine = [i for i in ids if settings.get(i) == pin]
        for i in mine:
            del settings[i]
        if mine and write(path, doc, info):
            changed = True
if changed:
    print("changed")
PINS
}

# The files in a browser's managed policies folder, other than ours, that
# mention ExtensionSettings (and, given extension IDs, one of them), comma
# separated: for messages where there's no python3. The browser reads every
# file there, whatever its name.
others_with_settings() { # folder [extension extension]
  dir=$1
  shift
  listed=""
  for other in "$dir"/* "$dir"/.[!.]*; do
    if [ ! -f "$other" ] || [ "$other" = "$dir/$POLICY_FILE" ]; then
      continue
    fi
    if ! grep -q '"ExtensionSettings"' "$other" 2> /dev/null; then
      continue
    fi
    if [ $# -gt 0 ] && ! grep -q -e "$1" -e "$2" "$other" 2> /dev/null; then
      continue
    fi
    listed="${listed:+$listed, }$other"
  done
  printf '%s' "$listed"
}

# Our pins where another vendor's file in a browser's managed policies folder
# sets ExtensionSettings (pin_merge_program says how). "add" returns 0 when
# our pins stay out of our own file, because another vendor's file sets
# ExtensionSettings: they're added to it, or a warning says why not. Reading
# and writing JSON takes a parser, which a POSIX shell doesn't have, so this
# uses python3; without it, their files are left alone, with a warning.
pins_elsewhere() { # add|remove folder field value store-extension
  if ! command -v python3 > /dev/null 2>&1; then
    if [ "$1" = add ]; then
      others=$(others_with_settings "$2")
      if [ -z "$others" ]; then
        return 1
      fi
      echo "Warning: $others set ExtensionSettings, and adding to it takes python3, which this computer doesn't have, so it's left alone, and PassBundle isn't pinned to the toolbar. To pin it, add $(pin_entries "$5" "$3" "$4") to the ExtensionSettings the browser reads (in the file last by name), or run this with --no-pin." >&2
      return 0
    fi
    others=$(others_with_settings "$2" "$5" "$OWN_EXTENSION")
    if [ -n "$others" ]; then
      echo "Warning: taking PassBundle's pins out of $others takes python3, which this computer doesn't have, so any there stay: $(pin_entries "$5" "$3" "$4")." >&2
    fi
    return 1
  fi
  if ! said=$(python3 -I -c "$(pin_merge_program)" "$1" "$2" "$POLICY_FILE" "$3" "$4" "$5" "$OWN_EXTENSION"); then
    echo "Warning: couldn't finish changing ExtensionSettings in $2; python3 says why above." >&2
    # Ours stay out of our own file wherever they could hide theirs.
    if [ "$1" = add ] && [ -n "$(others_with_settings "$2")" ]; then
      return 0
    fi
    return 1
  fi
  case "$said" in
    *changed*) CHANGED=yes ;;
  esac
  case "$said" in
    *theirs*) return 0 ;;
  esac
  return 1
}

# The app's own policy, whole: each value given, on a line of its own.
app_policy() { # server-url org-key local-vaults
  printf '{'
  sep=""
  for pair in "ServerUrl=$1" "OrgKeyFingerprint=$2" "LocalVaults=$3"; do
    name=${pair%%=*}
    value=${pair#*=}
    [ -n "$value" ] || continue
    one_line "$name" "$value"
    printf '%s\n  "%s": "%s"' "$sep" "$name" "$value"
    sep=","
  done
  printf '\n}\n'
}

# A value in the app's policy as app_policy wrote it, on its own line, with
# only the characters the options' checks let through; nothing otherwise.
app_policy_value() { # name
  sed -n "s#^  \"$1\": \"\([A-Za-z0-9:/._~-]*\)\",\{0,1\}\$#\1#p" "$APP_POLICY" | head -n 1
}

# The app signs in to the organization's server without asking, enrolls
# account recovery only to the organization key named here, and, where
# either is set, allows vaults that are only on this computer only with
# --allow-local-vaults. A run with none of the three leaves the file as it
# is, but never an earlier run's "on": that's taken out, and the rest kept.
# Only from a file exactly as this script writes it: one anyone changed is
# theirs, and left alone.
install_app_policy() { # written
  if [ -n "$server_url$org_key$local_vaults" ]; then
    app_policy "$server_url" "$org_key" "$local_vaults" > "$1"
    put_file "$APP_POLICY" < "$1"
  elif [ -f "$APP_POLICY" ] && grep -q '^  "LocalVaults": "on"$' "$APP_POLICY"; then
    kept_server=$(app_policy_value ServerUrl)
    kept_org_key=$(app_policy_value OrgKeyFingerprint)
    app_policy "$kept_server" "$kept_org_key" on > "$1"
    cmp -s "$1" "$APP_POLICY" || return 0
    if [ -n "$kept_server$kept_org_key" ]; then
      app_policy "$kept_server" "$kept_org_key" "" > "$1"
      put_file "$APP_POLICY" < "$1"
    else
      rm -f "$APP_POLICY"
      CHANGED=yes
    fi
  fi
}

install_policies() {
  # Not piped: put_file has to run in this shell to say it changed something.
  written=$(mktemp)
  for b in $browsers; do
    case "$b" in
      chrome)
        folder=$CHROME_POLICIES
        extension=$CHROME_EXTENSION
        update=$CHROME_UPDATE_URL
        pin_field=$CHROME_PIN_FIELD
        pin_value=$CHROME_PIN_VALUE
        ;;
      edge)
        folder=$EDGE_POLICIES
        extension=$EDGE_EXTENSION
        update=$EDGE_UPDATE_URL
        pin_field=$EDGE_PIN_FIELD
        pin_value=$EDGE_PIN_VALUE
        ;;
    esac
    # Pinned to the toolbar: in our own file, unless another vendor's file
    # sets ExtensionSettings, which then gets our pins instead. --no-pin
    # takes ours back out of theirs too.
    if [ -z "$pin" ]; then
      pins_elsewhere remove "$folder" "$pin_field" "$pin_value" "$extension" || true
      policy "$extension" "$update" > "$written"
    elif pins_elsewhere add "$folder" "$pin_field" "$pin_value" "$extension"; then
      policy "$extension" "$update" > "$written"
    else
      policy "$extension" "$update" "$pin_field" "$pin_value" > "$written"
    fi
    put_file "$folder/$POLICY_FILE" < "$written"
    warn_about_others "$folder"
  done
  # Firefox: its password manager, and card and address autofill, as the
  # options say.
  firefox_password=yes
  [ -z "$keep_password_manager" ] || firefox_password=""
  install_firefox_policy "$firefox_password" "$card" "$address"
  install_app_policy "$written"
  rm -f "$written"
}

find_package
if [ -n "$remove" ]; then
  # A package's app, desktop entry, and icon are its package manager's to take away.
  if [ -z "$package_tool" ]; then
    pkill -x passbundle 2> /dev/null || true
    rm -rf "$APP" "/opt/.passbundle.installing"
    rm -f "$DESKTOP_ENTRY" "$ICON"
  fi
  rm -f "$CHROME_POLICIES/$POLICY_FILE" "$EDGE_POLICIES/$POLICY_FILE" "$APP_POLICY"
  # Our pins, where they were added to another vendor's extension settings.
  pins_elsewhere remove "$CHROME_POLICIES" "$CHROME_PIN_FIELD" "$CHROME_PIN_VALUE" "$CHROME_EXTENSION" || true
  pins_elsewhere remove "$EDGE_POLICIES" "$EDGE_PIN_FIELD" "$EDGE_PIN_VALUE" "$EDGE_EXTENSION" || true
  remove_firefox_policy
  rmdir "$(dirname "$APP_POLICY")" 2> /dev/null || true
  if [ -n "$package_tool" ]; then
    echo "Removed PassBundle's browser policies. The app in $APP is the $package_name package's: remove it with $package_tool remove $package_name."
  else
    refresh_menus
    echo "Removed PassBundle and its browser policies."
  fi
  exit 0
fi

if [ -n "$package_tool" ]; then
  echo "The app in $APP came from the $package_name package, so $package_tool updates and removes it, and this script leaves it alone."
elif [ -d "$APP_SOURCE" ]; then
  install_app
fi
install_policies
if [ -z "$CHANGED" ]; then
  echo "PassBundle is already set up; nothing changed."
elif [ -n "$package_tool" ]; then
  echo "Set the browser policies. The app is the $package_name package's."
elif [ -d "$APP_SOURCE" ]; then
  echo "Installed PassBundle to $APP, where passbundle:// links open it, and set the browser policies."
else
  echo "Set the browser policies (no passbundle folder next to this script, so no app)."
fi
