"""Checks how install-passbundle.sh pins PassBundle's extension to Chrome's
and Edge's toolbar (DESIGN.md, "Pinned to the toolbar"): the ExtensionSettings
entries in our own policy file, or, where another vendor's file in the same
folder sets ExtensionSettings, in theirs, the file the browser reads, with
nothing of theirs changed; and --no-pin and --remove taking back only our
entries. It installs nothing: it takes the script's own program and functions
and runs them on files in a temporary folder, so it's safe on any computer
(tier 1 runs it). Tier 2 (tests/test-install.sh) runs the whole script as root.

    python3 -I installer/linux/tests/test_toolbar_pins.py
"""

import json
import os
import re
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "install-passbundle.sh"
TEXT = SCRIPT.read_text(encoding="utf-8")
found = re.search(r"<< 'PINS'\n(.*?)\nPINS\n", TEXT, re.S)
if not found:
    raise SystemExit("install-passbundle.sh has no pin program (between << 'PINS' and PINS)")
PROGRAM = found.group(1)


def constant(name):
    values = re.findall(rf'^{name}="([^"]*)"$', TEXT, re.M)
    if len(values) != 1:
        raise SystemExit(f"install-passbundle.sh has no single {name}")
    return values[0]


CHROME = constant("CHROME_EXTENSION")
EDGE = constant("EDGE_EXTENSION")
OWN = constant("OWN_EXTENSION")
POLICY_FILE = constant("POLICY_FILE")
CHROME_PIN = {constant("CHROME_PIN_FIELD"): constant("CHROME_PIN_VALUE")}
EDGE_PIN = {constant("EDGE_PIN_FIELD"): constant("EDGE_PIN_VALUE")}
THEIRS = {"*": {"blocked_permissions": ["usb"]}, "cccccccccccccccccccccccccccccccc": {"installation_mode": "blocked"}}

failures = 0


def check(name, ok):
    global failures
    print(("ok    " if ok else "FAIL  ") + name)
    if not ok:
        failures += 1


check("Chrome's pin is toolbar_pin, force_pinned (Google's policy documentation)", CHROME_PIN == {"toolbar_pin": "force_pinned"})
check("Edge's pin is toolbar_state, force_shown (Microsoft's policy documentation)", EDGE_PIN == {"toolbar_state": "force_shown"})

# Removed when the test ends.
temporary = tempfile.TemporaryDirectory(prefix="pb-pins-")
root = Path(temporary.name)
if " " in str(root):
    raise SystemExit(f"the temporary folder {root} has a space in it")
folder = root / "chrome" / "policies" / "managed"


def clean():
    for file in sorted(root.rglob("*"), reverse=True):
        file.rmdir() if file.is_dir() and not file.is_symlink() else file.unlink()
    folder.mkdir(parents=True)


def merge(mode, store=CHROME, pin=CHROME_PIN):
    """Runs the program as pins_elsewhere does, for Chrome's folder."""
    (field, value), = pin.items()
    return subprocess.run(
        [sys.executable, "-I", "-c", PROGRAM, mode, str(folder), POLICY_FILE, field, value, store, OWN],
        capture_output=True,
        text=True,
    )


def vendor(name, doc, mode=0o640):
    path = folder / name
    path.write_text(doc if isinstance(doc, str) else json.dumps(doc, indent=4) + "\n", encoding="utf-8")
    path.chmod(mode)
    return path


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


ours = {CHROME: CHROME_PIN, OWN: CHROME_PIN}

print("No other file sets ExtensionSettings")
clean()
run = merge("add")
check("an empty folder: nothing printed, nothing written, so the pins go in our own file", run.returncode == 0 and run.stdout == "" and run.stderr == "" and not any(folder.iterdir()))
other = vendor("another-vendor.json", {"PasswordManagerEnabled": False})
before = other.read_bytes()
run = merge("add")
check("another vendor's file without it: the same, and their file untouched", run.stdout == "" and other.read_bytes() == before)
vendor("mentions.json", {"3rdparty": {"extensions": {"x": {"note": "ExtensionSettings"}}}})
check("a file that only mentions the name elsewhere doesn't count", merge("add").stdout == "")
vendor(POLICY_FILE, {"ExtensionSettings": ours})
check("our own file never counts", merge("add").stdout == "")

print("Another vendor's file sets it")
clean()
theirs = vendor("acme.json", {"ExtensionInstallBlocklist": ["*"], "ExtensionSettings": THEIRS})
run = merge("add")
check("says theirs, and that it changed something, with no warning", run.returncode == 0 and run.stdout == "theirs\nchanged\n" and run.stderr == "")
check(
    "their entries as they were, in their order, and ours after them, the pin and nothing else",
    list(read(theirs)["ExtensionSettings"]) == list(THEIRS) + [CHROME, OWN]
    and read(theirs)["ExtensionSettings"] == {**THEIRS, **ours},
)
check("the rest of their file as it was", read(theirs)["ExtensionInstallBlocklist"] == ["*"] and list(read(theirs)) == ["ExtensionInstallBlocklist", "ExtensionSettings"])
check("their file keeps its mode", stat.S_IMODE(theirs.stat().st_mode) == 0o640)
check("no temporary file left next to theirs", sorted(p.name for p in folder.iterdir()) == ["acme.json"])
before = theirs.read_bytes()
run = merge("add")
check("again: theirs, nothing changes", run.stdout == "theirs\n" and theirs.read_bytes() == before)

run = merge("remove")
check("remove takes ours back, and says so", run.stdout == "changed\n" and read(theirs) == {"ExtensionInstallBlocklist": ["*"], "ExtensionSettings": THEIRS})
check("and keeps their mode", stat.S_IMODE(theirs.stat().st_mode) == 0o640)
run = merge("remove")
check("remove again: nothing to do", run.stdout == "" and run.stderr == "")

print("Edge's pin, in Edge's words")
clean()
theirs = vendor("acme.json", {"ExtensionSettings": THEIRS})
run = merge("add", EDGE, EDGE_PIN)
check("toolbar_state, force_shown, for Edge's store ID and our own", read(theirs)["ExtensionSettings"] == {**THEIRS, EDGE: EDGE_PIN, OWN: EDGE_PIN})
merge("remove", EDGE, EDGE_PIN)
check("and taken back", read(theirs)["ExtensionSettings"] == THEIRS)

print("Which file")
# The browser reads every file in the folder and takes a policy from the last
# file by name, in byte order: capitals first, then a hidden file's dot
# before both, and a name without .json counts too.
clean()
upper = vendor("Zeta.json", {"ExtensionSettings": THEIRS})
lower = vendor("alpha.json", {"ExtensionSettings": THEIRS})
hidden = vendor(".hidden.json", {"ExtensionSettings": THEIRS})
merge("add")
check("ours go only in the last by name in byte order", read(lower)["ExtensionSettings"] == {**THEIRS, **ours} and read(upper)["ExtensionSettings"] == THEIRS and read(hidden)["ExtensionSettings"] == THEIRS)
plain = vendor("policy", {"ExtensionSettings": THEIRS})
run = merge("add")
check("a file named without .json is read too, and is last here", run.stdout == "theirs\nchanged\n" and read(plain)["ExtensionSettings"] == {**THEIRS, **ours})
merge("remove")
check("remove takes ours back out of every file", all(read(p)["ExtensionSettings"] == THEIRS for p in (upper, lower, hidden, plain)))

print("Their own entries for our extension")
clean()
mine_theirs = {**THEIRS, CHROME: {"runtime_blocked_hosts": ["*://*.example.test"]}}
theirs = vendor("acme.json", {"ExtensionSettings": mine_theirs})
run = merge("add")
check(
    "their entry for our store extension stays as it is, with a warning; our own ID is pinned",
    read(theirs)["ExtensionSettings"] == {**mine_theirs, OWN: CHROME_PIN}
    and run.stdout == "theirs\nchanged\n"
    and CHROME in run.stderr
    and "isn't pinned" in run.stderr,
)
merge("remove")
check("remove takes back only ours", read(theirs)["ExtensionSettings"] == mine_theirs)
both = {**THEIRS, CHROME: CHROME_PIN, OWN: {"toolbar_pin": "default_unpinned"}}
theirs = vendor("acme.json", {"ExtensionSettings": both})
run = merge("add")
check("an entry exactly our pin stays, with no warning about it", run.stdout == "theirs\n" and OWN in run.stderr and CHROME not in run.stderr)
merge("remove")
check("remove takes an entry that's exactly our pin, and leaves one that isn't", read(theirs)["ExtensionSettings"] == {**THEIRS, OWN: {"toolbar_pin": "default_unpinned"}})

print("Files it leaves alone")
for name, text in [
    ("has comments (Chrome reads them, Python's JSON doesn't)", '// IT\n{"ExtensionSettings": {"*": {"blocked_permissions": ["usb"]}}}\n'),
    ("has a trailing comma", '{"ExtensionSettings": {"*": {"blocked_permissions": ["usb"]},}}\n'),
    ("has ExtensionSettings that isn't an object", '{"ExtensionSettings": "{\\"*\\": {}}"}\n'),
    ("has NaN in it", '{"ExtensionSettings": {"*": {}}, "Other": NaN}\n'),
]:
    clean()
    path = vendor("acme.json", text)
    before = path.read_bytes()
    run = merge("add")
    check(
        f"a file that {name}: theirs, so ours stay out of our own file, it's untouched, and a warning says what to add",
        run.returncode == 0
        and run.stdout == "theirs\n"
        and path.read_bytes() == before
        and "isn't pinned" in run.stderr
        and f'"{CHROME}": {{"toolbar_pin": "force_pinned"}}' in run.stderr
        and "--no-pin" in run.stderr,
    )
    check(f"and remove leaves it too: {name}", merge("remove").stdout == "" and path.read_bytes() == before)

clean()
path = vendor("acme.json", '{"ExtensionSettings": {"*": {}}, "Big": 1e400}\n')
before = path.read_bytes()
run = merge("add")
check("a number too big to write back: theirs, untouched, with a warning", run.stdout == "theirs\n" and path.read_bytes() == before and "left alone" in run.stderr)

clean()
target = root / "elsewhere.json"
target.write_text(json.dumps({"ExtensionSettings": THEIRS}), encoding="utf-8")
link = folder / "acme.json"
link.symlink_to(target)
run = merge("add")
check(
    "a link: theirs, and neither it nor the file it points to changes",
    run.stdout == "theirs\n" and link.is_symlink() and json.loads(target.read_text(encoding="utf-8")) == {"ExtensionSettings": THEIRS} and "isn't pinned" in run.stderr,
)

print("The script's own policy file and the run around it")
# install_policies and --remove, from the script, with its folders moved into
# a temporary one, a stand-in for put_file (which makes files root's), and
# Firefox and the app's own policy left out.


def shell_function(name):
    if name == "pin_merge_program":
        pattern = r"^pin_merge_program\(\) \{\n.*?^PINS\n\}"
    else:
        pattern = rf"^{name}\(\) \{{.*?^\}}"
    found = re.search(pattern, TEXT, re.M | re.S)
    if not found:
        raise SystemExit(f"install-passbundle.sh has no {name} function")
    return found.group(0)


FUNCTIONS = "\n".join(
    shell_function(name)
    for name in (
        "plain",
        "one_line",
        "fail",
        "extension_entry",
        "extension_settings",
        "pins",
        "policy",
        "warn_about_others",
        "pin_entries",
        "pin_merge_program",
        "others_with_settings",
        "pins_elsewhere",
        "install_policies",
    )
)
CONSTANTS = "\n".join(
    f'{name}="{constant(name)}"'
    for name in (
        "CHROME_EXTENSION",
        "CHROME_UPDATE_URL",
        "EDGE_EXTENSION",
        "EDGE_UPDATE_URL",
        "OWN_EXTENSION",
        "POLICY_FILE",
        "CHROME_PIN_FIELD",
        "CHROME_PIN_VALUE",
        "EDGE_PIN_FIELD",
        "EDGE_PIN_VALUE",
    )
)
chrome_folder = root / "etc" / "opt" / "chrome" / "policies" / "managed"
edge_folder = root / "etc" / "opt" / "edge" / "policies" / "managed"
REMOVE = re.search(r'^  # Our pins, where they were added to another vendor\'s extension settings\.\n((?:  pins_elsewhere remove .*\n){2})', TEXT, re.M)
check("--remove takes our pins back out of other vendors' files in both browsers' folders", bool(REMOVE))


def script(pin="yes", remove=False):
    """Runs install_policies (or --remove's lines) for both browsers."""
    program = "\n".join(
        [
            "set -eu",
            CONSTANTS,
            f'CHROME_POLICIES="{chrome_folder}"',
            f'EDGE_POLICIES="{edge_folder}"',
            'browsers="chrome edge" keep_password_manager="" card="" address=""',
            'server_url="" token="" join_secret="" org_key="" local_vaults=""',
            f'pin="{pin}"',
            'CHANGED=""',
            'put_file() { mkdir -p "$(dirname "$1")"; cat > "$1"; CHANGED=yes; }',
            FUNCTIONS,
            "install_firefox_policy() { :; }",
            "install_app_policy() { :; }",
            REMOVE.group(1) if remove else "install_policies",
            'printf "%s" "$CHANGED"',
        ]
    )
    return subprocess.run(["sh", "-c", program], capture_output=True, text=True)


def ours_file(folder_path):
    return read(folder_path / POLICY_FILE)


for directory in (chrome_folder, edge_folder):
    directory.mkdir(parents=True)
run = script()
check(
    "with no other vendor's extension settings, our own files pin our extensions",
    run.returncode == 0
    and ours_file(chrome_folder).get("ExtensionSettings") == {CHROME: CHROME_PIN, OWN: CHROME_PIN}
    and ours_file(edge_folder).get("ExtensionSettings") == {EDGE: EDGE_PIN, OWN: EDGE_PIN},
)
check(
    "and still force-install only the store extension",
    ours_file(chrome_folder)["ExtensionInstallForcelist"] == [f"{CHROME};https://clients2.google.com/service/update2/crx"],
)
run = script(pin="")
check(
    "--no-pin: our own files have no extension settings, and the rest as before",
    run.returncode == 0 and "ExtensionSettings" not in ours_file(chrome_folder) and "ExtensionSettings" not in ours_file(edge_folder),
)

theirs = chrome_folder / "acme.json"
theirs.write_text(json.dumps({"ExtensionSettings": THEIRS}) + "\n", encoding="utf-8")
run = script()
check(
    "another vendor's Chrome file sets it: ours go in theirs, and none in our own Chrome file",
    run.returncode == 0
    and read(theirs)["ExtensionSettings"] == {**THEIRS, **ours}
    and "ExtensionSettings" not in ours_file(chrome_folder)
    and ours_file(edge_folder).get("ExtensionSettings") == {EDGE: EDGE_PIN, OWN: EDGE_PIN},
)
run = script(pin="")
check(
    "--no-pin takes ours back out of theirs, and our Edge file has none",
    run.returncode == 0 and read(theirs)["ExtensionSettings"] == THEIRS and "ExtensionSettings" not in ours_file(edge_folder),
)
script()
run = script(remove=True)
check("--remove's lines take ours back out of theirs too", run.returncode == 0 and read(theirs)["ExtensionSettings"] == THEIRS and run.stdout == "yes")
theirs.write_text('// IT\n{"ExtensionSettings": {}}\n', encoding="utf-8")
run = script()
check(
    "a vendor file it can't read: left alone, none in our own Chrome file either, so ours never hides theirs",
    run.returncode == 0
    and theirs.read_text(encoding="utf-8") == '// IT\n{"ExtensionSettings": {}}\n'
    and "ExtensionSettings" not in ours_file(chrome_folder)
    and "isn't pinned" in run.stderr,
)

# The whole script takes the option, as it does every other: run as someone
# other than root, it stops only at its root check.
if os.geteuid() != 0:
    whole = subprocess.run(["sh", str(SCRIPT), "--no-pin"], capture_output=True, text=True)
    check("install-passbundle.sh --no-pin: taken, stopped only by the root check", whole.returncode == 1 and whole.stderr.strip() == "Run this as root (sudo, or the RMM's script step).")
    whole = subprocess.run(["sh", str(SCRIPT), "--no-pins"], capture_output=True, text=True)
    check("a misspelled one isn't", whole.returncode == 1 and "Unknown option: --no-pins" in whole.stderr)

if failures:
    print(f"{failures} failed")
    sys.exit(1)
print("All passed")
