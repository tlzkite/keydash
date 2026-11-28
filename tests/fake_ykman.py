# SPDX-License-Identifier: GPL-3.0-or-later
"""Fake ykman for the TUI tests.

FAKE_YK picks the scenario: full, fresh, locked, two, three, none, nopcsc, blocked,
allblocked, configlocked, otplocked, protected, custommgmt, pgpfixed, pgpblocked,
pgpempty (no OpenPGP keys stored), markup.
FAKE_YK_STATE names a JSON file that keeps each key's PINs and passwords between
calls, so a change made by one command shows up in the next `info`.
FAKE_YK_LOG names a file that gets every command line (to prove no secret is on it).
FAKE_YK_PRESENT, when that file exists, lists the plugged-in serials (to unplug a key).
FAKE_YK_HANG makes a matching command hang for 60 s (see below).
FAKE_YK_VERSION picks which ykman release's output to imitate where they differ
(5.5.1 by default; 5.9.2 for ykman 5.6 and later; 5.2.1 for ykman before 5.3 and 5.5;
5.4.0 for the lower-case values of 5.3 and 5.4).
FAKE_YK_HANG_PID names the file the hanging command writes its process id to.
FAKE_YK_ATTEST names a folder of PEM files standing in for PIV attestation (and the
slot private keys a certificate request is signed with).
FAKE_YK_ENVLOG names a file that gets the PCSCLITE_CSOCK_NAME each call saw.

Prompts behave like ykman with piped stdin: one line per prompt, no confirmation
prompt. Run through a small sh wrapper that conftest.py writes, so this file needs
no shebang.
"""

import json
import os
import sys
import time
import zlib

SC = os.environ.get("FAKE_YK", "full")
YKMAN = os.environ.get("FAKE_YK_VERSION", "5.5.1")
_V = tuple(int(x) for x in YKMAN.split("."))
NEW = _V >= (5, 6)  # ykman 5.6 and later
BEFORE_5_3 = _V < (5, 3)  # OTP row "OTP", PIV slots by certificate only, 4 key types
BEFORE_5_5 = _V < (5, 5)  # old 3.x aliases, TDES on --protect, lowercase fido info values
LISTS_KEYS = _V >= (5, 9)  # "Multiple YubiKeys detected:" lists them (NEWS 5.9.0)
# ykman before 5.5 refused any command line holding one of these old command names.
_ALIASES = [["mode"], ["oath", "add"], ["oath", "code"], ["oath", "delete"],
            ["oath", "list"], ["fido", "delete"], ["fido", "list"], ["piv", "attest"]]
LOG = os.environ.get("FAKE_YK_LOG")
STATE = os.environ.get("FAKE_YK_STATE")
a = sys.argv[1:]
if LOG:
    with open(LOG, "a") as f:
        f.write(" ".join(a) + "\n")
if os.environ.get("FAKE_YK_ENVLOG"):  # which pcscd socket ykman was pointed at
    with open(os.environ["FAKE_YK_ENVLOG"], "a") as f:
        f.write(os.environ.get("PCSCLITE_CSOCK_NAME", "-") + "\n")
# FAKE_YK_HANG: a command (part of the command line) that hangs like a touch wait,
# after writing this process's id to FAKE_YK_HANG_PID (to check it gets stopped).
if os.environ.get("FAKE_YK_HANG") and os.environ["FAKE_YK_HANG"] in " ".join(a):
    with open(os.environ["FAKE_YK_HANG_PID"], "w") as f:
        f.write(str(os.getpid()))
    time.sleep(60)
    sys.exit(1)
serial = None
if a[:1] == ["--device"]:
    serial, a = a[1], a[2:]
cmd = " ".join(a)
if BEFORE_5_5 and "config mode" not in cmd:
    for _al in _ALIASES:
        if any(a[i:i + len(_al)] == _al for i in range(len(a))):
            print("ERROR: This command has moved! Use ykman " + " ".join(a), file=sys.stderr)
            sys.exit(1)

DEFAULT_MGMT = "010203040506070801020304050607080102030405060708"

KEYS = {
    "11111111": ("YubiKey 5 NFC", "5.7.1", "OTP+FIDO+CCID", "Keychain (USB-A)"),
    "22222222": ("YubiKey 5C Nano", "5.4.3", "FIDO+CCID", "Nano (USB-C)"),
    "33333333": ("Security Key NFC by Yubico", "5.7.4", "FIDO", "Keychain (USB-A)"),
}
PRESENT = {
    "none": [],
    "two": ["11111111", "22222222"],
    "three": ["11111111", "22222222", "33333333"],
}.get(SC, ["11111111"])
if os.environ.get("FAKE_YK_PRESENT") and os.path.exists(os.environ["FAKE_YK_PRESENT"]):
    with open(os.environ["FAKE_YK_PRESENT"]) as _f:
        PRESENT = _f.read().split()


ACCTS = [
    ("GitHub:alice@example.com", "TOTP", 30, ""),
    ("Google:alice@example.net", "TOTP", 30, ""),
    ("60/AWS:root", "TOTP", 60, ""),
    ("Bank:checking", "TOTP", 30, "touch"),
    ("Steam:alice", "TOTP", 30, "steam"),
    ("VPN:alice", "HOTP", 30, ""),
    ("plain-name", "TOTP", 30, ""),
]
if SC == "markup":  # names that look like Rich markup must show as typed
    ACCTS.append(("Acme [prod]:alice[/]", "TOTP", 30, ""))
if SC == "hostile":  # names a website or QR code could choose
    ACCTS.append(("[$accent @click=app.quit]Evil:bob", "TOTP", 30, ""))
    ACCTS.append(("[B]x:y\\", "TOTP", 30, ""))
    ACCTS.append(("Term:\x1b]0;pwned\x07\x1b[2J", "TOTP", 30, ""))
if SC == "onehotp":  # ykman calculates a lone account even without -s
    ACCTS[:] = [("VPN:alice", "HOTP", 30, "")]
if SC == "onetouch":
    ACCTS[:] = [("Bank:checking", "TOTP", 30, "touch")]
if SC == "onetotp":
    ACCTS[:] = [("GitHub:alice@example.com", "TOTP", 30, "")]


PASSKEYS = [
    ("a1b2c3d4e5f60718293a4b5c6d7e8f90", "github.com", "alice", "Alice Example", "01020304"),
    ("ffeeddccbbaa99887766554433221100", "google.com", "alice@example.net", "Alice", "0a0b0c"),
    ("0011223344556677", "login.microsoft.com", "alice@corp.example", "Example, Alice", "abcd"),
]
if SC == "hostile":
    PASSKEYS.append(("99887766", "evil.example", "x[/]y", "[$accent @click=app.quit]Me",
                     "beef"))


APPS = ["Yubico OTP", "FIDO U2F", "FIDO2", "OATH", "PIV", "OpenPGP", "YubiHSM Auth"]
CLI = {"OTP": "Yubico OTP", "U2F": "FIDO U2F", "FIDO2": "FIDO2", "OATH": "OATH", "PIV": "PIV",
       "OPENPGP": "OpenPGP", "HSMAUTH": "YubiHSM Auth"}


def initial_apps(sn):
    """{transport: {app: True/False/None}}; None means not on this model."""
    usb, nfc = {}, {}
    for app in APPS:
        if sn == "33333333":  # FIDO-only Security Key
            usb[app] = nfc[app] = True if app in ("FIDO U2F", "FIDO2") else None
        elif sn == "22222222":  # 5C Nano: no NFC
            usb[app] = app != "YubiHSM Auth"
            nfc[app] = None
        else:
            usb[app] = True
            nfc[app] = app != "PIV"
    return {"USB": usb, "NFC": nfc}


def initial_piv_slots():
    return {
        "9A": {"key": "ECCP256", "cert": {
            "key": "ECCP256", "subject": "CN=alice,O=Example Corp",
            "issuer": "CN=Example Issuing CA", "before": "2025-01-01T00:00:00+00:00",
            "after": "2026-12-10T00:00:00+00:00"}},
        "9C": {"key": "RSA2048", "cert": {
            "key": "RSA2048", "subject": "CN=alice signing", "issuer": "CN=alice signing",
            "before": "2020-01-01T00:00:00+00:00", "after": "2024-01-01T00:00:00+00:00"}},
        "9D": {"key": "ECCP384", "cert": None},
    }


def initial(sn):
    st = {
        "fido_pin": "123456",
        "fido_retries": 8,
        "piv_pin": "654321",
        "piv_pin_tries": 2,
        "piv_puk": "12345678",
        "piv_puk_tries": 3,
        "mgmt_key": DEFAULT_MGMT,
        "mgmt_protected": False,
        "oath_password": "hunter2" if SC == "locked" else "",
        "accounts": [list(x) for x in ACCTS],
        "passkeys": [list(x) for x in PASSKEYS],
        "apps": initial_apps(sn),
        "lock": "00112233445566778899aabbccddeeff" if SC == "configlocked" else "",
        "piv_slots": initial_piv_slots() if sn == "11111111" else {},
        "pgp_admin": "12345678",
        "pgp_admin_tries": 3,
        "pgp_touch": {"sig": "On", "dec": "Off", "aut": "Cached", "att": "Off"},
        "pgp_stored": ["sig", "dec", "aut"],  # keys stored (ykman 5.6+ lists only these)
        "pgp_reset": False,
        "hsm_creds": [["hsm-admin", "SYMMETRIC", "On", "8"]],
        "otp": {"1": "yubiotp", "2": ""},
        "otp_ac": {"1": "9f8e7d6c5b4a" if SC == "otplocked" else "", "2": ""},
    }
    if SC in ("fresh", "three") or sn != "11111111":
        st.update(fido_pin="", piv_pin="123456", piv_pin_tries=3)
    if SC == "blocked":
        st.update(piv_pin_tries=0)
    if SC == "allblocked":
        st.update(piv_pin_tries=0, piv_puk_tries=0)
    if SC == "protected":
        st.update(mgmt_protected=True, mgmt_key="random")
    if SC == "custommgmt":
        st["mgmt_key"] = "00112233445566778899aabbccddeeff0011223344556677"
    if SC == "pgpfixed":
        st["pgp_touch"]["sig"] = "On (fixed)"
    if SC == "pgpblocked":
        st["pgp_admin_tries"] = 0
    if SC == "pgpempty":
        st["pgp_stored"] = []
    return st


def load():
    data = {}
    if STATE and os.path.exists(STATE):
        with open(STATE) as f:
            data = json.load(f)
    for sn in PRESENT:
        data.setdefault(sn, initial(sn))
    return data


def save(data):
    if STATE:
        with open(STATE, "w") as f:
            json.dump(data, f)


def fail(msg, rc=1):
    print(f"Error: {msg}", file=sys.stderr)
    sys.exit(rc)


def prompt(text):
    sys.stderr.write(f"{text}: ")
    line = sys.stdin.readline()
    if not line:
        sys.stderr.write("\nAborted!\n")
        sys.exit(1)
    return line.rstrip("\n")


if cmd == "--version":
    print(f"YubiKey Manager (ykman) version: {YKMAN}")
    sys.exit(0)
if cmd == "list":
    for sn in PRESENT:
        name, fw, mode, _ = KEYS[sn]
        print(f"{name} ({fw}) [{mode}] Serial: {sn}")
    sys.exit(0)

if not PRESENT:
    fail("No YubiKey detected!")
if serial is None:
    if len(PRESENT) > 1:
        if LISTS_KEYS:  # the keys on stderr, then the error
            print("Multiple YubiKeys detected:", file=sys.stderr)
            for sn in PRESENT:
                name, fw, mode, _ = KEYS[sn]
                print(f"- {name} ({fw}) [{mode}] Serial: {sn}", file=sys.stderr)
            print("ERROR: Use --device SERIAL to specify which one to use.", file=sys.stderr)
            sys.exit(1)
        fail("Multiple YubiKeys detected. Use --device SERIAL to specify which one to use.")
    serial = PRESENT[0]
if serial not in PRESENT:
    if BEFORE_5_3:  # an uncaught timeout, printed with its traceback
        print("ERROR: An unexpected error has occuredTraceback (most recent call last):\n"
              '  File "ykman/_cli/__main__.py", line 159, in cli\n'
              "TimeoutError: Timed out waiting for state change", file=sys.stderr)
        sys.exit(1)
    fail(f"Failed connecting to a YubiKey with serial: {serial}.")

DB = load()
S = DB[serial]
NAME, FW, MODE, FORM = KEYS[serial]
FIDO_ONLY = MODE == "FIDO"

if SC == "nopcsc" and a[0] in ("oath", "piv", "openpgp", "hsmauth"):
    fail("Failed to connect to the YubiKey. Make sure the application has the required "
         "permissions.")
if FIDO_ONLY and a[0] in ("oath", "piv", "openpgp", "hsmauth", "otp"):
    fail("The application is not supported on this YubiKey.")



def code_for(cid, period):
    return f"{(zlib.crc32(cid.encode()) + int(time.time() // period)) % 1000000:06d}"


def oath_unlock():
    if S["oath_password"] and prompt("Enter the password") != S["oath_password"]:
        fail("Authentication to the YubiKey failed. Wrong password?")


if cmd == "info":
    apps = S["apps"]
    ifaces = []
    if apps["USB"]["Yubico OTP"]:
        ifaces.append("OTP")
    if apps["USB"]["FIDO U2F"] or apps["USB"]["FIDO2"]:
        ifaces.append("FIDO")
    if any(apps["USB"][a] for a in ("OATH", "PIV", "OpenPGP", "YubiHSM Auth")):
        ifaces.append("CCID")
    print(f"Device type: {NAME}\nSerial number: {serial}\nFirmware version: {FW}")
    print(f"Form factor: {FORM}\nEnabled USB interfaces: {', '.join(ifaces)}")
    has_nfc = any(v is not None for v in apps["NFC"].values())
    if has_nfc:
        print("NFC transport is " + ("enabled" if any(apps["NFC"].values()) else "disabled"))
    if S["lock"]:
        print("Configured capabilities are protected by a lock code")
    print()

    def word(v):
        return "Not available" if v is None else "Enabled" if v else "Disabled"

    # Like ykman: without NFC the header is "Applications" alone, and one column.
    if has_nfc:
        print("Applications\tUSB    \tNFC    ")
    else:
        print("Applications")
    for app in APPS:
        shown = "OTP" if BEFORE_5_3 and app == "Yubico OTP" else app
        row = f"{shown:<13}\t{word(apps['USB'][app]):<13}"
        if has_nfc:
            row += f"\t{word(apps['NFC'][app]):<13}"
        print(row.strip())
    sys.exit(0)
if a[:1] == ["config"] and a[1:2] in (["usb"], ["nfc"]):
    transport = a[1].upper()
    want = dict(S["apps"][transport])
    rest = a[2:]
    for flag, value in zip(rest, rest[1:] + [""], strict=True):
        if flag in ("--enable", "--disable"):
            if want.get(CLI[value]) is None:
                fail(f"{value} not supported over {transport} on this YubiKey.")
            want[CLI[value]] = flag == "--enable"
    if transport == "USB" and not any(want.values()):
        fail("Can not disable all applications over USB.")
    if "--force" in a:
        if S["lock"]:
            fail("Configuration is locked - supply the --lock-code option.")
    else:
        if prompt("Proceed? [y/N]").lower() != "y":
            fail("Aborted!")
        if S["lock"] and prompt("Enter your lock code") != S["lock"]:
            fail(f"Failed to configure {transport} applications.")
    S["apps"][transport] = want
    save(DB)
    print(f"{transport} application configuration updated.")
    sys.exit(0)

# ---- FIDO2 -------------------------------------------------------------------------
if cmd == "fido info" and BEFORE_5_3:  # ykman 5.2: sentences, no "PIN:" line
    if S["fido_pin"]:
        print(f"PIN is set, with {S['fido_retries']} attempt(s) remaining.")
    else:
        print("PIN is not set.")
    sys.exit(0)
if cmd == "fido info":
    # ykman 5.3 and 5.4 print the values in lower case ("not set").
    pin = f"{S['fido_retries']} attempt(s) remaining" if S["fido_pin"] else \
        ("not set" if BEFORE_5_5 else "Not set")
    if NEW:
        print("AAGUID:                       a25342c0-3cdc-4414-8e46-f4807fca511c")
    print(f"PIN:                          {pin}\nMinimum PIN length:           4")
    print("Always Require UV:            Off\nCredential storage remaining: 94")
    sys.exit(0)
if cmd == "fido access change-pin":
    if S["fido_pin"]:
        if prompt("Enter your current PIN") != S["fido_pin"]:
            S["fido_retries"] -= 1
            save(DB)
            fail(f"Wrong PIN, {S['fido_retries']} attempts remaining.")
    new = prompt("Enter your new PIN")
    if len(new) < 4:
        fail("New PIN must be at least 4 characters long.")
    S["fido_pin"], S["fido_retries"] = new, 8
    save(DB)
    sys.exit(0)
if cmd == "fido credentials list --csv":
    if not S["fido_pin"]:
        fail("Credential Management requires having a PIN. Set a PIN first.")
    if prompt("Enter your PIN") != S["fido_pin"]:
        S["fido_retries"] -= 1
        save(DB)
        fail(f"Wrong PIN, {S['fido_retries']} attempts remaining.")
    import csv as _csv

    w = _csv.writer(sys.stdout, lineterminator="\n")
    w.writerow(["credential_id", "rp_id", "user_name", "user_display_name", "user_id"])
    w.writerows(S["passkeys"])
    sys.exit(0)
if a[:3] == ["fido", "credentials", "delete"]:
    if not S["fido_pin"]:
        fail("Credential Management requires having a PIN. Set a PIN first.")
    if prompt("Enter your PIN") != S["fido_pin"]:
        S["fido_retries"] -= 1
        save(DB)
        fail(f"Wrong PIN, {S['fido_retries']} attempts remaining.")
    (cid,) = [x for x in a[3:] if x not in ("--force", "--")]
    hits = [p for p in S["passkeys"] if p[0].startswith(cid)]
    if not hits:
        fail("No matches, nothing to be done.")
    if len(hits) > 1:
        fail("Multiple matches, make the credential ID more specific.")
    if "--force" not in a and prompt("Delete? [y/N]").lower() != "y":
        fail("Aborted.")
    S["passkeys"].remove(hits[0])
    save(DB)
    print("Credential deleted.")
    sys.exit(0)

# ---- OATH ----------------------------------------------------------------------------
if cmd == "oath info":
    print("OATH version:        5.7.1")
    print("Password protection: " + ("enabled" if S["oath_password"] else "disabled"))
    sys.exit(0)
if cmd == "oath access change":
    if S["oath_password"]:
        oath_unlock()
    new = prompt("Enter the new password")
    if not new:
        fail("Password must not be empty.")
    S["oath_password"] = new
    save(DB)
    print("Password updated.")
    sys.exit(0)
def positional(args):
    """Arguments after '--' (how keydash passes names and ids)."""
    return args[args.index("--") + 1:] if "--" in args else []


def search(accts, query):
    """ykman's _search: an exact id wins, else every id containing the query."""
    hits = []
    for x in accts:
        if x[0] == query:
            return [x]
        if query.lower() in x[0].lower():
            hits.append(x)
    return hits


def opt(args, name, default=None):
    return args[args.index(name) + 1] if name in args else default


if a[:3] == ["oath", "accounts", "add"]:
    import base64
    while True:  # like ykman: re-prompt until the secret is valid base32
        secret = prompt("Enter a secret key (base32)")
        try:
            base64.b32decode(secret.upper().replace(" ", "") + "=" * (-len(secret) % 8))
            break
        except Exception:
            print("Invalid base32", file=sys.stderr)
    oath_unlock()
    (name,) = positional(a)
    otype = opt(a, "--oath-type", "TOTP")
    period = int(opt(a, "--period", 30))
    issuer = opt(a, "--issuer", "")
    cid = (f"{issuer}:{name}" if issuer else name)
    if otype == "TOTP" and period != 30:
        cid = f"{period}/{cid}"
    exists = [x for x in S["accounts"] if x[0] == cid]
    if exists and "--force" not in a:
        if prompt("overwrite? [y/N]").lower() != "y":
            fail("Aborted.")
    S["accounts"] = [x for x in S["accounts"] if x[0] != cid]
    S["accounts"].append([cid, otype, period, "touch" if "--touch" in a else ""])
    S.setdefault("secrets", {})[cid] = secret
    save(DB)
    sys.exit(0)
if a[:3] == ["oath", "accounts", "rename"]:
    oath_unlock()
    if FW < "5.3":
        fail("Rename requires YubiKey 5.3 or later.")
    old, new = positional(a)
    hit = search(S["accounts"], old)
    if not hit:
        print("No matches, nothing to be done.")
        sys.exit(0)
    if len(hit) > 1:
        fail("Multiple matches, make the query more specific.")
    old = hit[0][0]
    prefix = f"{hit[0][2]}/" if hit[0][1] == "TOTP" and hit[0][2] != 30 else ""
    if any(x[0] == prefix + new for x in S["accounts"]):
        fail(f"Another account with ID {prefix + new} already exists on this YubiKey.")
    hit[0][0] = prefix + new
    save(DB)
    print(f"Renamed {old} to {prefix + new}.")
    sys.exit(0)
if a[:3] == ["oath", "accounts", "delete"]:
    oath_unlock()
    (cid,) = positional(a)
    hit = search(S["accounts"], cid)
    if not hit:
        print("No matches, nothing to be done.")
        sys.exit(0)
    if len(hit) > 1:
        fail("Multiple matches, make the query more specific.")
    cid = hit[0][0]
    S["accounts"] = [x for x in S["accounts"] if x[0] != cid]
    save(DB)
    print(f"Deleted {cid}.")
    sys.exit(0)
if a[:3] == ["oath", "accounts", "list"] or a[:3] == ["oath", "accounts", "code"]:
    oath_unlock()
    ACCTS = [tuple(x) for x in S["accounts"]]
    if a[2] == "list":
        for cid, t, p, _ in ACCTS:
            print(f"{cid}, {t}, {p}")
        sys.exit(0)
    # Like ykman: the query is the one positional argument (keydash puts it after
    # "--"); with exactly one match that account is calculated, even without -s,
    # which asks for a touch or uses up a HOTP counter value.
    single = "-s" in a or "--single" in a
    rest = [x for x in a[3:] if x not in ("-s", "--single", "--")]
    if "--" not in a and any(x.startswith("-") for x in rest):
        fail(f"No such option: {[x for x in rest if x.startswith('-')][0]}")
    query = rest[0] if rest else ""
    hits = search(ACCTS, query)
    calculated = {}
    if len(hits) == 1:
        cid, t, p, kind = hits[0]
        if kind == "touch":
            print("Touch your YubiKey...", file=sys.stderr)
            time.sleep(0.3)
        if t == "HOTP":
            used = S.setdefault("hotp_used", {})
            used[cid] = used.get(cid, 0) + 1
            save(DB)
            calculated[cid] = f"{(zlib.crc32(cid.encode()) + used[cid]) % 1000000:06d}"
        else:
            calculated[cid] = "K7X2M" if kind == "steam" else code_for(cid, p)
    elif single and len(hits) > 1:
        fail("Multiple matches, make the query more specific.")
    elif single:
        fail("No matching account found.")
    if single:
        print(calculated[hits[0][0]])
        sys.exit(0)
    out = []
    for cid, t, p, kind in hits:
        if cid in calculated:
            c = calculated[cid]
        elif kind == "touch":
            c = "[Requires Touch]"
        elif t == "HOTP":
            c = "[HOTP Account]"
        elif kind == "steam":
            c = "K7X2M"
        else:
            c = code_for(cid, p)
        out.append((cid, c))
    if not out:
        sys.exit(0)
    ln = max(len(n) for n, _ in out)
    lc = max(len(c) for _, c in out)
    for n, c in out:
        print(f"{n:<{ln}}  {c:>{lc}}")  # same layout as ykman
    sys.exit(0)

# ---- PIV -----------------------------------------------------------------------------
if cmd == "piv info":
    print("PIV version:              5.7.1")
    print(f"PIN tries remaining:      {S['piv_pin_tries']}/3")
    print(f"PUK tries remaining:      {S['piv_puk_tries']}/3")
    print(f"Management key algorithm: {S.get('mgmt_alg', 'AES192')}")
    if S["piv_pin"] == "123456":
        print("WARNING: Using default PIN!")
    if S["piv_puk"] == "12345678":
        print("WARNING: Using default PUK!")
    if S["mgmt_protected"]:
        print("Management key is stored on the YubiKey, protected by PIN.")
    elif S["mgmt_key"] == DEFAULT_MGMT:
        print("WARNING: Using default Management key!")
    print("CHUID: 3019d4e739da739ced39ce739d836858210842108421c84210c3eb341035d2a2c4e2f4ab4a"
          "c85b5d06aac9f10c350832303330303130313e00fe00")
    print("CCC:   No data available")
    names = {"9A": "AUTHENTICATION", "9C": "SIGNATURE", "9D": "KEY_MANAGEMENT",
             "9E": "CARD_AUTH"}
    for sid in sorted(S["piv_slots"], key=lambda x: (x not in names, x)):
        sl = S["piv_slots"][sid]
        label = names.get(sid) or f"RETIRED{int(sid, 16) - 0x81}"
        if BEFORE_5_3:  # only slots with a certificate, with the certificate's algorithm
            c = sl.get("cert")
            if c:
                print(f"Slot {sid} ({label}):\n  Algorithm:   {c['key']}\n"
                      f"  Subject DN:  {c['subject']}\n  Issuer DN:   {c['issuer']}\n"
                      f"  Serial:      1193046\n  Fingerprint: aabbcc\n"
                      f"  Not before:  {c['before']}\n  Not after:   {c['after']}\n")
            continue
        print(f"Slot {sid} ({label}):")
        print(f"  Private key type: {sl['key'] or 'EMPTY'}")
        c = sl.get("cert")
        if c:
            print(f"  Public key type:  {c['key']}")
            print(f"  Subject DN:       {c['subject']}")
            print(f"  Issuer DN:        {c['issuer']}")
            print("  Serial:           12:34:56")
            print("  Fingerprint:      aabbcc")
            print(f"  Not before:       {c['before']}")
            print(f"  Not after:        {c['after']}")
        print()
    sys.exit(0)


def piv_change(kind, label):
    tries_key = f"piv_{kind}_tries"
    if S[tries_key] == 0:
        fail(f"{label} is blocked.")
    if prompt(f"Enter the current {label}") != S[f"piv_{kind}"]:
        S[tries_key] -= 1
        save(DB)
        fail(f"{label} change failed - {S[tries_key]} tries left.")
    new = prompt(f"Enter the new {label}")
    if not 6 <= len(new) <= 8:
        fail(f"{label} must be between 6 and 8 characters long.")
    S[f"piv_{kind}"], S[tries_key] = new, 3
    save(DB)
    print(f"New {label} set.")
    sys.exit(0)


if cmd == "piv access unblock-pin":
    if S["piv_puk_tries"] == 0:
        fail("PUK is blocked.")
    if prompt("Enter PUK") != S["piv_puk"]:
        S["piv_puk_tries"] -= 1
        save(DB)
        if S["piv_puk_tries"] == 0:
            fail("PUK is blocked.")
        fail(f"PIN unblock failed - {S['piv_puk_tries']} tries left.")
    new = prompt("Enter a new PIN")
    if not 6 <= len(new) <= 8:
        fail("New PIN must be between 6 and 8 characters long.")
    S["piv_pin"], S["piv_pin_tries"], S["piv_puk_tries"] = new, 3, 3
    save(DB)
    print("New PIN set.")
    sys.exit(0)
if cmd == "piv access change-pin":
    piv_change("pin", "PIN")
if cmd == "piv access change-puk":
    piv_change("puk", "PUK")
if a[:3] == ["piv", "access", "change-management-key"]:
    opts = a[3:]
    if "--protect" not in opts:
        fail("fake ykman only supports --protect")
    if not S["mgmt_protected"]:
        if "--management-key" in opts:
            given = opts[opts.index("--management-key") + 1]
        else:
            given = prompt("Enter the current management key [blank to use default key]")
            given = given or DEFAULT_MGMT
        if given.lower() != S["mgmt_key"]:
            fail("Authentication with management key failed.")
    if prompt("Enter PIN") != S["piv_pin"]:
        S["piv_pin_tries"] -= 1
        save(DB)
        fail(f"PIN verification failed, {S['piv_pin_tries']} tries left.")
    S["mgmt_protected"], S["mgmt_key"] = True, "random"
    if "--algorithm" in opts:
        S["mgmt_alg"] = opts[opts.index("--algorithm") + 1].upper()
    elif BEFORE_5_5:
        S["mgmt_alg"] = "TDES"  # its default, whatever the key had
    save(DB)
    print("New management key set.")
    sys.exit(0)


# ---- PIV keys and certificates -------------------------------------------------------------
def piv_verify_pin():
    if S["piv_pin_tries"] == 0:
        fail("PIN is blocked.")
    if prompt("Enter PIN") != S["piv_pin"]:
        S["piv_pin_tries"] -= 1
        save(DB)
        if S["piv_pin_tries"] == 0:
            fail("PIN is blocked.")
        fail(f"PIN verification failed, {S['piv_pin_tries']} tries left.")
    S["piv_pin_tries"] = 3


def piv_auth(need_pin=False):
    """ykman's _ensure_authenticated with piped stdin."""
    if S["mgmt_protected"]:
        piv_verify_pin()
        return
    k = prompt("Enter a management key [blank to use default key]") or DEFAULT_MGMT
    if k.lower() != S["mgmt_key"]:
        fail("Authentication with management key failed.")
    if need_pin:
        piv_verify_pin()


PIV_SLOT_IDS = ["9A", "9C", "9D", "9E"] + [f"{n:02X}" for n in range(0x82, 0x96)]


def piv_slot_arg(v):
    v = v.upper()
    if v not in PIV_SLOT_IDS:
        fail(f"Invalid value for 'SLOT': {v}", 2)
    return v


def pub_pem(alg, sid):
    return f"-----BEGIN PUBLIC KEY-----\nFAKE {alg} {sid}\n-----END PUBLIC KEY-----\n"


def read_pub(path):
    with open(path) as f:
        text = f.read()
    if "BEGIN PUBLIC KEY" not in text:
        fail("Unable to load public key.")
    return text.split("FAKE ", 1)[1].split()[0]


def piv_now(days=0):
    import datetime
    t = datetime.datetime.now(datetime.UTC).replace(microsecond=0)
    return (t + datetime.timedelta(days=days)).isoformat()


if a[:3] == ["piv", "keys", "generate"]:
    rest = a[3:]
    alg = opt(rest, "--algorithm", "RSA2048")
    if BEFORE_5_3 and alg in ("RSA3072", "RSA4096", "ED25519", "X25519"):
        fail(f"Invalid value for '-a' / '--algorithm': {alg}", 2)
    if FW < "5.7" and alg in ("RSA3072", "RSA4096", "ED25519", "X25519"):
        fail(f"{alg} requires YubiKey 5.7 or later")
    sid, out = piv_slot_arg(rest[-2]), rest[-1]
    piv_auth()
    slots = S["piv_slots"]
    old = slots.get(sid) or {"cert": None}
    slots[sid] = {"key": alg, "cert": old["cert"], "touch": opt(rest, "--touch-policy", ""),
                  "pin_policy": opt(rest, "--pin-policy", "")}
    with open(out, "w") as f:
        f.write(pub_pem(alg, sid))
    save(DB)
    print(f"Private key generated in slot {sid}, public key written to {out}",
          file=sys.stderr)
    sys.exit(0)
# FAKE_YK_ATTEST names a folder of PEM files (f9.pem, 9a.pem, ...) that stand in for
# the key's attestation: export f9 copies f9.pem, attest SLOT copies SLOT.pem.
if a[:4] == ["piv", "certificates", "export", "f9"] or a[:3] == ["piv", "keys", "attest"]:
    folder = os.environ.get("FAKE_YK_ATTEST", "")
    name = "f9" if a[2] == "export" else a[3].lower()
    src = os.path.join(folder, f"{name}.pem")
    if a[2] == "attest" and name.upper() not in S["piv_slots"]:
        fail("Attestation failed.")
    if not folder or not os.path.exists(src):
        fail("Attestation failed." if a[2] == "attest" else "No certificate found.")
    with open(src) as f, open(a[-1], "w") as out:
        out.write(f.read())
    print(f"Written to {a[-1]}", file=sys.stderr)
    sys.exit(0)
if a[:3] == ["piv", "keys", "export"]:
    sid, out = piv_slot_arg(a[3]), a[4]
    sl = S["piv_slots"].get(sid)
    alg = (sl.get("cert") or {}).get("key") or sl["key"] if sl else ""
    if not alg:
        fail(f"No public key in slot {sid}.")
    with open(out, "w") as f:
        f.write(pub_pem(alg, sid))
    sys.exit(0)
if a[:3] == ["piv", "keys", "delete"] and BEFORE_5_3:
    fail("No such command 'delete'.", 2)
if a[:3] == ["piv", "keys", "delete"]:
    sid = piv_slot_arg(a[3])
    if FW < "5.7":
        fail("This action requires YubiKey 5.7.0 or later")
    piv_auth()
    sl = S["piv_slots"].get(sid)
    if not sl or not sl["key"]:
        fail(f"No key stored in slot {sid}.")
    sl["key"] = ""
    if not sl.get("cert"):
        del S["piv_slots"][sid]
    save(DB)
    print(f"Key in slot {sid} deleted.")
    sys.exit(0)
if a[:3] == ["piv", "certificates", "generate"] or a[:3] == ["piv", "certificates", "request"]:
    rest = a[3:]
    subject = opt(rest, "--subject")
    if subject is None:
        fail("Missing option '-s' / '--subject'.", 2)
    request = a[2] == "request"
    pos = rest[-3:] if request else rest[-2:]
    sid = piv_slot_arg(pos[0])
    # FAKE_YK_ATTEST may hold the slot's private key (9a.key): then the request is a
    # real one, signed with it, as the authenticity check's challenge needs.
    keyfile = os.path.join(os.environ.get("FAKE_YK_ATTEST", ""), f"{sid.lower()}.key")
    if request and os.environ.get("FAKE_YK_ATTEST") and os.path.exists(keyfile):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization

        piv_verify_pin()
        save(DB)
        with open(keyfile, "rb") as f:
            key = serialization.load_pem_private_key(f.read(), None)
        name = x509.Name.from_rfc4514_string(subject if "=" in subject else "CN=" + subject)
        csr = x509.CertificateSigningRequestBuilder().subject_name(name).sign(
            key, hashes.SHA256())
        with open(pos[2], "wb") as f:
            f.write(csr.public_bytes(serialization.Encoding.PEM))
        print(f"CSR for slot {sid} written to {pos[2]}", file=sys.stderr)
        sys.exit(0)
    sl = S["piv_slots"].get(sid)
    if not sl or not sl["key"]:
        fail(f"No private key in slot {sid}.")
    alg = read_pub(pos[1])
    if "=" not in subject:
        subject = "CN=" + subject
    if request:
        piv_verify_pin()
    else:
        piv_auth(need_pin=True)
    if sl.get("touch") in ("ALWAYS", "CACHED"):
        print("Touch your YubiKey...", file=sys.stderr)
    if alg != sl["key"]:
        fail("Certificate generation failed.")
    if request:
        with open(pos[2], "w") as f:
            f.write(f"-----BEGIN CERTIFICATE REQUEST-----\nFAKE {alg} {subject}\n"
                    "-----END CERTIFICATE REQUEST-----\n")
        print(f"CSR for slot {sid} written to {pos[2]}", file=sys.stderr)
        sys.exit(0)
    days = int(opt(rest, "--valid-days", 365))
    sl["cert"] = {"key": alg, "subject": subject, "issuer": subject, "before": piv_now(),
                  "after": piv_now(days)}
    save(DB)
    print(f"Certificate generated in slot {sid}.")
    sys.exit(0)
if a[:3] == ["piv", "certificates", "import"]:
    rest = a[3:]
    sid, path = piv_slot_arg(rest[-2]), rest[-1]
    with open(path) as f:
        text = f.read()
    if "BEGIN CERTIFICATE" not in text:
        fail("Unable to parse certificate.")
    fields = dict(x.split("=", 1) for x in text.split("FAKECERT ", 1)[1].split("\n")[0].split(";"))
    piv_auth()
    sl = S["piv_slots"].get(sid)
    if "--verify" in rest:
        if not sl or not sl["key"]:
            fail(f"No private key in slot {sid}.")
        if sl.get("pin_policy") in ("ALWAYS", "ONCE", "") or sid in ("9A", "9C", "9D"):
            piv_verify_pin()
        if fields["key"] != sl["key"]:
            fail("The public key of the certificate does not match the private key in "
                 f"slot {sid}.")
    sl = S["piv_slots"].setdefault(sid, {"key": "", "cert": None})
    sl["cert"] = {"key": fields["key"], "subject": fields["subject"],
                  "issuer": fields["issuer"], "before": piv_now(),
                  "after": piv_now(int(fields.get("days", 365)))}
    save(DB)
    print(f"Certificate imported into slot {sid}")
    sys.exit(0)
if a[:3] == ["piv", "certificates", "delete"]:
    sid = piv_slot_arg(a[3])
    piv_auth()
    sl = S["piv_slots"].get(sid)
    if sl:
        sl["cert"] = None
        if not sl["key"]:
            del S["piv_slots"][sid]
    save(DB)
    print(f"Certificate in slot {sid} deleted.")
    sys.exit(0)

# ---- resets ---------------------------------------------------------------------------------
if a[1:2] == ["reset"]:
    group = a[0]
    if group == "fido":
        if len(PRESENT) > 1:
            fail("Only one YubiKey can be connected to perform a reset.")
        if "--force" in a:
            fail("Reset failed. Reset must be triggered within 5 seconds after the "
                 "YubiKey is inserted.")
        if prompt("WARNING! This will delete all FIDO credentials... Proceed? [y/N]") != "y":
            fail("Aborted!")
        print("Remove and re-insert your YubiKey to perform the reset...", file=sys.stderr)
        time.sleep(0.3)
        print("Touch your YubiKey...", file=sys.stderr)
        S.update(fido_pin="", fido_retries=8, passkeys=[])
    elif "--force" not in a:
        fail("fake ykman: resets other than FIDO need --force")
    elif group == "oath":
        S.update(accounts=[], oath_password="", secrets={})
    elif group == "piv":
        S.update(piv_pin="123456", piv_pin_tries=3, piv_puk="12345678", piv_puk_tries=3,
                 mgmt_key=DEFAULT_MGMT, mgmt_protected=False, piv_slots={})
    elif group == "openpgp":
        S.update(pgp_reset=True, pgp_admin="12345678", pgp_admin_tries=3,
                 pgp_touch={"sig": "Off", "dec": "Off", "aut": "Off", "att": "Off"})
    elif group == "hsmauth":
        S["hsm_creds"] = []
    else:
        fail(f"fake ykman does not know '{cmd}'", 2)
    save(DB)
    print(f"{group} application data reset.")
    sys.exit(0)

# ---- the rest (read-only) ---------------------------------------------------------------
if cmd == "openpgp info" and NEW:
    # ykman 5.6 and later: a section per stored key, never the attestation key on
    # firmware 5.2 and later, and "Decryption key" for the encryption key.
    print(f"""OpenPGP version:            3.4
Application version:        5.7.1
PIN tries remaining:        3
Reset code tries remaining: 0
Admin PIN tries remaining:  {S['pgp_admin_tries']}
Require PIN for signature:  Once
KDF enabled:                False""")
    names = {"sig": "Signature key", "dec": "Decryption key", "aut": "Authentication key"}
    for key, label in names.items():
        if key in S["pgp_stored"]:
            fp = " ".join(f"{(zlib.crc32(key.encode()) + i) % 65536:04X}" for i in range(10))
            print(f"{label + ':':<27}\n  Fingerprint:  {fp[:24]}  {fp[25:]}\n"
                  f"  Touch policy: {S['pgp_touch'][key]}\n")
    sys.exit(0)
if cmd == "openpgp info":
    t = S["pgp_touch"]
    print(f"""OpenPGP version:            3.4
Application version:        5.7.1
PIN tries remaining:        3
Reset code tries remaining: 0
Admin PIN tries remaining:  {S['pgp_admin_tries']}
Require PIN for signature:  Once
KDF enabled:                False
Touch policies:             
  Signature key:      {t['sig']}
  Encryption key:     {t['dec']}
  Authentication key: {t['aut']}
  Attestation key:    {t['att']}
""")  # noqa: W291 - ykman prints trailing spaces after "Touch policies:"
    sys.exit(0)
if a[:3] == ["openpgp", "keys", "set-touch"]:
    rest = a[3:]
    key, policy = rest[-2], rest[-1]
    names = {"off": "Off", "on": "On", "cached": "Cached", "fixed": "On (fixed)",
             "cached-fixed": "Cached (fixed)"}
    if key not in S["pgp_touch"] or policy not in names:
        fail("Invalid value", 2)
    admin = prompt("Enter Admin PIN")
    if "--force" not in rest and prompt(f"Set touch policy of {key} key to {policy}?") != "y":
        fail("Aborted!")
    if S["pgp_admin_tries"] == 0:
        fail("Invalid PIN/PUK, 0 remaining")
    if admin != S["pgp_admin"]:
        S["pgp_admin_tries"] -= 1
        save(DB)
        fail(f"Invalid PIN/PUK, {S['pgp_admin_tries']} remaining")
    S["pgp_admin_tries"] = 3
    if "fixed" in S["pgp_touch"][key]:
        save(DB)
        fail("Touch policy not allowed.")
    S["pgp_touch"][key] = names[policy]
    save(DB)
    print(f"Touch policy for slot {key.upper()} set.")
    sys.exit(0)
if a[:1] == ["otp"]:
    import base64

    given_ac = ""
    sub = a[1:]
    if sub[:2] == ["--access-code", "-"]:
        given_ac = prompt("Enter the access code")
        sub = sub[2:]
    if sub == ["info"]:
        for n in ("1", "2"):
            print(f"Slot {n}: {'programmed' if S['otp'][n] else 'empty'}")
        sys.exit(0)
    WRITE_FAIL = ("Failed to write to the YubiKey. Make sure the device does not have "
                  "restricted access.")

    def check_ac(n):
        if S["otp_ac"][n] and given_ac != S["otp_ac"][n]:
            fail(WRITE_FAIL)

    def b32ok(text):
        try:
            base64.b32decode(text.upper().replace(" ", "") + "=" * (-len(text) % 8))
            return True
        except Exception:
            return False

    kind, rest = sub[0], sub[1:]
    if kind == "swap":
        S["otp"]["1"], S["otp"]["2"] = S["otp"]["2"], S["otp"]["1"]
        save(DB)
        print("Swapping slots...")
        sys.exit(0)
    slot = rest[-1]
    if kind == "delete":
        if not S["otp"][slot]:
            fail("Not possible to delete an empty slot.")
        check_ac(slot)
        S["otp"][slot] = ""
        save(DB)
        print(f"Deleting the configuration in slot {slot}...")
        sys.exit(0)
    if kind == "static":
        if "--generate" not in rest:
            pw = prompt("Enter a static password")
            layout = opt(rest, "--keyboard-layout", "MODHEX")
            if layout == "MODHEX" and set(pw.lower()) - set("cbdefghijklnrtuv"):
                fail(f"Unsupported character: {sorted(set(pw.lower()) - set('cbdefghijklnrtuv'))[0]}")
    elif kind == "chalresp":
        if "--generate" in rest:
            print("Using a randomly generated key (hex): " + "ab" * 20)
        else:
            key = prompt("Enter a secret key")
            try:
                bytes.fromhex(key)
            except ValueError:
                fail("Invalid key")
            if prompt(f"Program a challenge-response credential in slot {slot}?") != "y":
                fail("Aborted!")
    elif kind == "hotp":
        while not b32ok(prompt("Enter a secret key (base32)")):
            print("Invalid base32", file=sys.stderr)
    elif kind == "yubiotp":
        if "--serial-public-id" in rest:
            print("Using YubiKey serial as public ID: vvccccfiluij")
        print("Using a randomly generated private ID: 0a0b0c0d0e0f")
        print("Using a randomly generated secret key: " + "cd" * 16)
    else:
        fail(f"fake ykman does not know '{cmd}'", 2)
    check_ac(slot)
    S["otp"][slot] = kind
    save(DB)
    print(f"{kind} stored in slot {slot}.")
    sys.exit(0)
if cmd == "hsmauth info":
    print("YubiHSM Auth version:             5.7.1\nManagement key retries remaining: 8/8")
    sys.exit(0)
if cmd == "hsmauth credentials list":
    creds = S.get("hsm_creds", [])
    if not creds:
        print("No items found")
        sys.exit(0)
    print(f"Found {len(creds)} item(s)\nLabel    \tType     \tTouch\tRetries")
    for c in creds:
        print("\t".join(c))
    sys.exit(0)
fail(f"fake ykman does not know '{cmd}'", 2)
