# SPDX-License-Identifier: GPL-3.0-or-later
"""Parser tests for ykcore. Sample outputs follow ykman 5.5.1's exact layout."""

import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import ykcore  # noqa: E402

INFO = (
    "Device type: YubiKey 5 NFC\n"
    "Serial number: 12345678\n"
    "Firmware version: 5.7.1\n"
    "Form factor: Keychain (USB-A)\n"
    "Enabled USB interfaces: OTP, FIDO, CCID\n"
    "NFC transport is enabled\n"
    "\n"
    "Applications\tUSB    \tNFC    \n"
    "Yubico OTP  \tEnabled\tEnabled\n"
    "FIDO U2F    \tEnabled\tEnabled\n"
    "FIDO2       \tEnabled\tEnabled\n"
    "OATH        \tEnabled\tEnabled\n"
    "PIV         \tEnabled\tDisabled\n"
    "OpenPGP     \tEnabled\tEnabled\n"
    "YubiHSM Auth\tDisabled\tEnabled\n"
)

PIV = """PIV version:              5.7.1
PIN tries remaining:      3/3
PUK tries remaining:      0/3
Management key algorithm: AES192
WARNING: Using default PIN!
WARNING: Using default Management key!
PUK is blocked
CHUID: No data available
CCC:   No data available
Slot 9A (AUTHENTICATION):
  Private key type: ECCP256
  Public key type:  ECCP256
  Subject DN:       CN=alice,O=Example: Corp
  Issuer DN:        CN=CA
  Serial:           12:34
  Fingerprint:      aabb
  Not before:       2025-01-01T00:00:00+00:00
  Not after:        2020-01-01T00:00:00+00:00

Slot 9D (KEY_MANAGEMENT):
  Private key type: ECCP384
"""

OPENPGP = """OpenPGP version:            3.4
Application version:        5.7.1
PIN tries remaining:        0
Reset code tries remaining: 0
Admin PIN tries remaining:  3
Require PIN for signature:  Once
KDF enabled:                False
Touch policies:
  Signature key:      Off
  Encryption key:     On
  Authentication key: Off
  Attestation key:    Off

"""  # noqa: W291 - ykman prints trailing spaces after "Touch policies:"


def test_parse_list_variants():
    text = (
        "YubiKey 5 NFC (5.7.1) [OTP+FIDO+CCID] Serial: 12345678\n"
        "Security Key NFC by Yubico (5.4.3) [FIDO]\n"
        "YubiKey 5C (5.2.4) [FIDO+CCID] <access denied>\n"
    )
    a, b, c = ykcore.parse_list(text)
    assert (a.name, a.firmware, a.mode, a.serial) == ("YubiKey 5 NFC", "5.7.1", "OTP+FIDO+CCID",
                                                      "12345678")
    assert b.serial is None and b.name == "Security Key NFC by Yubico" and b.key == b.raw
    assert c.access_denied and c.firmware == "5.2.4"
    assert ykcore.parse_list("") == []


def test_parse_info_fields_and_table():
    info = ykcore.parse_info(INFO)
    assert info.fields["Serial number"] == "12345678"
    assert info.fields["Form factor"] == "Keychain (USB-A)"
    assert "NFC transport is enabled" in info.notes
    assert info.transports == ["USB", "NFC"]
    assert info.app_state("PIV", "NFC") == "Disabled"
    assert info.usable("OATH") and not info.usable("YubiHSM Auth")
    assert info.usable("Unknown app")  # not listed -> try anyway


def test_parse_tree_notes_nesting_and_colons_in_values():
    tree = ykcore.parse_tree(PIV)
    assert tree.get("PIN tries remaining") == "3/3"
    assert tree.has_note("default PIN") and tree.has_note("PUK is blocked")
    assert "WARNING" not in tree.values
    assert tree.get("Slot 9A (AUTHENTICATION)", "Subject DN") == "CN=alice,O=Example: Corp"
    assert tree.get("Slot 9D (KEY_MANAGEMENT)", "Private key type") == "ECCP384"
    pgp = ykcore.parse_tree(OPENPGP)
    assert pgp.get("Touch policies", "Encryption key") == "On"
    assert pgp.get("KDF enabled") == "False"


def test_piv_slots_and_expiry():
    slots = ykcore.piv_slots(ykcore.parse_tree(PIV))
    assert [s.slot for s in slots] == ["9A (AUTHENTICATION)", "9D (KEY_MANAGEMENT)"]
    days = slots[0].days_left()
    assert days is not None and days < 0
    assert slots[1].days_left() is None and slots[1].subject == ""


def test_oath_list_ids():
    text = "60/AWS:root, TOTP, 60\nGitHub:a@b.c, TOTP, 30\nplain, HOTP, 30\nx, y:z, TOTP, 30\n"
    accts = ykcore.parse_oath_list(text)
    assert [(a.issuer, a.name, a.oath_type, a.period) for a in accts] == [
        ("AWS", "root", "TOTP", 60),
        ("GitHub", "a@b.c", "TOTP", 30),
        ("", "plain", "HOTP", 30),
        ("x, y", "z", "TOTP", 30),
    ]


def test_oath_codes_prefix_ids_and_markers():
    ids = ["a", "a b", "Bank:x", "VPN:y", "Steam:s"]
    w = max(map(len, ids))
    rows = [("a", "111111"), ("a b", "222222"), ("Bank:x", "[Requires Touch]"),
            ("VPN:y", "[HOTP Account]"), ("Steam:s", "K7X2M")]
    text = "\n".join(f"{n:<{w}}  {c:>16}" for n, c in rows) + "\n"
    codes = ykcore.parse_oath_codes(text, ids)
    assert codes == dict(rows)


def test_oath_account_windows():
    a = ykcore.OathAccount("x", "", "x", "TOTP", 30)
    now = 1_000_000_000.0  # 999_999_990 is a multiple of 30, so 10s into a window
    a.set_code("123456", now)
    assert a.has_code and a.valid_to - a.valid_from == 30
    assert abs(a.remaining(now) - 20) < 1e-6
    t = ykcore.OathAccount("t", "", "t", "TOTP", 30)
    t.set_code(ykcore.CODE_TOUCH)
    assert t.needs_touch and not t.has_code and t.remaining() == 0
    h = ykcore.OathAccount("h", "", "h", "HOTP", 30)
    h.set_code("654321", time.time())
    assert h.has_code and h.remaining() == 0


def test_fido_csv_and_pin():
    csv_text = (
        "credential_id,rp_id,user_name,user_display_name,user_id\n"
        "aa,example.com,alice,\"Example, Alice\",01\n"
    )
    (pk,) = ykcore.parse_fido_csv(csv_text)
    assert pk.display_name == "Example, Alice" and pk.rp_id == "example.com"
    t = ykcore.parse_tree("PIN: 8 attempt(s) remaining\nMinimum PIN length: 4\n")
    assert ykcore.fido_pin_set(t) and ykcore.fido_pin_retries(t) == 8
    assert not ykcore.fido_pin_set(ykcore.parse_tree("PIN:   Not set\n"))


def test_hsm_and_otp():
    creds = ykcore.parse_hsm_credentials(
        "Found 1 item(s)\nLabel    \tType     \tTouch\tRetries\nadmin\tSYMMETRIC\tOn\t8\n"
    )
    assert [(c.label, c.algorithm, c.touch, c.retries) for c in creds] == [
        ("admin", "SYMMETRIC", "On", "8")
    ]
    assert ykcore.parse_hsm_credentials("No items found\n") == []
    assert ykcore.parse_otp("Slot 1: programmed\nSlot 2: empty\n") == {
        "Slot 1": "programmed",
        "Slot 2": "empty",
    }


def test_parse_tries():
    assert ykcore.parse_tries("2/3") == (2, 3)
    assert ykcore.parse_tries("15 or more") == (15, None)
    assert ykcore.parse_tries("n/a") == (None, None)


def test_security_findings():
    fido = ykcore.parse_tree("PIN: Not set\n")
    oath = ykcore.parse_tree("Password protection: disabled\n")
    found = ykcore.security_findings(fido, oath, ykcore.parse_tree(PIV),
                                     ykcore.parse_tree(OPENPGP))
    texts = [(f.level, f.text) for f in found]
    assert texts[0][0] == "bad"  # most severe first
    assert ("bad", "PIV PUK is blocked.") in texts
    assert ("warn", "PIV is using the default PIN.") in texts
    assert ("bad", "OpenPGP PIN is blocked.") in texts
    assert any("has expired" in t for _, t in texts)
    assert ("warn", "No FIDO2 PIN set. Set one to protect passkeys.") in texts
    # Reset code at 0 tries just means no reset code: not a finding.
    assert not any("Reset" in t for _, t in texts)


def test_run_result_message_strips_getpass_noise():
    err = (
        "Enter the password:/usr/lib/python3.12/getpass.py:91: GetPassWarning: Can not "
        "control echo on the terminal.\n  passwd = fallback_getpass(prompt, stream)\n"
        "Warning: Password input may be echoed.\n \nError: Wrong password\n"
    )
    r = ykcore.RunResult(["ykman"], 1, "", err, 0.1)
    assert r.message() == "Wrong password"
    assert ykcore.RunResult(["ykman"], 3, "", "", 0).message() == "ykman exited with status 3"


def test_ykman_run_sends_secret_on_stdin_only(tmp_path):
    fake = tmp_path / "ykman"
    fake.write_text(
        "#!/bin/sh\nread -r s\necho \"args=$*\"\necho \"secret=$s\"\n"
        "if [ -t 0 ]; then echo tty; fi\n"
    )
    fake.chmod(0o755)
    yk = ykcore.Ykman(str(fake))
    r = yk.run("oath", "accounts", "code", serial="42", secret="s3cret")
    assert r.ok
    assert "args=--device 42 oath accounts code" in r.out
    assert "secret=s3cret" in r.out
    h = yk.history[-1]
    assert "s3cret" not in " ".join(h.args) and h.used_secret
    missing = ykcore.Ykman(str(tmp_path / "nope")).run("list")
    assert missing.rc == 127 and "not found" in missing.message()


def test_usb_signature(tmp_path):
    for name, vendor, dev in (("1-2", "1050", "7"), ("1-3", "046d", "9")):
        d = tmp_path / name
        d.mkdir()
        (d / "idVendor").write_text(vendor + "\n")
        (d / "devnum").write_text(dev + "\n")
    assert ykcore.usb_signature(str(tmp_path)) == ("1-2#7",)
    assert ykcore.usb_signature(str(tmp_path / "missing")) == ()
