# SPDX-License-Identifier: GPL-3.0-or-later
"""OATH account management: parsing, action building, and the dashboard flows.

The flows run against tests/fake_ykman.py, which keeps accounts in a state file
and prompts like ykman (secret first, then the OATH password; it re-prompts on an
invalid secret, so a wrong stdin order shows up as a wrong result).
"""

import asyncio
import json
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from helpers import loaded, make_app  # noqa: E402

import ykcore  # noqa: E402
from ykdialogs import AddAccountDialog, ConfirmDialog, RenameDialog  # noqa: E402

SECRET = "JBSWY3DPEHPK3PXP"
URI = f"otpauth://totp/Example:me%40example.com?secret={SECRET}&issuer=Example"


# ---- parsing and validation ------------------------------------------------------------


def test_parse_otpauth_like_ykman():
    a = ykcore.parse_otpauth(URI)
    assert (a.issuer, a.name, a.oath_type, a.digits, a.period) == (
        "Example", "me@example.com", "TOTP", 6, 30)
    assert a.cred_id == "Example:me@example.com"
    h = ykcore.parse_otpauth("otpauth://hotp/VPN:c?secret=jbsw y3dp&counter=7&digits=8"
                             "&algorithm=sha256")
    assert (h.oath_type, h.counter, h.digits, h.algorithm) == ("HOTP", 7, 8, "SHA256")
    assert ykcore.parse_otpauth("otpauth://totp/AWS:root?secret=JBSWY3DP&period=60").cred_id \
        == "60/AWS:root"
    assert ykcore.parse_otpauth("otpauth://totp/Old:x?secret=JBSWY3DP&issuer=New").issuer \
        == "New"


@pytest.mark.parametrize(
    ("uri", "msg"),
    [("https://x/?secret=JBSWY3DP", "otpauth"), ("otpauth://totp/x", "no secret"),
     ("otpauth://foo/x?secret=JBSWY3DP", "totp"), ("otpauth://totp/x?secret=!!!!", "base32"),
     ("otpauth://totp/x?secret=JBSWY3DP&algorithm=MD5", "algorithm")],
)
def test_parse_otpauth_errors(uri, msg):
    with pytest.raises(ValueError, match=f"(?i){msg}"):
        ykcore.parse_otpauth(uri)


def test_base32_and_ids():
    assert ykcore.normalize_b32("jbsw y3dp-ehpk 3pxp") == SECRET
    assert ykcore.normalize_b32("JBSWY3DPEB") == "JBSWY3DPEB" + "=" * 6  # unpadded input
    with pytest.raises(ValueError, match="short"):
        ykcore.normalize_b32("AA")
    assert ykcore.format_cred_id("", "x") == "x"
    assert ykcore.format_cred_id("I", "x", "HOTP", 60) == "I:x"  # period only for TOTP


@pytest.mark.parametrize(
    ("changes", "problem"),
    [({"name": ""}, "empty"), ({"name": "x" * 65}, "64 bytes"), ({"issuer": "a:b"}, "':'"),
     ({"digits": 9}, "6, 7 or 8"), ({"period": 0}, "1 to 3600"), ({"secret": "1"}, "base32"),
     ({}, "")],
)
def test_validate_new_oath(changes, problem):
    acct = ykcore.NewOathAccount(name="me", secret=SECRET, issuer="I")
    for k, v in changes.items():
        setattr(acct, k, v)
    found = ykcore.validate_new_oath(acct)
    assert (problem in found) if problem else found == ""


def test_actions_put_secrets_on_stdin_in_order():
    acct = ykcore.NewOathAccount(name="-tricky", secret="jbsw y3dp ehpk 3pxp", issuer="I",
                                 touch=True)
    a = ykcore.oath_add_action(acct, None)
    assert a.args[-2:] == ["--", "-tricky"]  # a name starting with '-' is not an option
    assert "--force" in a.args and "--touch" in a.args and SECRET not in a.args
    assert a.lines == [SECRET]
    assert ykcore.oath_add_action(acct, "pw").lines == [SECRET, "pw"]  # secret, then password
    h = ykcore.oath_add_action(ykcore.NewOathAccount("n", SECRET, oath_type="HOTP", counter=5),
                               None)
    assert "--counter" in h.args and "--period" not in h.args
    r = ykcore.oath_rename_action("60/I:x", "J", "y", "pw")
    assert r.args[-3:] == ["--", "60/I:x", "J:y"] and r.lines == ["pw"]
    d = ykcore.oath_delete_action("I:x", None)
    assert d.args[-2:] == ["--", "I:x"] and d.lines == []


# ---- dashboard flows -------------------------------------------------------------------------


def accounts(env, serial="11111111"):
    with open(env["state"]) as f:
        return {a[0]: a for a in json.load(f)[serial]["accounts"]}


def secrets(env, serial="11111111"):
    with open(env["state"]) as f:
        return json.load(f)[serial].get("secrets", {})


async def open_add(app, pilot):
    await pilot.press("2")
    await pilot.pause(0.3)
    await pilot.press("n")
    await pilot.pause(0.4)
    assert isinstance(app.screen, AddAccountDialog), type(app.screen).__name__


async def submit(app, pilot, wait=1.5):
    await pilot.click("#ok")
    await pilot.pause(wait)


def test_add_from_uri_and_by_hand(env, monkeypatch):
    async def run():
        app = make_app(env, "fresh", monkeypatch)
        async with app.run_test(size=(150, 50)) as pilot:
            await loaded(app, pilot)
            await open_add(app, pilot)
            dlg = app.screen
            dlg.query_one("#uri").value = URI
            await pilot.pause(0.2)
            assert dlg.query_one("#name").value == "me@example.com"
            assert dlg.query_one("#issuer").value == "Example"
            assert "Filled in" in str(dlg.query_one("#uri-status").render())
            await submit(app, pilot)
            assert "Example:me@example.com" in accounts(env)
            assert secrets(env)["Example:me@example.com"] == SECRET
            assert app.oath_selected == "Example:me@example.com"
            assert any(a.cred_id == "Example:me@example.com" for a in app.state.oath_accounts)

            # By hand: a bad secret keeps the dialog open; HOTP shows the counter field.
            await open_add(app, pilot)
            dlg = app.screen
            dlg.query_one("#issuer").value = "Bank"
            dlg.query_one("#name").value = "savings"
            dlg.query_one("#secret").value = "not base32!"
            await submit(app, pilot, 0.3)
            assert isinstance(app.screen, AddAccountDialog)
            assert "base32" in str(dlg.query_one("#form-error").render())
            dlg.query_one("#type").value = "HOTP"
            await pilot.pause(0.2)
            assert dlg.query_one("#counter").parent.display
            assert not dlg.query_one("#period").parent.display
            dlg.query_one("#secret").value = "jbsw y3dp ehpk 3pxp"
            dlg.query_one("#counter").value = "3"
            await submit(app, pilot)
            row = accounts(env)["Bank:savings"]
            assert row[1] == "HOTP" and secrets(env)["Bank:savings"] == SECRET

    asyncio.run(run())


def test_replace_needs_typed_name(env, monkeypatch):
    async def run():
        app = make_app(env, "fresh", monkeypatch)
        async with app.run_test(size=(150, 50)) as pilot:
            await loaded(app, pilot)
            await open_add(app, pilot)
            dlg = app.screen
            dlg.query_one("#issuer").value = "GitHub"
            dlg.query_one("#name").value = "alice@example.com"
            dlg.query_one("#secret").value = "MFRGGZDFMZTWQ2LK"
            await submit(app, pilot, 0.4)
            assert isinstance(app.screen, ConfirmDialog)
            ok = app.screen.query_one("#ok")
            assert ok.disabled
            app.screen.query_one("#confirm-typed").value = "GitHub:alice@example.com"
            await pilot.pause(0.1)
            assert not ok.disabled
            await submit(app, pilot)
            assert secrets(env)["GitHub:alice@example.com"] == "MFRGGZDFMZTWQ2LK"

    asyncio.run(run())


def test_rename_and_delete(env, monkeypatch):
    async def run():
        app = make_app(env, "fresh", monkeypatch)
        async with app.run_test(size=(150, 50)) as pilot:
            await loaded(app, pilot)
            await pilot.press("2")
            await pilot.pause(0.3)
            app.oath_selected = "Google:alice@example.net"
            app.start_action("oath_rename")
            await pilot.pause(0.3)
            assert isinstance(app.screen, RenameDialog)
            app.screen.query_one("#name").value = "alice2@example.org"
            await submit(app, pilot)
            assert "Google:alice2@example.org" in accounts(env)
            assert "Google:alice@example.net" not in accounts(env)
            assert app.oath_selected == "Google:alice2@example.org"

            # Rename to an existing id is refused in the dialog.
            app.start_action("oath_rename")
            await pilot.pause(0.3)
            app.screen.query_one("#issuer").value = "GitHub"
            app.screen.query_one("#name").value = "alice@example.com"
            await submit(app, pilot, 0.3)
            assert "already called" in str(app.screen.query_one("#form-error").render())
            await pilot.press("escape")
            await pilot.pause(0.2)

            # Delete with the delete key: typed confirm of the exact name.
            app.query_one("#oath-table").focus()
            await pilot.press("delete")
            await pilot.pause(0.3)
            assert isinstance(app.screen, ConfirmDialog)
            app.screen.query_one("#confirm-typed").value = "google:alice2@example.org"
            await pilot.pause(0.1)
            assert app.screen.query_one("#ok").disabled  # case matters
            app.screen.query_one("#confirm-typed").value = "Google:alice2@example.org"
            await pilot.pause(0.1)
            await submit(app, pilot)
            assert "Google:alice2@example.org" not in accounts(env)
            assert len(app.state.oath_accounts) == 6

    asyncio.run(run())


def test_locked_key_sends_password_after_secret(env, monkeypatch):
    async def run():
        app = make_app(env, "locked", monkeypatch)
        async with app.run_test(size=(150, 50)) as pilot:
            await loaded(app, pilot)
            add = next(i for i in app.menu_items("oath") if i.id == "oath_add")
            assert not add.enabled and "Unlock" in add.note
            await pilot.press("2")
            await pilot.press("u")
            await pilot.pause(0.3)
            await pilot.press(*"hunter2", "enter")
            await pilot.pause(1.2)
            await open_add(app, pilot)
            app.screen.query_one("#uri").value = URI
            await pilot.pause(0.2)
            await submit(app, pilot)
            assert "Example:me@example.com" in accounts(env)
            app.oath_selected = "Example:me@example.com"
            app.start_action("oath_delete")
            await pilot.pause(0.3)
            app.screen.query_one("#confirm-typed").value = "Example:me@example.com"
            await pilot.pause(0.1)
            await submit(app, pilot)
            assert "Example:me@example.com" not in accounts(env)

    asyncio.run(run())


def test_rename_needs_firmware_53(env, monkeypatch):
    async def run():
        app = make_app(env, "fresh", monkeypatch)
        async with app.run_test(size=(150, 50)) as pilot:
            await loaded(app, pilot)
            app.state.device.firmware = "5.2.7"
            item = next(i for i in app.menu_items("oath") if i.id == "oath_rename")
            assert not item.enabled and "5.3" in item.note

    asyncio.run(run())
