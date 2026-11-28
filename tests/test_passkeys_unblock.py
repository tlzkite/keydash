# SPDX-License-Identifier: GPL-3.0-or-later
"""Deleting FIDO2 passkeys, and resetting a PIV PIN with the PUK.

Run against tests/fake_ykman.py, which keeps passkeys and PINs in a state file.
"""

import asyncio
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from helpers import loaded, make_app  # noqa: E402
from textual.widgets import Button  # noqa: E402

import ykcore  # noqa: E402
from ykdialogs import ConfirmDialog, SecretFormDialog  # noqa: E402


def key_state(env, serial="11111111"):
    with open(env["state"]) as f:
        return json.load(f)[serial]


def button(app, name):
    return next(b for b in app.query(".action-btn").results(Button) if b.name == name)


async def fill(app, pilot, values, wait=1.2):
    assert isinstance(app.screen, SecretFormDialog), type(app.screen).__name__
    for k, v in values.items():
        app.screen.query_one(f"#f-{k}").value = v
    await pilot.click("#ok")
    await pilot.pause(wait)


# ---- builders ------------------------------------------------------------------------


def test_builders():
    a = ykcore.piv_unblock_action("12345678", "246813")
    assert a.args == ["piv", "access", "unblock-pin"] and a.lines == ["12345678", "246813"]
    d = ykcore.fido_delete_action("A1B2", "4321")
    assert d.args[-2:] == ["--", "a1b2"] and "--force" in d.args and d.lines == ["4321"]


def test_blocked_pin_finding_offers_unblock():
    piv = ykcore.parse_tree("PIN tries remaining: 0/3\nPUK tries remaining: 3/3\n")
    f = next(f for f in ykcore.security_findings(None, None, piv, None) if "PIN is" in f.text)
    assert f.level == "bad" and f.fix == "piv_unblock"
    both = ykcore.parse_tree("PIN tries remaining: 0/3\nPUK tries remaining: 0/3\n")
    assert not [f.fix for f in ykcore.security_findings(None, None, both, None) if f.fix]


# ---- delete a passkey ---------------------------------------------------------------------


def test_delete_passkey(env, monkeypatch):
    async def run():
        app = make_app(env, "full", monkeypatch)
        async with app.run_test(size=(150, 50)) as pilot:
            await loaded(app, pilot)
            await pilot.press("3")
            await pilot.pause(0.3)
            delete = button(app, "fido_delete")
            assert not delete.display  # not listed yet
            item = next(i for i in app.menu_items("fido") if i.id == "fido_delete")
            assert not item.enabled and "Show passkeys" in item.note

            await pilot.press("p")
            await pilot.pause(0.3)
            await pilot.press(*"123456", "enter")  # the passkey list's own PIN prompt
            await pilot.pause(1.2)
            assert len(app.state.passkeys) == 3
            assert delete.display and str(delete.label) == "Delete selected passkey"

            table = app.query_one("#fido-table")
            table.focus()
            ids = [p.cred_id for p in sorted(app.state.passkeys, key=lambda p: p.rp_id)]
            table.move_cursor(row=ids.index("ffeeddccbbaa99887766554433221100"))
            await pilot.pause(0.2)
            assert app.selected_passkey().rp_id == "google.com"

            await pilot.click(delete)
            await pilot.pause(0.3)
            assert isinstance(app.screen, ConfirmDialog)
            app.screen.query_one("#confirm-typed").value = "github.com"  # wrong site
            await pilot.pause(0.1)
            assert app.screen.query_one("#ok").disabled
            app.screen.query_one("#confirm-typed").value = "google.com"
            await pilot.pause(0.1)
            await pilot.click("#ok")
            await pilot.pause(0.3)
            # Wrong PIN first: nothing deleted, attempt used, list kept.
            await fill(app, pilot, {"pin": "0000"})
            assert len(key_state(env)["passkeys"]) == 3
            assert key_state(env)["fido_retries"] == 7
            assert len(app.state.passkeys) == 3

            await pilot.click(delete)
            await pilot.pause(0.3)
            app.screen.query_one("#confirm-typed").value = "google.com"
            await pilot.pause(0.1)
            await pilot.click("#ok")
            await pilot.pause(0.3)
            await fill(app, pilot, {"pin": "123456"})
            assert [p[1] for p in key_state(env)["passkeys"]] == ["github.com",
                                                                  "login.microsoft.com"]
            assert {p.rp_id for p in app.state.passkeys} == {"github.com",
                                                             "login.microsoft.com"}
            assert app.selected_passkey() is not None  # selection moved to a remaining one

    asyncio.run(run())


# ---- reset the PIV PIN with the PUK --------------------------------------------------------


def test_unblock_blocked_pin(env, monkeypatch):
    async def run():
        app = make_app(env, "blocked", monkeypatch)
        async with app.run_test(size=(150, 50)) as pilot:
            await loaded(app, pilot)
            items = {i.id: i for i in app.menu_items("piv")}
            assert not items["piv_pin"].enabled and "Reset it with the PUK" in items["piv_pin"].note
            assert items["piv_unblock"].enabled and items["piv_unblock"].recommended
            await pilot.press("4")
            await pilot.pause(0.3)
            unblock = button(app, "piv_unblock")
            assert str(unblock.label) == "Reset PIV PIN with PUK" and unblock.variant == "warning"

            await pilot.click(unblock)
            await pilot.pause(0.3)
            # The fake key still uses the default PUK, so it is filled in.
            assert app.screen.query_one("#f-puk").value == ykcore.PIV_DEFAULT_PUK
            await fill(app, pilot, {"puk": "11111111", "new": "246813",
                                    "new-repeat": "246813"})
            assert key_state(env)["piv_puk_tries"] == 2 and key_state(env)["piv_pin_tries"] == 0

            await pilot.click(unblock)
            await pilot.pause(0.3)
            await fill(app, pilot, {"puk": "12345678", "new": "123456",
                                    "new-repeat": "123456"}, wait=0.3)
            assert "other than the default" in str(app.screen.query_one("#form-error").render())
            await fill(app, pilot, {"puk": "12345678", "new": "246813",
                                    "new-repeat": "246813"})
            st = key_state(env)
            assert st["piv_pin"] == "246813" and st["piv_pin_tries"] == 3
            assert not any(f.text == "PIV PIN is blocked." for f in app.current_findings())
            assert {i.id: i for i in app.menu_items("piv")}["piv_pin"].enabled

    asyncio.run(run())


def test_both_blocked(env, monkeypatch):
    async def run():
        app = make_app(env, "allblocked", monkeypatch)
        async with app.run_test(size=(150, 50)) as pilot:
            await loaded(app, pilot)
            items = {i.id: i for i in app.menu_items("piv")}
            assert not items["piv_unblock"].enabled
            assert "Only a PIV reset" in items["piv_unblock"].note

    asyncio.run(run())
