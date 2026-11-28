# SPDX-License-Identifier: GPL-3.0-or-later
"""Headless TUI tests: drive the dashboard against tests/fake_ykman.py.

Nothing here touches a real key, the real clipboard, or the user's settings:
ykman is a fake, wl-copy is a stub that writes to a temp file, and
XDG_CONFIG_HOME points at a temp directory.
"""

import asyncio
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from helpers import clear_of_boundary, loaded, make_app  # noqa: E402
from textual.widgets import Input  # noqa: E402

import yktui  # noqa: E402


def calls(app, needle):
    return sum(1 for h in app.yk.history if needle in " ".join(h.args))


def acct(app, issuer):
    return next(a for a in app.state.oath_accounts if a.issuer == issuer)


def test_full_key(env, monkeypatch):
    async def run():
        app = make_app(env, "full", monkeypatch)
        async with app.run_test(size=(150, 46)) as pilot:
            await loaded(app, pilot)
            await pilot.press("2")
            await pilot.pause(0.3)
            assert app.query_one("#tabs").active == "oath"

            # Typing in the filter must not trigger app keys such as q.
            await pilot.press("slash", "q")
            await pilot.pause(0.2)
            assert app.is_running and app.query_one("#oath-filter", Input).value == "q"
            await pilot.press("backspace", "g", "o", "o")
            await pilot.pause(0.3)
            assert [a.issuer for a in app.visible_accounts()] == ["Google"]
            await pilot.press("escape")
            await pilot.pause(0.3)
            assert app.oath_filter == "" and len(app.visible_accounts()) == 7

            await clear_of_boundary(pilot)
            ids = [a.cred_id for a in app.visible_accounts()]
            table = app.query_one("#oath-table")
            table.focus()
            table.move_cursor(row=ids.index("GitHub:alice@example.com"))
            await pilot.pause(0.2)
            await pilot.press("enter")
            await pilot.pause(0.5)
            assert env["clip"].read_text() == acct(app, "GitHub").code

            table.move_cursor(row=ids.index("Bank:checking"))
            await pilot.pause(0.2)
            await pilot.press("c")
            await pilot.pause(1.5)
            bank = acct(app, "Bank")
            assert calls(app, "code -s -- Bank:checking") == 1 and bank.has_code
            assert env["clip"].read_text() == bank.code

            table.move_cursor(row=ids.index("VPN:alice"))
            await pilot.pause(0.2)
            await pilot.press("enter")
            await pilot.pause(1.0)
            vpn = acct(app, "VPN")
            assert vpn.has_code and calls(app, "code -s -- VPN:alice") == 1

            # Expired codes: exactly one refresh, on-demand codes survive it.
            before = calls(app, "oath accounts code") - calls(app, "code -s")
            for a in app.state.oath_accounts:
                if a.has_code and not a.is_hotp and a.issuer != "Bank":
                    a.valid_to = time.time() - 1
            for _ in range(4):
                app.tick()
                await pilot.pause(0.05)
            await pilot.pause(1.5)
            after = calls(app, "oath accounts code") - calls(app, "code -s")
            assert after - before == 1
            assert all(a.remaining() > 0 for a in app.state.oath_accounts
                       if a.has_code and not a.is_hotp)
            assert bank.has_code and vpn.has_code

            # Switching tabs from a focused table must stick (focus bug guard).
            await pilot.press("3")
            await pilot.pause(0.3)
            assert app.query_one("#tabs").active == "fido"
            await pilot.press("p")
            await pilot.pause(0.3)
            assert type(app.screen).__name__ == "SecretPrompt"
            await pilot.press("0", "0", "0", "0", "enter")
            await pilot.pause(1.0)
            assert "Wrong PIN" in app.state.passkeys_error
            await pilot.press("p")
            await pilot.pause(0.3)
            await pilot.press(*"123456", "enter")
            await pilot.pause(1.0)
            assert len(app.state.passkeys or []) == 3
            assert any(p.display_name == "Example, Alice" for p in app.state.passkeys)

            await pilot.press("l")
            await pilot.pause(0.3)
            assert type(app.screen).__name__ == "LogScreen"
            await pilot.press("escape", "question_mark")
            await pilot.pause(0.3)
            assert type(app.screen).__name__ == "InfoScreen"
            await pilot.press("escape")
            await pilot.pause(0.2)

            app.theme = "nord"
            await pilot.pause(0.3)
            saved = json.loads((env["cfg"] / "keydash" / "settings.json").read_text())
            assert saved["theme"] == "nord"

            await pilot.press("q")
            await pilot.pause(0.2)
            assert not app.is_running

    asyncio.run(run())


def test_locked_oath(env, monkeypatch):
    async def run():
        app = make_app(env, "locked", monkeypatch)
        async with app.run_test(size=(150, 46)) as pilot:
            await loaded(app, pilot)
            assert app.state.oath_locked and not app.state.oath_accounts
            await pilot.press("u")
            await pilot.pause(0.3)
            await pilot.press(*"wrong", "enter")
            await pilot.pause(1.0)
            assert app.state.oath_locked and app.state.oath_password is None
            await pilot.press("u")
            await pilot.pause(0.3)
            await pilot.press(*"hunter2", "enter")
            await pilot.pause(1.2)
            assert not app.state.oath_locked and len(app.state.oath_accounts) == 7

    asyncio.run(run())


def test_two_keys(env, monkeypatch):
    async def run():
        app = make_app(env, "two", monkeypatch, device="22222222")
        async with app.run_test(size=(150, 46)) as pilot:
            await loaded(app, pilot)
            assert app.state.device.serial == "22222222"
            assert "turned off" in app.state.sections["hsm"].error
            app.query_one("#devices").focus()
            await pilot.press("up", "enter")
            await pilot.pause(0.3)
            await loaded(app, pilot)
            assert app.state.device.serial == "11111111"

    asyncio.run(run())


def test_no_key(env, monkeypatch):
    async def run():
        app = make_app(env, "none", monkeypatch)
        async with app.run_test(size=(150, 46)) as pilot:
            await pilot.pause(1.5)
            assert app.query_one("#main").current == "nokey" and app.state is None
            await pilot.press("2", "r", "c", "p")
            await pilot.pause(0.5)
            assert app.is_running

    asyncio.run(run())


def test_no_pcscd(env, monkeypatch):
    async def run():
        app = make_app(env, "nopcsc", monkeypatch)
        async with app.run_test(size=(150, 46)) as pilot:
            await loaded(app, pilot)
            err = app.state.sections["piv"].error
            assert "Failed to connect" in err
            assert "pcscd" in yktui.ykcore.hint_for(err)
            assert app.state.sections["fido"].tree is not None  # FIDO does not need pcscd

    asyncio.run(run())
