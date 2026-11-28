# SPDX-License-Identifier: GPL-3.0-or-later
"""Per-application resets, each behind a typed confirm of the key's serial."""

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
from ykdialogs import ConfirmDialog  # noqa: E402


def key_state(env, serial="11111111"):
    with open(env["state"]) as f:
        return json.load(f)[serial]


def test_actions():
    assert ykcore.reset_action("piv").args == ["piv", "reset", "--force"]
    assert ykcore.reset_action("hsm").args == ["hsmauth", "reset", "--force"]
    fido = ykcore.reset_action("fido")
    assert fido.args == ["fido", "reset"] and fido.lines == ["y"]  # no --force: see docstring
    assert set(ykcore.RESETS) == {"oath", "fido", "piv", "openpgp", "hsm"}


async def reset(app, pilot, tab, wait=2.0):
    app.start_action(f"reset_{tab}")
    await pilot.pause(0.3)
    dlg = app.screen
    assert isinstance(dlg, ConfirmDialog)
    dlg.query_one("#confirm-typed").value = "11111112"
    await pilot.pause(0.1)
    assert dlg.query_one("#ok").disabled  # wrong serial
    dlg.query_one("#confirm-typed").value = "11111111"
    await pilot.pause(0.1)
    await pilot.click("#ok")
    await pilot.pause(wait)
    await loaded(app, pilot)


def test_resets_other_than_fido(env, monkeypatch):
    async def run():
        app = make_app(env, "full", monkeypatch)
        async with app.run_test(size=(150, 50)) as pilot:
            await loaded(app, pilot)
            buttons = {b.name: b for b in app.query(".action-btn").results(Button)}
            for t in ("oath", "fido", "piv", "openpgp", "hsm"):
                assert str(buttons[f"reset_{t}"].label) == ykcore.RESETS[t].title
                assert buttons[f"reset_{t}"].variant == "error"

            await reset(app, pilot, "oath")
            assert key_state(env)["accounts"] == [] and app.state.oath_accounts == []

            await reset(app, pilot, "piv")
            st = key_state(env)
            assert st["piv_pin"] == "123456" and not st["mgmt_protected"] and not st["piv_slots"]
            piv = app.state.sections["piv"].tree
            assert piv.has_note("default PIN") and not ykcore.piv_slots(piv)

            await reset(app, pilot, "openpgp")
            assert key_state(env)["pgp_reset"] is True

            await reset(app, pilot, "hsm")
            assert key_state(env)["hsm_creds"] == [] and app.state.hsm_creds == []
        log = open(env["log"]).read()
        assert "oath reset --force" in log and "hsmauth reset --force" in log

    asyncio.run(run())


def test_oath_reset_clears_the_password(env, monkeypatch):
    async def run():
        app = make_app(env, "locked", monkeypatch)
        async with app.run_test(size=(150, 50)) as pilot:
            await loaded(app, pilot)
            await reset(app, pilot, "oath")
            assert key_state(env)["oath_password"] == ""
            assert app.state.oath_password is None and not app.state.oath_locked

    asyncio.run(run())


def test_fido_reset_waits_for_replug(env, monkeypatch):
    async def run():
        app = make_app(env, "full", monkeypatch)
        async with app.run_test(size=(150, 50)) as pilot:
            await loaded(app, pilot)
            app.start_action("reset_fido")
            await pilot.pause(0.3)
            body = str(app.screen.query_one("#dialog-detail").render())
            assert "unplug this key, plug it back in" in body
            app.screen.query_one("#confirm-typed").value = "11111111"
            await pilot.pause(0.1)
            await pilot.click("#ok")
            for _ in range(30):  # the reset worker starts on its own thread
                await pilot.pause(0.1)
                if app.expect_reboot_until > 0:
                    break
            assert app.expect_reboot_until > 0  # the planned unplug is not a removal
            assert any("Unplug the key" in n.message for n in app._notifications)
            for _ in range(60):
                await pilot.pause(0.1)
                if app.expect_reboot_until == 0.0:
                    break
            await loaded(app, pilot)
            st = key_state(env)
            assert st["fido_pin"] == "" and st["passkeys"] == []
            assert not ykcore.fido_pin_set(app.state.sections["fido"].tree)
        log = open(env["log"]).read()
        assert "fido reset" in log and "fido reset --force" not in log

    asyncio.run(run())


def test_reset_needs_a_serial(env, monkeypatch):
    async def run():
        app = make_app(env, "full", monkeypatch)
        async with app.run_test(size=(150, 50)) as pilot:
            await loaded(app, pilot)
            app.state.device = ykcore.Device("Mystery", "5.7.1", "FIDO", None, "raw")
            items = {i.id: i for i in app.menu_items(None)}
            assert not items["reset_piv"].enabled and "no serial" in items["reset_piv"].note

    asyncio.run(run())
