# SPDX-License-Identifier: GPL-3.0-or-later
"""End-to-end tests for write actions, against tests/fake_ykman.py (never a real key).

The fake keeps each key's PINs in a JSON state file, so these tests check what
actually changed, not just which command ran.
"""

import asyncio
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from helpers import loaded, make_app  # noqa: E402

import ykcore  # noqa: E402
from ykdialogs import ActionMenu, ConfirmDialog, SecretFormDialog  # noqa: E402
from ykoverview import AdvisoryItem  # noqa: E402


def key_state(env, serial="11111111"):
    with open(env["state"]) as f:
        return json.load(f)[serial]


async def fill(pilot, app, values, submit=True):
    """Fill a SecretFormDialog: values maps field id (and id-repeat) to text."""
    assert isinstance(app.screen, SecretFormDialog), type(app.screen).__name__
    for fid, text in values.items():
        app.screen.query_one(f"#f-{fid}").value = text
    if submit:
        await pilot.click("#ok")
        await pilot.pause(1.2)


def plain(visual) -> str:
    """Text of a widget's rendered content, whether it is markup or a Rich renderable."""
    from rich.console import Console

    renderable = getattr(visual, "_renderable", visual)
    console = Console(width=200, record=True, file=open(os.devnull, "w"))  # noqa: SIM115
    console.print(renderable)
    return console.export_text()


def form_error(app):
    return str(app.screen.query_one("#form-error").render())


def test_fix_all_checkup_items_on_a_fresh_key(env, monkeypatch):
    async def run():
        app = make_app(env, "fresh", monkeypatch)
        async with app.run_test(size=(150, 50)) as pilot:
            await loaded(app, pilot)
            fixes = {f.fix for f in app.current_findings() if f.fix}
            assert fixes == {"fido_pin", "piv_pin", "piv_puk", "piv_mgmt", "oath_password"}
            assert app.query_one("#ov-fix").has_class("-shown")

            # The menu on Overview lists every action, recommended ones first.
            await pilot.press("a")
            await pilot.pause(0.3)
            assert isinstance(app.screen, ActionMenu)
            items = app.screen.items
            # Four warnings are recommended; the OATH password is only a note.
            assert [i.id for i in items if i.recommended] == [
                "fido_pin", "piv_pin", "piv_puk", "piv_mgmt"]
            assert any(i.id == "oath_password" and not i.recommended for i in items)
            await pilot.press("escape")
            await pilot.pause(0.2)

            # FIDO2 PIN: no current PIN asked; mismatched repeat is caught in the dialog.
            app.start_action("fido_pin")
            await pilot.pause(0.3)
            assert not app.screen.query("#f-current")
            await fill(pilot, app, {"new": "4321", "new-repeat": "4322"})
            assert isinstance(app.screen, SecretFormDialog) and "do not match" in form_error(app)
            await fill(pilot, app, {"new": "12", "new-repeat": "12"})
            assert "at least 4" in form_error(app)
            await fill(pilot, app, {"new": "4321", "new-repeat": "4321"})
            assert not isinstance(app.screen, SecretFormDialog)
            assert key_state(env)["fido_pin"] == "4321"
            assert ykcore.fido_pin_set(app.state.sections["fido"].tree)

            # PIV PIN: default is prefilled; the default is refused as a new PIN.
            app.start_action("piv_pin")
            await pilot.pause(0.3)
            assert app.screen.query_one("#f-current").value == ykcore.PIV_DEFAULT_PIN
            await fill(pilot, app, {"new": "123456", "new-repeat": "123456"})
            assert "other than the default" in form_error(app)
            await fill(pilot, app, {"new": "246813", "new-repeat": "246813"})
            assert key_state(env)["piv_pin"] == "246813"

            # PIV PUK.
            app.start_action("piv_puk")
            await pilot.pause(0.3)
            assert app.screen.query_one("#f-current").value == ykcore.PIV_DEFAULT_PUK
            await fill(pilot, app, {"new": "13572468", "new-repeat": "13572468"})
            assert key_state(env)["piv_puk"] == "13572468"

            # Management key: default key, so only the PIN is asked for.
            app.start_action("piv_mgmt")
            await pilot.pause(0.3)
            assert not app.screen.query("#f-key")
            await fill(pilot, app, {"pin": "246813"})
            assert key_state(env)["mgmt_protected"] is True
            piv = app.state.sections["piv"].tree
            assert piv.has_note("protected by PIN") and not piv.has_note("default")
            mgmt = next(i for i in app.menu_items("piv") if i.id == "piv_mgmt")
            assert not mgmt.enabled

            # OATH password: afterward codes still load, using the new password.
            app.start_action("oath_password")
            await pilot.pause(0.3)
            assert not app.screen.query("#f-current")
            await fill(pilot, app, {"new": "newpass1", "new-repeat": "newpass1"})
            await pilot.pause(1.0)
            assert key_state(env)["oath_password"] == "newpass1"
            assert app.state.oath_password == "newpass1"
            assert not app.state.oath_locked and len(app.state.oath_accounts) == 7

            # Everything the checkup could fix is fixed.
            assert not {f.fix for f in app.current_findings() if f.fix}
            assert not app.query_one("#ov-fix").has_class("-shown")

    asyncio.run(run())


def test_wrong_current_pin_reports_and_rereads(env, monkeypatch):
    async def run():
        app = make_app(env, "full", monkeypatch)
        async with app.run_test(size=(150, 50)) as pilot:
            await loaded(app, pilot)
            app.start_action("fido_pin")
            await pilot.pause(0.3)
            assert app.screen.query("#f-current")
            await fill(pilot, app, {"current": "999999", "new": "4321", "new-repeat": "4321"})
            assert key_state(env)["fido_pin"] == "123456"  # unchanged
            assert ykcore.fido_pin_retries(app.state.sections["fido"].tree) == 7
            assert any("Wrong PIN" in n.message for n in app._notifications)

            # PIV PIN on "full" is not the default, so nothing is prefilled.
            app.start_action("piv_pin")
            await pilot.pause(0.3)
            assert app.screen.query_one("#f-current").value == ""
            await pilot.press("escape")
            await pilot.pause(0.2)
            assert key_state(env)["piv_pin"] == "654321"

    asyncio.run(run())


def test_change_oath_password_on_locked_key(env, monkeypatch):
    async def run():
        app = make_app(env, "locked", monkeypatch)
        async with app.run_test(size=(150, 50)) as pilot:
            await loaded(app, pilot)
            item = next(i for i in app.menu_items("oath") if i.id == "oath_password")
            assert not item.enabled and "Unlock" in item.note
            await pilot.press("u")
            await pilot.pause(0.3)
            await pilot.press(*"hunter2", "enter")
            await pilot.pause(1.2)
            app.start_action("oath_password")
            await pilot.pause(0.3)
            assert app.screen.query_one("#f-current").value == "hunter2"  # from the unlock
            await fill(pilot, app, {"new": "newpass1", "new-repeat": "newpass1"})
            await pilot.pause(1.0)
            assert key_state(env)["oath_password"] == "newpass1"
            assert len(app.state.oath_accounts) == 7

    asyncio.run(run())


def test_three_keys_target_and_advisories(env, monkeypatch):
    async def run():
        app = make_app(env, "three", monkeypatch, device="22222222")
        async with app.run_test(size=(150, 50)) as pilot:
            await loaded(app, pilot)
            # Each dialog names the key it changes.
            app.start_action("fido_pin")
            await pilot.pause(0.3)
            target = str(app.screen.query_one("#dialog-target").render())
            assert "YubiKey 5C Nano" in target and "22222222" in target
            await fill(pilot, app, {"new": "4321", "new-repeat": "4321"})
            # Only the selected key changed.
            assert key_state(env, "22222222")["fido_pin"] == "4321"
            assert key_state(env, "11111111")["fido_pin"] == ""

            # Advisories for the 5.4.3 key.
            hits = {a.id for a in app.device_advisories()}
            assert hits == {"YSA-2024-02", "YSA-2024-03", "YSA-2025-02"}
            items = list(app.query(AdvisoryItem))
            assert [i.advisory.id for i in items] == ["YSA-2025-02", "YSA-2024-03",
                                                       "YSA-2024-02"]
            assert "CVE-2024-45678" in plain(items[1].render())

            # The FIDO-only Security Key: no PIV or OATH actions, no advisories.
            app.query_one("#devices").focus()
            await pilot.press("down", "enter")
            await pilot.pause(0.3)
            await loaded(app, pilot)
            assert app.state.device.serial == "33333333"
            items = {i.id: i for i in app.menu_items(None)}
            assert "fido_pin" in items
            assert not [i for i in items if i.startswith(("piv_", "oath_", "reset_oath"))]
            # Three keys are plugged in, so a FIDO2 reset is refused.
            assert not items["reset_fido"].enabled
            assert "only YubiKey" in items["reset_fido"].note
            assert "not available on this key" in app.state.sections["piv"].error
            assert app.device_advisories() == []

            # A key without a visible serial cannot be targeted while others are present.
            app.state.device = ykcore.Device("Mystery Key", "5.7.1", "FIDO", None, "raw")
            app.devices.append(app.state.device)
            assert "Unplug the others" in app.write_problem()

    asyncio.run(run())


def test_typed_confirm_dialog(env, monkeypatch):
    async def run():
        app = make_app(env, "none", monkeypatch)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause(0.5)
            result = []
            app.push_screen(ConfirmDialog("Reset OATH", "Key X, serial 12345678",
                                          "Erases every account.", "Reset",
                                          typed="12345678", danger=True), result.append)
            await pilot.pause(0.3)
            ok = app.screen.query_one("#ok")
            assert ok.disabled
            await pilot.press(*"1234567")
            await pilot.pause(0.1)
            assert ok.disabled
            await pilot.press("enter")  # wrong text: Enter does nothing
            await pilot.pause(0.1)
            assert isinstance(app.screen, ConfirmDialog)
            await pilot.press("8")
            await pilot.pause(0.1)
            assert not ok.disabled
            await pilot.press("enter")
            await pilot.pause(0.2)
            assert result == [True]
            app.push_screen(ConfirmDialog("Reset", "k", "b", "Go", typed="x"), result.append)
            await pilot.pause(0.2)
            await pilot.press("escape")
            await pilot.pause(0.2)
            assert result == [True, False]

    asyncio.run(run())


def test_checkup_labels_and_collapsible_advisories(env, monkeypatch):
    async def run():
        app = make_app(env, "fresh", monkeypatch)
        async with app.run_test(size=(150, 60)) as pilot:
            await loaded(app, pilot)
            check = plain(app.query_one("#ov-checkup").render())
            # The firmware line carries Yubico's label (Low), not one of ours.
            first = next(line for line in check.splitlines() if "Firmware" in line)
            assert first.lstrip().startswith("Low") and "INFO" not in first
            # fake key: expired 9C cert (problem); firmware, FIDO2 PIN, PIV PIN, PUK,
            # management key, expiring 9A cert (warnings); OATH password (note)
            assert app.query_one("#ov-checkup").border_subtitle == "1 problem, 6 warnings, 1 note"
            fix = app.query_one("#ov-fix")
            assert "Fix 4 of these" in str(fix.label)

            (item,) = app.query(AdvisoryItem)
            collapsed = plain(item.render()).rstrip().splitlines()
            assert len(collapsed) == 2 and "Low" in collapsed[0]
            assert "When it matters" not in "\n".join(collapsed)
            item.focus()
            await pilot.press("enter")
            await pilot.pause(0.2)
            assert item.expanded and "When it matters" in plain(item.render())
            assert "YSA-2025-02" in app.adv_open
            # Reloading keeps it open; enter again collapses it.
            app.render_overview()
            await pilot.pause(0.1)
            (item,) = app.query(AdvisoryItem)
            assert item.expanded
            item.focus()
            await pilot.press("space")
            await pilot.pause(0.2)
            assert not item.expanded and "YSA-2025-02" not in app.adv_open
            await pilot.click(AdvisoryItem)
            await pilot.pause(0.2)
            assert app.query_one(AdvisoryItem).expanded

    asyncio.run(run())


def test_tab_buttons_name_their_action(env, monkeypatch):
    from textual.widgets import Button

    def buttons(app, tab):
        return {b.name: b for b in app.query(f"#{tab} .action-btn").results(Button)}

    async def run():
        app = make_app(env, "fresh", monkeypatch)
        async with app.run_test(size=(150, 50)) as pilot:
            await loaded(app, pilot)
            await pilot.press("3")
            await pilot.pause(0.4)
            fido = buttons(app, "fido")["fido_pin"]
            assert str(fido.label) == "Set FIDO2 PIN" and fido.variant == "warning"
            assert not app.query_one("#fido-load").display  # no PIN, no passkeys button
            assert app.query_one("#fido-hint").display
            await pilot.click(fido)
            await pilot.pause(0.3)
            await fill(pilot, app, {"new": "4321", "new-repeat": "4321"})
            await pilot.pause(0.5)
            assert str(fido.label) == "Change FIDO2 PIN" and fido.variant == "default"
            assert app.query_one("#fido-load").display
            assert not app.query_one("#fido-hint").display

            await pilot.press("4")
            await pilot.pause(0.4)
            piv = buttons(app, "piv")
            assert [str(piv[n].label) for n in ("piv_pin", "piv_puk", "piv_mgmt")] == [
                "Change PIV PIN", "Change PIV PUK", "Protect PIV management key"]
            await pilot.click(piv["piv_mgmt"])
            await pilot.pause(0.3)
            await fill(pilot, app, {"pin": "123456"})
            await pilot.pause(0.5)
            assert not piv["piv_mgmt"].display  # done: protected now

            await pilot.press("2")
            await pilot.pause(0.4)
            assert str(buttons(app, "oath")["oath_password"].label) == "Set OATH password"

    asyncio.run(run())
