# SPDX-License-Identifier: GPL-3.0-or-later
"""Turning applications on and off over USB and NFC."""

import asyncio
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from helpers import loaded, make_app  # noqa: E402

import ykcore  # noqa: E402
from ykdialogs import AppsDialog, AppToggle  # noqa: E402

LOCK = "00112233445566778899aabbccddeeff"
ALL_ON = ("Device type: YubiKey 5 NFC\nFirmware version: 5.7.1\n\n"
          "Applications\tUSB\tNFC\n"
          + "".join(f"{a}\tEnabled\tEnabled\n" for a in ykcore.APP_CLI_NAMES))


def info(extra_note=""):
    return ykcore.parse_info(ALL_ON + (extra_note and f"{extra_note}\n"))


def plan(**off):
    """plan(USB=["OATH"], NFC=[...]): turn those off, keep the rest as they are."""
    return ykcore.plan_app_changes(info(), {t: {a: False for a in apps} for t, apps in
                                            off.items()})


# ---- planning ---------------------------------------------------------------------------


def test_no_change_is_empty():
    p = ykcore.plan_app_changes(info(), {"USB": {"OATH": True}})
    assert p.empty and not p.reboot


def test_one_ccid_app_off_no_restart():
    p = plan(USB=["OATH"])
    assert p.changes == ["Turn off OATH over USB"] and p.disable["USB"] == ["OATH"]
    assert not p.reboot and not p.warnings


def test_all_ccid_apps_off_restarts_and_warns():
    p = plan(USB=["OATH", "PIV", "OpenPGP", "YubiHSM Auth"])
    assert p.reboot
    assert any("smart card" in w and "gpg" in w for w in p.warnings)
    assert any("restarts" in w for w in p.warnings)


def test_fido():
    p = plan(USB=["FIDO2"])
    assert not p.reboot and any("U2F stays on" in w for w in p.warnings)
    p = plan(USB=["FIDO2", "FIDO U2F"])
    assert p.reboot and any("passkeys" in w for w in p.warnings)


def test_cannot_turn_everything_off_over_usb():
    p = plan(USB=list(ykcore.APP_CLI_NAMES))
    assert p.error


def test_all_nfc_off_warns():
    p = plan(NFC=list(ykcore.APP_CLI_NAMES))
    assert not p.error and not p.reboot and any("NFC" in w for w in p.warnings)


def test_unavailable_apps_are_ignored():
    i = ykcore.parse_info("Applications\tUSB\nOATH\tEnabled\nFIDO2\tNot available\n")
    p = ykcore.plan_app_changes(i, {"USB": {"FIDO2": True}})
    assert p.empty


def test_commands():
    a = ykcore.config_apps_action("USB", ["PIV"], ["OATH"], None)
    assert a.args == ["config", "usb", "--force", "--enable", "PIV", "--disable", "OATH"]
    assert a.lines == []
    b = ykcore.config_apps_action("NFC", [], ["OTP"], LOCK)
    assert "--force" not in b.args and b.lines == ["y", LOCK]  # lock code never on argv
    assert ykcore.validate_lock_code(LOCK) == ""
    assert ykcore.validate_lock_code("abc")
    assert ykcore.config_is_locked(info("Configured capabilities are protected by a lock code"))


# ---- in the dashboard ---------------------------------------------------------------------


def apps(env, serial="11111111"):
    with open(env["state"]) as f:
        return json.load(f)[serial]["apps"]


def box(app, transport, name):
    return next(b for b in app.screen.query(AppToggle) if b.name == f"{transport}|{name}")


def set_off(app, transport, name, value=False):
    b = box(app, transport, name)
    if b.value != value:
        b.action_flip()


async def open_dialog(app, pilot):
    app.start_action("config_apps")
    await pilot.pause(0.4)
    assert isinstance(app.screen, AppsDialog), type(app.screen).__name__


def test_turn_one_app_off_and_on(env, monkeypatch):
    async def run():
        app = make_app(env, "fresh", monkeypatch)
        async with app.run_test(size=(150, 50)) as pilot:
            await loaded(app, pilot)
            await open_dialog(app, pilot)
            ok = app.screen.query_one("#ok")
            assert ok.disabled  # nothing changed yet
            set_off(app, "USB", "OATH", False)
            await pilot.pause(0.2)
            assert not ok.disabled and "1 change" in str(app.screen.query_one("#plan").render())
            await pilot.click("#ok")
            await pilot.pause(0.5)
            await loaded(app, pilot)
            await pilot.pause(1.0)
            assert apps(env)["USB"]["OATH"] is False
            assert "turned off over USB" in app.state.sections["oath"].error
            await open_dialog(app, pilot)
            set_off(app, "USB", "OATH", True)
            await pilot.pause(0.2)
            await pilot.click("#ok")
            await pilot.pause(1.5)
            assert apps(env)["USB"]["OATH"] is True

    asyncio.run(run())


def test_ccid_off_restarts_and_reloads(env, monkeypatch):
    async def run():
        app = make_app(env, "fresh", monkeypatch)
        async with app.run_test(size=(150, 50)) as pilot:
            await loaded(app, pilot)
            await open_dialog(app, pilot)
            for name in ("OATH", "PIV", "OpenPGP", "YubiHSM Auth"):
                set_off(app, "USB", name)
            await pilot.pause(0.2)
            plan_text = str(app.screen.query_one("#plan").render())
            assert "4 change(s)" in plan_text and "restarts" in plan_text
            await pilot.click("#ok")
            await pilot.pause(0.3)
            assert app.expect_reboot_until > 0  # hotplug ignores the restart
            for _ in range(80):
                await pilot.pause(0.1)
                if app.expect_reboot_until == 0.0:
                    break
            await loaded(app, pilot)
            await pilot.pause(1.0)
            assert app.state is not None and app.state.device.serial == "11111111"
            assert app.state.info.fields["Enabled USB interfaces"] == "OTP, FIDO"
            assert all(v is False for k, v in apps(env)["USB"].items()
                       if k in ("OATH", "PIV", "OpenPGP", "YubiHSM Auth"))

    asyncio.run(run())


def test_cannot_apply_everything_off(env, monkeypatch):
    async def run():
        app = make_app(env, "fresh", monkeypatch)
        async with app.run_test(size=(150, 50)) as pilot:
            await loaded(app, pilot)
            await open_dialog(app, pilot)
            for b in app.screen.query(AppToggle):
                if b.name.startswith("USB|") and b.value:
                    b.action_flip()
            await pilot.pause(0.2)
            assert app.screen.query_one("#ok").disabled
            assert "has to stay on" in str(app.screen.query_one("#plan").render())

    asyncio.run(run())


def test_locked_configuration(env, monkeypatch):
    async def run():
        app = make_app(env, "configlocked", monkeypatch)
        async with app.run_test(size=(150, 50)) as pilot:
            await loaded(app, pilot)
            item = next(i for i in app.menu_items(None) if i.id == "config_apps")
            assert "lock code" in item.note
            await open_dialog(app, pilot)
            set_off(app, "NFC", "OATH", False)
            await pilot.pause(0.2)
            app.screen.query_one("#lock").value = "12"
            await pilot.click("#ok")
            await pilot.pause(0.2)
            assert "32 hexadecimal" in str(app.screen.query_one("#form-error").render())
            app.screen.query_one("#lock").value = "ff" * 16  # well formed, wrong
            await pilot.click("#ok")
            await pilot.pause(1.5)
            assert not os.path.exists(env["state"])  # nothing was written to the key
            assert any("not changed" in (n.title or "") for n in app._notifications)
            await open_dialog(app, pilot)
            set_off(app, "NFC", "OATH", False)
            await pilot.pause(0.2)
            app.screen.query_one("#lock").value = LOCK
            await pilot.click("#ok")
            await pilot.pause(1.5)
            assert apps(env)["NFC"]["OATH"] is False
        log = open(env["log"]).read()
        assert "config nfc" in log and "--force" not in log.split("config nfc", 1)[1]

    asyncio.run(run())
