# SPDX-License-Identifier: GPL-3.0-or-later
"""Edge cases: wrong-key writes, overlapping writes,
markup in names, USB-only keys, OATH timing and input limits."""

import asyncio
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from helpers import loaded, make_app  # noqa: E402
from textual.widgets import Input  # noqa: E402
from textual.widgets._footer import FooterKey  # noqa: E402

import ykcore  # noqa: E402
from ykdialogs import ConfirmDialog  # noqa: E402

ROOT = os.path.dirname(HERE)


def calls(app, text):
    return sum(text in " ".join(h.args) for h in app.yk.history)


async def wait_until(pilot, cond, secs=6.0):
    for _ in range(int(secs * 10)):
        if cond():
            return True
        await pilot.pause(0.1)
    return False


# ---- parsing and limits --------------------------------------------------------------------

USB_ONLY_INFO = (
    "Device type: YubiKey 5C Nano\nSerial number: 22222222\nFirmware version: 5.4.3\n"
    "Form factor: Nano (USB-C)\nEnabled USB interfaces: OTP, FIDO, CCID\n\n"
    "Applications\n"
    "Yubico OTP  \tEnabled      \n"
    "FIDO U2F    \tEnabled      \n"
    "FIDO2       \tEnabled      \n"
    "OATH        \tDisabled     \n"
    "PIV         \tEnabled      \n"
    "OpenPGP     \tEnabled      \n"
    "YubiHSM Auth\tNot available\n"
)


def test_usb_only_app_table():
    """ykman prints a bare "Applications" header for a key without NFC."""
    info = ykcore.parse_info(USB_ONLY_INFO)
    assert info.transports == ["USB"]
    assert info.app_state("OATH", "USB") == "Disabled"
    assert not info.usable("OATH") and not info.usable("YubiHSM Auth")
    assert info.usable("PIV")
    assert not any(n.startswith("OATH") for n in info.notes)
    plan = ykcore.plan_app_changes(info, {"USB": {"OATH": True}})
    assert not plan.empty


def test_u2f_only_key_has_no_fido2_pin():
    tree = ykcore.parse_tree("PIN: Not supported\n")
    assert not ykcore.fido_pin_set(tree) and not ykcore.fido2_supported(tree)
    findings = ykcore.security_findings(tree, None, None, None)
    assert not [f for f in findings if f.app == "FIDO2"]


def test_otp_hotp_limits():
    def check(key="JBSWY3DPEHPK3PXP", counter=0):
        return ykcore.validate_otp_request(
            ykcore.OtpRequest(slot=1, kind="hotp", key=key, counter=counter))

    assert check() == "" and check(counter=32) == "" and check(counter=1048560) == ""
    assert "multiple of 16" in check(counter=5)
    assert "multiple of 16" in check(counter=1048576)
    assert "20 bytes" in check(key="A" * 56)  # 35 bytes: ykman refuses 21 to 64
    assert check(key="A" * 32) == ""  # 20 bytes


def test_steam_link_digits():
    acct = ykcore.parse_otpauth(
        "otpauth://totp/Steam:me?secret=JBSWY3DPEHPK3PXP&issuer=Steam&digits=5")
    assert acct.digits == 6 and ykcore.validate_new_oath(acct) == ""


def test_edge_is_not_a_yubikey_4_for_roca():
    assert ykcore.device_family("YubiKey Edge", "4.3.1") == "edge"
    assert ykcore.device_family("YubiKey 4", "4.3.1") == "yk4"


def test_abbreviated_options_are_refused(tmp_path):
    env = dict(os.environ, KEYDASH_ADVISORIES_URL="", XDG_CONFIG_HOME=str(tmp_path))
    r = subprocess.run([sys.executable, os.path.join(ROOT, "keydash"), "--colo=never", "-v"],
                       capture_output=True, text=True, env=env, timeout=60)
    assert r.returncode != 0 and "--colo" in r.stderr


# ---- writes ----------------------------------------------------------------------------------


def test_write_goes_nowhere_when_the_key_changes(env, monkeypatch, tmp_path):
    """Unplugging the dialog's key must not send its write to the key selected next."""
    present = tmp_path / "present"
    present.write_text("11111111 22222222")
    monkeypatch.setenv("FAKE_YK_PRESENT", str(present))

    async def go():
        app = make_app(env, "two", monkeypatch, device="22222222")
        async with app.run_test(size=(150, 46)) as pilot:
            await loaded(app, pilot)
            await wait_until(pilot, lambda: app.state.oath_listed)
            app.switch_tab("oath")
            await pilot.pause(0.3)
            app.oath_selected = "GitHub:alice@example.com"
            app.start_action("oath_delete")
            await wait_until(pilot, lambda: isinstance(app.screen, ConfirmDialog))
            assert "22222222" in app.screen.target
            present.write_text("11111111")
            app.scan_devices()
            assert await wait_until(pilot, lambda: app.state.device.serial == "11111111")
            app.screen.query_one("#confirm-typed", Input).value = "GitHub:alice@example.com"
            await pilot.pause(0.2)
            await pilot.press("enter")
            await pilot.pause(1.5)
            assert calls(app, "oath accounts delete") == 0
            assert not app.writing

    asyncio.run(go())


def test_one_write_at_a_time(env, monkeypatch):
    async def go():
        app = make_app(env, "full", monkeypatch)
        async with app.run_test(size=(150, 46)) as pilot:
            await loaded(app, pilot)
            app.writing = True
            app.start_action("piv_pin")
            await pilot.pause(0.3)
            assert app.screen is app.screen_stack[0]  # no dialog opened
            app.writing = False
            app.start_action("piv_pin")
            await pilot.pause(0.3)
            assert app.screen is not app.screen_stack[0]

    asyncio.run(go())


def test_oath_add_waits_for_the_account_list(env, monkeypatch):
    async def go():
        app = make_app(env, "full", monkeypatch)
        async with app.run_test(size=(150, 46)) as pilot:
            await loaded(app, pilot)
            await wait_until(pilot, lambda: app.state.oath_listed)
            add = next(i for i in app.menu_items("oath") if i.id == "oath_add")
            assert add.enabled
            app.state.oath_listed = False  # as while the list is still being read
            add = next(i for i in app.menu_items("oath") if i.id == "oath_add")
            assert not add.enabled and "account list" in add.note

    asyncio.run(go())


# ---- dashboard -------------------------------------------------------------------------------


def test_names_that_look_like_markup(env, monkeypatch):
    async def go():
        app = make_app(env, "markup", monkeypatch)
        async with app.run_test(size=(150, 46)) as pilot:
            await loaded(app, pilot)
            await wait_until(pilot, lambda: app.state.oath_listed)
            app.switch_tab("oath")
            await pilot.pause(0.5)
            assert app.is_running
            table = app.query_one("#oath-table")
            cell = table.get_cell("Acme [prod]:alice[/]", "name")
            assert str(cell) == "alice[/]"

    asyncio.run(go())


def test_usb_only_key_in_dashboard(env, monkeypatch):
    async def go():
        app = make_app(env, "two", monkeypatch, device="22222222")
        async with app.run_test(size=(150, 46)) as pilot:
            await loaded(app, pilot)
            assert app.state.info.transports == ["USB"]
            assert app.state.info.app_state("YubiHSM Auth", "USB") == "Disabled"
            assert calls(app, "hsmauth info") == 0

    asyncio.run(go())


def test_locked_key_shows_unlock_in_footer(env, monkeypatch):
    async def go():
        app = make_app(env, "locked", monkeypatch)
        async with app.run_test(size=(150, 46)) as pilot:
            await loaded(app, pilot)
            await pilot.pause(0.5)
            assert app.state.oath_locked
            assert "unlock_oath" in [k.action for k in app.screen.query(FooterKey)]

    asyncio.run(go())


def test_double_enter_makes_one_hotp_code(env, monkeypatch):
    async def go():
        app = make_app(env, "full", monkeypatch)
        async with app.run_test(size=(150, 46)) as pilot:
            await loaded(app, pilot)
            await wait_until(pilot, lambda: app.state.oath_listed)
            app.switch_tab("oath")
            await pilot.pause(0.3)
            ids = [a.cred_id for a in app.visible_accounts()]
            table = app.query_one("#oath-table")
            table.focus()
            table.move_cursor(row=ids.index("VPN:alice"))
            await pilot.pause(0.2)
            await pilot.press("enter", "enter")
            await pilot.pause(1.5)
            assert calls(app, "code -s -- VPN:alice") == 1

    asyncio.run(go())


def test_filter_that_hides_everything_selects_nothing(env, monkeypatch):
    async def go():
        app = make_app(env, "full", monkeypatch)
        async with app.run_test(size=(150, 46)) as pilot:
            await loaded(app, pilot)
            await wait_until(pilot, lambda: app.state.oath_listed)
            app.switch_tab("oath")
            await pilot.pause(0.3)
            app.query_one("#oath-filter", Input).value = "zzz"
            await pilot.pause(0.3)
            assert app.selected_account() is None
            delete = next(i for i in app.menu_items("oath") if i.id == "oath_delete")
            assert not delete.enabled

    asyncio.run(go())


def test_failed_refresh_waits_before_trying_again(env, monkeypatch):
    async def go():
        app = make_app(env, "full", monkeypatch)
        async with app.run_test(size=(150, 46)) as pilot:
            await loaded(app, pilot)
            await wait_until(pilot, lambda: app.state.oath_listed)
            app.switch_tab("oath")
            await pilot.pause(0.3)
            # As when a password is set from another machine: every code read fails.
            real_run = app.yk.run

            def run(*args, **kwargs):
                if args[:3] == ("oath", "accounts", "code"):
                    return real_run("oath", "accounts", "nosuchcommand")
                return real_run(*args, **kwargs)

            monkeypatch.setattr(app.yk, "run", run)
            before = calls(app, "oath accounts nosuchcommand")
            for a in app.state.oath_accounts:
                if a.has_code and not a.is_hotp:
                    a.valid_to = time.time() - 1
            for _ in range(4):
                app.tick()
                await pilot.pause(0.8)
            assert calls(app, "oath accounts nosuchcommand") - before == 1
            assert app.state.oath_retry_at > time.time()

    asyncio.run(go())


def test_codes_keep_the_window_they_were_made_in():
    acct = ykcore.OathAccount("a", "", "a", "TOTP", 30)
    started = 1000 * 30 + 28.0  # two seconds before a window ends
    acct.set_code("123456", started)
    assert acct.valid_to == 1001 * 30
