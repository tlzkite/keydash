# SPDX-License-Identifier: GPL-3.0-or-later
"""Edge cases: names that span lines, exact account ids,
code timing, retries, stale key state, quitting mid-write, advisory data, PIN lengths,
certificate names, and keys without serials."""

import asyncio
import json
import os
import sys
import threading
import time

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from helpers import loaded, make_app  # noqa: E402
from textual.widgets import DataTable, Input, Static  # noqa: E402

import ykcore  # noqa: E402
from ykdialogs import ConfirmDialog, SecretFormDialog, SecretPrompt  # noqa: E402


def calls(app, text):
    return sum(text in " ".join(h.args) for h in app.yk.history)


async def wait_until(pilot, cond, secs=6.0):
    for _ in range(int(secs * 10)):
        if cond():
            return True
        await pilot.pause(0.1)
    return False


def fake_state(env, change=None, serial="11111111"):
    """Read (and optionally edit) the fake key's state, as if changed elsewhere."""
    if not env["state"].exists():  # written on the first write; make one
        ykcore.Ykman(env["ykman"]).run("oath", "info")
        ykcore.Ykman(env["ykman"]).run("otp", "swap", "--force")
        ykcore.Ykman(env["ykman"]).run("otp", "swap", "--force")
    data = json.loads(env["state"].read_text())
    if change:
        data[serial].update(change)
        env["state"].write_text(json.dumps(data))
    return data[serial]


# ---- 1, 16: names with line breaks or hidden characters -------------------------------------


def test_otpauth_name_with_a_line_break_is_refused():
    with pytest.raises(ValueError, match="line breaks"):
        ykcore.parse_otpauth("otpauth://totp/x%0Ax?secret=MFRGGZDFMZTWQ2LK")
    assert ykcore.oath_name_problem("Evil", "x\nGitHub:alice")
    assert ykcore.oath_name_problem("a\tb", "x")


def test_a_name_spanning_lines_never_poses_as_another_account():
    listing = "x\nGitHub:alice@example.com, TOTP, 30\nGoogle:bob, TOTP, 30\n"
    accts = ykcore.parse_oath_list(listing)
    assert [a.raw_id for a in accts] == ["x\nGitHub:alice@example.com", "Google:bob"]
    assert accts[0].cred_id == "x\\nGitHub:alice@example.com"
    codes = ("x\nGitHub:alice@example.com  111111\n"
             "GitHub:alice@example.com  222222\nGoogle:bob                333333\n")
    ids = [a.cred_id for a in accts] + ["GitHub:alice@example.com"]
    got = ykcore.parse_oath_codes(codes, ids)
    assert got["x\\nGitHub:alice@example.com"] == "111111"
    assert got["GitHub:alice@example.com"] == "222222"


def test_names_that_differ_only_in_hidden_characters_stay_apart():
    accts = ykcore.parse_oath_list("x\x1by, TOTP, 30\nx\\x1by, TOTP, 30\n")
    assert len({a.cred_id for a in accts}) == 2
    assert [a.raw_id for a in accts] == ["x\x1by", "x\\x1by"]
    assert ykcore.oath_delete_action(accts[0].raw_id, None).args[-1] == "x\x1by"


def test_dashboard_survives_a_name_with_a_line_break(env, monkeypatch):
    monkeypatch.setenv("FAKE_YK", "full")
    assert ykcore.Ykman(env["ykman"]).run(
        "oath", "accounts", "add", "--force", "--", "x\nGitHub:alice@example.com",
        secret="JBSWY3DP").ok

    async def go():
        app = make_app(env, "full", monkeypatch)
        async with app.run_test(size=(150, 46)) as pilot:
            await loaded(app, pilot)
            await wait_until(pilot, lambda: app.state.oath_listed)
            app.switch_tab("oath")
            await pilot.pause(0.5)
            assert app.is_running
            ids = [a.cred_id for a in app.state.oath_accounts]
            assert ids.count("GitHub:alice@example.com") == 1
            assert "x\\nGitHub:alice@example.com" in ids

    asyncio.run(go())


# ---- 2: code timing --------------------------------------------------------------------------


def test_start_time_is_taken_after_waiting_for_the_lock(env, monkeypatch):
    monkeypatch.setenv("FAKE_YK", "full")
    yk = ykcore.Ykman(env["ykman"])
    released = {}

    def hold():
        with yk.lock:
            time.sleep(1.0)
            released["at"] = time.time()

    t = threading.Thread(target=hold)
    t.start()
    time.sleep(0.1)
    r = yk.run("oath", "accounts", "list")
    t.join()
    assert r.started >= released["at"]


# ---- 3, 10: failed reads and a password set elsewhere ---------------------------------------


def test_failed_first_code_read_is_reported_and_retried(env, monkeypatch):
    async def go():
        app = make_app(env, "full", monkeypatch)
        real = app.yk.run
        failed = {"n": 0}

        def run(*args, **kwargs):
            if args == ("oath", "accounts", "code") and not failed["n"]:
                failed["n"] += 1
                return real("oath", "accounts", "nosuchcommand")
            return real(*args, **kwargs)

        monkeypatch.setattr(app.yk, "run", run)
        async with app.run_test(size=(150, 46)) as pilot:
            await loaded(app, pilot)
            await wait_until(pilot, lambda: app.state.oath_listed)
            assert app.state.oath_codes_failed
            vpn = next(a for a in app.state.oath_accounts if a.is_hotp)
            assert vpn.code == ykcore.CODE_HOTP
            app.switch_tab("oath")
            app.state.oath_retry_at = 0.0  # skip the 30 s wait
            app.tick()
            await pilot.pause(1.5)
            assert not app.state.oath_codes_failed
            assert any(a.has_code for a in app.state.oath_accounts)

    asyncio.run(go())


def test_password_set_elsewhere_locks_instead_of_failing_forever(env, monkeypatch):
    async def go():
        app = make_app(env, "full", monkeypatch)
        async with app.run_test(size=(150, 46)) as pilot:
            await loaded(app, pilot)
            await wait_until(pilot, lambda: app.state.oath_listed)
            app.switch_tab("oath")
            fake_state(env, {"oath_password": "hunter2"})
            for a in app.state.oath_accounts:
                if a.has_code and not a.is_hotp:
                    a.valid_to = time.time() - 1
            app.tick()
            assert await wait_until(pilot, lambda: app.state.oath_locked)

    asyncio.run(go())


# ---- 6: state changed elsewhere before a password change ------------------------------------


def test_password_removed_elsewhere_is_not_reused_as_the_new_one(env, monkeypatch):
    async def go():
        app = make_app(env, "locked", monkeypatch)
        async with app.run_test(size=(150, 50)) as pilot:
            await loaded(app, pilot)
            await pilot.press("u")
            await pilot.pause(0.3)
            await pilot.press(*"hunter2", "enter")
            await pilot.pause(1.2)
            app.start_action("oath_password")
            await pilot.pause(0.3)
            assert app.screen.query_one("#f-current").value == "hunter2"
            fake_state(env, {"oath_password": ""})  # removed on another machine
            for fid, text in {"new": "newpass1", "new-repeat": "newpass1"}.items():
                app.screen.query_one(f"#f-{fid}").value = text
            await pilot.click("#ok")
            await wait_until(pilot, lambda: not app.writing)
            await pilot.pause(0.5)
            assert fake_state(env)["oath_password"] == "newpass1"

    asyncio.run(go())


# ---- 4, 7: advisories ------------------------------------------------------------------------


def test_two_part_versions_cover_every_patch_release():
    adv = ykcore.Advisory("YSA-2099-01", [], "", "t", "High", "", "https://x", [],
                          [{"family": "yk5", "through": "5.7"},
                           {"family": "bio", "versions": ["5.6"]}], "", "", "")
    assert adv.matches("YubiKey 5 NFC", "5.7.2") and adv.matches("YubiKey 5 NFC", "5.7.0")
    assert not adv.matches("YubiKey 5 NFC", "5.8.0")
    assert adv.matches("YubiKey Bio Series", "5.6.3")


@pytest.mark.parametrize(("field", "value"), [
    ("checked", 5), ("checked", "soon"), ("needs_review", ["YSA-2026-01"]),
    ("index_url", "file:///etc/passwd"), ("source", ["x"]),
])
def test_advisory_top_level_fields_are_checked(field, value):
    with open(os.path.join(os.path.dirname(HERE), "advisories.json")) as f:
        raw = json.load(f)
    raw[field] = value
    assert ykcore.validate_advisory_json(raw)


# ---- 5: quitting while a change is written --------------------------------------------------


def test_quit_asks_first_while_writing(env, monkeypatch):
    async def go():
        app = make_app(env, "full", monkeypatch)
        async with app.run_test(size=(150, 46)) as pilot:
            await loaded(app, pilot)
            app.writing = True
            await pilot.press("q")
            await pilot.pause(0.3)
            assert app.is_running and isinstance(app.screen, ConfirmDialog)
            await pilot.press("escape")
            await pilot.pause(0.2)
            assert app.is_running
            app.writing = False

    asyncio.run(go())


# ---- 8, 9: OATH tab display ------------------------------------------------------------------


def test_no_empty_key_message_while_accounts_load(env, monkeypatch):
    async def go():
        app = make_app(env, "full", monkeypatch)
        real = app.yk.run

        def run(*args, **kwargs):
            if args == ("oath", "accounts", "code"):
                time.sleep(2.0)
            return real(*args, **kwargs)

        monkeypatch.setattr(app.yk, "run", run)
        async with app.run_test(size=(150, 46)) as pilot:
            app.switch_tab("oath")
            seen = []
            for _ in range(40):
                await pilot.pause(0.1)
                seen.append(str(app.query_one("#oath-msg").content))
                if app.state and app.state.oath_listed:
                    break
            assert not any("No OATH accounts" in s for s in seen)

    asyncio.run(go())


def test_filter_hiding_everything_clears_the_steam_code(env, monkeypatch):
    async def go():
        app = make_app(env, "full", monkeypatch)
        async with app.run_test(size=(150, 46)) as pilot:
            await loaded(app, pilot)
            await wait_until(pilot, lambda: app.state.oath_listed)
            app.switch_tab("oath")
            await pilot.pause(0.3)
            f = app.query_one("#oath-filter", Input)
            f.value = "steam"
            await pilot.pause(0.3)
            assert app.query_one("#oath-bigtext", Static).display
            f.value = "zzz"
            await pilot.pause(0.3)
            assert not app.query_one("#oath-bigtext", Static).display

    asyncio.run(go())


# ---- 11: a lone touch account blinks once, not on every launch -------------------------------


def test_touch_account_is_remembered_across_launches(env, monkeypatch):
    async def once():
        app = make_app(env, "onetouch", monkeypatch)
        async with app.run_test(size=(150, 46)) as pilot:
            await loaded(app, pilot)
            await wait_until(pilot, lambda: app.state.oath_listed)
            return calls(app, "oath accounts code")

    assert asyncio.run(once()) == 1
    assert asyncio.run(once()) == 0
    saved = (env["cfg"].parent / "state" / "keydash" / "touch.json").read_text()
    assert "Bank" not in saved  # hashes only, never account names


# ---- 12: PINs of the wrong length never reach the key -----------------------------------------


def test_short_fido_pins_are_refused_before_sending(env, monkeypatch):
    async def go():
        app = make_app(env, "full", monkeypatch)
        async with app.run_test(size=(150, 46)) as pilot:
            await loaded(app, pilot)
            app.start_action("fido_pin")
            await pilot.pause(0.3)
            for fid, text in {"current": "12", "new": "246813",
                              "new-repeat": "246813"}.items():
                app.screen.query_one(f"#f-{fid}").value = text
            await pilot.click("#ok")
            await pilot.pause(0.5)
            assert isinstance(app.screen, SecretFormDialog)
            assert "current FIDO2 PIN" in str(app.screen.query_one("#form-error").content)
            await pilot.press("escape")
            await pilot.pause(0.2)
            app.switch_tab("fido")
            await pilot.pause(0.2)
            await pilot.press("p")
            await pilot.pause(0.3)
            assert isinstance(app.screen, SecretPrompt)
            app.screen.query_one("#secret", Input).value = "12"
            await pilot.press("enter")
            await pilot.pause(0.3)
            assert isinstance(app.screen, SecretPrompt)
            assert calls(app, "change-pin") == 0 and calls(app, "fido credentials list") == 0

    asyncio.run(go())


# ---- 13, 14: names the key or ykman would misread ---------------------------------------------


def test_names_starting_with_a_period_prefix_are_refused():
    assert "time period" in ykcore.oath_name_problem("2024/Acme", "work")
    assert "time period" in ykcore.oath_name_problem("", "15/x")
    assert ykcore.oath_name_problem("Acme 2024/25", "work") == ""


def test_certificate_name_with_line_breaks_adds_no_notes():
    tree = ykcore.parse_tree(
        "PIV version: 5.4.3\nWARNING: Using default PIN!\nSlot 9A (AUTHENTICATION):\n"
        "  Subject DN: CN=a\nManagement key is stored on the YubiKey, protected by PIN.\n"
        "  Issuer DN: CN=a\n  Serial: 1\nManagement key is stored on the YubiKey, "
        "protected by PIN.\n")
    assert tree.notes == ["WARNING: Using default PIN!"]
    assert not tree.has_note("protected by PIN")
    assert tree.values["Slot 9A (AUTHENTICATION)"]["Subject DN"].startswith("CN=a\\n")


# ---- 15: keys without a serial ---------------------------------------------------------------


def test_serialless_key_swapped_during_a_dialog_gets_no_write(env, monkeypatch):
    async def go():
        app = make_app(env, "full", monkeypatch)
        async with app.run_test(size=(150, 46)) as pilot:
            await loaded(app, pilot)
            dev = ykcore.Device("Security Key by Yubico", "5.1.2", "FIDO", None,
                                "Security Key by Yubico (5.1.2) [FIDO]")
            app.state.device = dev
            app.action_key, app.action_scans = dev.key, app.device_scans
            assert app.still_on_key()
            app.device_scans += 1  # a key was plugged in or out meanwhile
            assert not app.still_on_key()

    asyncio.run(go())


def test_oath_rows_are_keyed_uniquely(env, monkeypatch):
    async def go():
        app = make_app(env, "hostile", monkeypatch)
        async with app.run_test(size=(150, 46)) as pilot:
            await loaded(app, pilot)
            await wait_until(pilot, lambda: app.state.oath_listed)
            app.switch_tab("oath")
            await pilot.pause(0.3)
            table = app.query_one("#oath-table", DataTable)
            assert table.row_count == len(app.state.oath_accounts)

    asyncio.run(go())
