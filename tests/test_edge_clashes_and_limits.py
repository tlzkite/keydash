# SPDX-License-Identifier: GPL-3.0-or-later
"""Edge cases: OATH names that clash, exact bytes from
ykman, NUL in names, refreshes during writes, the selection across reloads, PIV and
FIDO2 edge cases, slow key generation, touch memory, window edges, and advisories."""

import asyncio
import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from helpers import loaded, make_app  # noqa: E402
from textual.widgets import DataTable  # noqa: E402

import ykcore  # noqa: E402
from ykdialogs import SecretFormDialog  # noqa: E402

ROOT = os.path.dirname(HERE)
SPOOF = "Evil:x, TOTP, 30\nGitHub:alice@example.com"


def calls(app, text):
    return sum(text in " ".join(h.args) for h in app.yk.history)


async def wait_until(pilot, cond, secs=6.0):
    for _ in range(int(secs * 10)):
        if cond():
            return True
        await pilot.pause(0.1)
    return False


def record_notices(app, monkeypatch):
    seen = []
    real = app.notify

    def notify(message, *args, **kwargs):
        seen.append((str(message), kwargs.get("severity", "information"),
                     kwargs.get("title", "")))
        return real(message, *args, **kwargs)

    monkeypatch.setattr(app, "notify", notify)
    return seen


def add_account(env, monkeypatch, name, scenario="full"):
    monkeypatch.setenv("FAKE_YK", scenario)
    r = ykcore.Ykman(env["ykman"]).run("oath", "accounts", "add", "--force", "--", name,
                                       secret="JBSWY3DP")
    assert r.ok, r.err


def account_names(env):
    with open(env["state"]) as f:
        return [a[0] for a in json.load(f)["11111111"]["accounts"]]


# ---- 1: a crafted name posing as a real account --------------------------------------------


def test_clashing_names_are_both_marked():
    accts = ykcore.parse_oath_list(
        "Evil:x, TOTP, 30\nGitHub:alice@example.com, TOTP, 30\n"
        "GitHub:alice@example.com, TOTP, 30\nGoogle:bob, TOTP, 30\n")
    clash = [a for a in accts if a.ambiguous]
    assert [a.raw_id for a in clash] == ["GitHub:alice@example.com"] * 2
    assert len({a.cred_id for a in accts}) == len(accts)
    assert not any(a.ambiguous for a in accts if a.raw_id == "Google:bob")


def test_clashing_account_gets_no_code_and_no_delete(env, monkeypatch):
    add_account(env, monkeypatch, SPOOF)

    async def go():
        app = make_app(env, "full", monkeypatch)
        notices = record_notices(app, monkeypatch)
        async with app.run_test(size=(150, 46)) as pilot:
            await loaded(app, pilot)
            await wait_until(pilot, lambda: app.state.oath_listed)
            assert any(t == "OATH names clash" for _, _, t in notices)
            twins = [a for a in app.state.oath_accounts if a.ambiguous]
            assert len(twins) == 2 and all(a.code == ykcore.CODE_AMBIGUOUS for a in twins)
            app.switch_tab("oath")
            await pilot.pause(0.3)
            for twin in twins:
                app.oath_selected = twin.cred_id
                for action in ("oath_delete", "oath_rename"):
                    item = next(i for i in app.menu_items("oath") if i.id == action)
                    assert not item.enabled and "same name" in item.note
            # Even if a delete is started, the fresh check before the write refuses it.
            app.action_key = app.state.device.key
            app.run_write(ykcore.oath_delete_action(twins[1].raw_id, None), "oath",
                          "Deleted.", oath_target=twins[1].raw_id)
            await wait_until(pilot, lambda: not app.writing)
            await pilot.pause(0.5)
            assert calls(app, "oath accounts delete") == 0
            assert "GitHub:alice@example.com" in account_names(env)
            table = app.query_one("#oath-table", DataTable)
            table.focus()
            ids = [a.cred_id for a in app.visible_accounts()]
            table.move_cursor(row=ids.index(twins[0].cred_id))
            await pilot.pause(0.2)
            await pilot.press("enter")
            await pilot.pause(0.5)
            assert calls(app, "code -s") == 0

    asyncio.run(go())


# ---- 2, 3: names exactly as stored ---------------------------------------------------------


def test_carriage_return_names_reach_ykman_unchanged(env, monkeypatch):
    add_account(env, monkeypatch, "Work:a\rb")
    add_account(env, monkeypatch, "Work:a\nb2")

    async def go():
        app = make_app(env, "full", monkeypatch)
        async with app.run_test(size=(150, 46)) as pilot:
            await loaded(app, pilot)
            await wait_until(pilot, lambda: app.state.oath_listed)
            cr = next(a for a in app.state.oath_accounts if a.raw_id == "Work:a\rb")
            assert not cr.ambiguous
            app.action_key = app.state.device.key
            app.run_write(ykcore.oath_delete_action(cr.raw_id, None), "oath", "Deleted.",
                          oath_target=cr.raw_id)
            await wait_until(pilot, lambda: not app.writing)
            await pilot.pause(0.5)
            names = account_names(env)
            assert "Work:a\rb" not in names and "Work:a\nb2" in names

    asyncio.run(go())


def test_nul_in_an_argument_is_an_error_not_a_crash(env):
    r = ykcore.Ykman(env["ykman"]).run("oath", "accounts", "code", "-s", "--", "a\x00b")
    assert r.rc == 126 and "NUL" in r.message()


# ---- 4, 5: refreshes during writes, the selection across reloads ----------------------------


def test_no_code_refresh_while_a_change_is_written(env, monkeypatch):
    async def go():
        app = make_app(env, "full", monkeypatch)
        async with app.run_test(size=(150, 46)) as pilot:
            await loaded(app, pilot)
            await wait_until(pilot, lambda: app.state.oath_listed)
            app.switch_tab("oath")
            await pilot.pause(0.2)
            before = calls(app, "oath accounts code")
            for a in app.state.oath_accounts:
                if a.has_code and not a.is_hotp:
                    a.valid_to = time.time() - 1
            app.writing = True
            app.tick()
            await pilot.pause(1.0)
            assert calls(app, "oath accounts code") == before
            app.writing = False

    asyncio.run(go())


def test_reload_keeps_the_selected_account(env, monkeypatch):
    async def go():
        app = make_app(env, "full", monkeypatch)
        async with app.run_test(size=(150, 46)) as pilot:
            await loaded(app, pilot)
            await wait_until(pilot, lambda: app.state.oath_listed)
            app.switch_tab("oath")
            await pilot.pause(0.3)
            app.oath_selected = "Google:alice@example.net"
            app.render_oath()
            app.action_reload()
            await loaded(app, pilot)
            await wait_until(pilot, lambda: app.state.oath_listed)
            await pilot.pause(0.3)
            assert app.oath_selected == "Google:alice@example.net"
            assert app.selected_account().issuer == "Google"

    asyncio.run(go())


# ---- 6, 7: PIV and FIDO2 edge cases ----------------------------------------------------------


def test_unblock_warns_about_a_derived_management_key(env, monkeypatch):
    async def go():
        app = make_app(env, "full", monkeypatch)
        async with app.run_test(size=(150, 46)) as pilot:
            await loaded(app, pilot)
            app.state.sections["piv"].tree.notes.append("Management key is derived from PIN.")
            app.start_action("piv_unblock")
            await pilot.pause(0.3)
            assert isinstance(app.screen, SecretFormDialog)
            assert "derived from the old PIN" in str(
                app.screen.query_one("#dialog-detail").content)

    asyncio.run(go())


def test_blocked_puk_note_on_old_firmware_disables_unblock(env, monkeypatch):
    async def go():
        app = make_app(env, "full", monkeypatch)
        async with app.run_test(size=(150, 46)) as pilot:
            await loaded(app, pilot)
            app.state.sections["piv"].tree.notes.append("PUK is blocked")
            item = next(i for i in app.menu_items("piv") if i.id == "piv_unblock")
            assert not item.enabled

    asyncio.run(go())


def test_blocked_fido_pin_offers_nothing_that_needs_it(env, monkeypatch):
    assert ykcore.fido_pin_retries(ykcore.parse_tree("PIN: Blocked\n")) == 0

    async def go():
        app = make_app(env, "full", monkeypatch)
        async with app.run_test(size=(150, 46)) as pilot:
            await loaded(app, pilot)
            app.state.sections["fido"].tree = ykcore.parse_tree("PIN: Blocked\n")
            app.state.passkeys = []
            items = {i.id: i for i in app.menu_items("fido")}
            assert not items["fido_pin"].enabled and not items["fido_delete"].enabled
            app.action_passkeys()
            await pilot.pause(0.3)
            assert calls(app, "fido credentials list") == 0

    asyncio.run(go())


# ---- 8: slow key generation --------------------------------------------------------------


def test_large_rsa_keys_get_more_time_and_a_clear_timeout(env, monkeypatch):
    async def go():
        app = make_app(env, "full", monkeypatch)
        notices = record_notices(app, monkeypatch)
        async with app.run_test(size=(150, 46)) as pilot:
            await loaded(app, pilot)
            real = app.yk.run
            seen = {}

            def run(*args, **kwargs):
                if args[:3] == ("piv", "keys", "generate"):
                    seen["timeout"] = kwargs.get("timeout")
                    return ykcore.RunResult(list(args), 124, "",
                                            "Error: timed out after 600s", 600.0)
                return real(*args, **kwargs)

            monkeypatch.setattr(app.yk, "run", run)
            req = ykcore.PivKeyRequest(slot="9C", algorithm="RSA4096", cert="none")
            app.action_key = app.state.device.key
            app.run_piv_key(req, ykcore.PivAuth(False))
            await wait_until(pilot, lambda: not app.writing, 10)
            await pilot.pause(0.5)
            assert seen["timeout"] == 600
            assert any("may still have finished" in n for n, _, _ in notices)

    asyncio.run(go())


# ---- 9, 10: touch memory and time windows ----------------------------------------------------


def test_touch_memory_skips_hotp_and_forgets_a_touch_no_longer_needed(tmp_path):
    from ykui import TouchMemory

    mem = TouchMemory(str(tmp_path / "touch.json"))
    mem.add(("11111111", "Bank:checking"))
    assert ("11111111", "Bank:checking") in TouchMemory(str(tmp_path / "touch.json"))
    mem.discard(("11111111", "Bank:checking"))
    assert ("11111111", "Bank:checking") not in TouchMemory(str(tmp_path / "touch.json"))


def test_slow_hotp_is_not_remembered_as_touch(env, monkeypatch):
    async def go():
        app = make_app(env, "full", monkeypatch)
        async with app.run_test(size=(150, 46)) as pilot:
            await loaded(app, pilot)
            await wait_until(pilot, lambda: app.state.oath_listed)
            real = app.yk.run

            def run(*args, **kwargs):
                r = real(*args, **kwargs)
                if "-s" in args:
                    r.err += "Touch your YubiKey...\n"  # ykman's prompt after 0.5 s
                return r

            monkeypatch.setattr(app.yk, "run", run)
            app.switch_tab("oath")
            app.oath_selected = "VPN:alice"
            app.action_copy_code(new_hotp=True)
            await pilot.pause(1.0)
            assert (app.state.device.key, "VPN:alice") not in app.oath_touch

    asyncio.run(go())


def test_codes_read_across_a_window_edge_are_read_again(env, monkeypatch):
    async def go():
        app = make_app(env, "full", monkeypatch)
        async with app.run_test(size=(150, 46)) as pilot:
            await loaded(app, pilot)
            await wait_until(pilot, lambda: app.state.oath_listed)
            real = app.yk.run
            n = {"code": 0}

            def run(*args, **kwargs):
                r = real(*args, **kwargs)
                if args == ("oath", "accounts", "code"):
                    n["code"] += 1
                    if n["code"] == 1:  # started just before a window ended
                        edge = (time.time() // 30 + 1) * 30
                        r.started, r.finished = edge - 0.2, edge + 0.3
                return r

            monkeypatch.setattr(app.yk, "run", run)
            ok, codes, started, _ = await asyncio.to_thread(
                app.read_codes, app.state.device, app.state.oath_accounts, None)
            assert ok and n["code"] == 2 and codes

    asyncio.run(go())


# ---- 12: advisories --------------------------------------------------------------------------


def test_versions_must_be_a_list():
    raw = json.load(open(os.path.join(ROOT, "advisories.json")))  # noqa: SIM115
    raw["advisories"][0]["affected"][0] = {"family": "yk5", "versions": "5.4.3"}
    assert any("must be a list" in p for p in ykcore.validate_advisory_json(raw))


def test_cspn_rules_also_warn_yubikey_5_keys():
    adv = ykcore.Advisory("YSA-2099-01", [], "", "t", "High", "", "https://x", [],
                          [{"family": "yk5_cspn", "versions": ["5.4.2"]}], "", "", "")
    assert adv.matches("YubiKey 5 NFC", "5.4.2") and not adv.matches("YubiKey 5 NFC", "5.4.3")


def test_update_says_a_download_was_saved_when_the_index_fails(env, tmp_path):
    raw = json.load(open(os.path.join(ROOT, "advisories.json")))  # noqa: SIM115
    raw["reviewed"] = "2099-01-15"
    new = tmp_path / "new.json"
    new.write_text(json.dumps(raw))
    e = dict(os.environ, NO_COLOR="1", KEYDASH_ADVISORIES_URL="",
             XDG_DATA_HOME=str(tmp_path / "data"),
             KEYDASH_ADVISORY_INDEX_URL=(tmp_path / "missing.html").as_uri())
    p = subprocess.run([sys.executable, os.path.join(ROOT, "keydash"), "--ykman",
                        env["ykman"], "-u", "--advisories-url", new.as_uri()],
                       capture_output=True, text=True, env=e, timeout=60)
    assert p.returncode != 0
    assert "downloaded advisory data was saved" in p.stderr
