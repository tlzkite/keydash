# SPDX-License-Identifier: GPL-3.0-or-later
"""Edge cases, tested by class rather than by example:
hostile text from a key, ykman's search and auto-calculate rules, write results that
must survive a reload, and the advisory updater."""

import asyncio
import os
import subprocess
import sys
import threading
import time

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from helpers import loaded, make_app  # noqa: E402
from textual.content import Content  # noqa: E402
from textual.widgets import Button, DataTable, Input, Static  # noqa: E402

import ykcore  # noqa: E402
from ykdialogs import ConfirmDialog, InfoScreen  # noqa: E402

ROOT = os.path.dirname(HERE)

HOSTILE = [
    "[$accent @click=app.quit]Evil",
    "[@click=app.quit]z",
    "[B]x[/]",
    "[Bold]q",
    "[ $x]",
    "x[/]y",
    "a\\[b",
    "ends with a backslash\\",
    "\\",
    "[[double]]",
]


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


# ---- text from the key -------------------------------------------------------------------


@pytest.mark.parametrize("text", HOSTILE)
def test_escaped_text_never_becomes_markup(text):
    content = Content.from_markup(f"[b]{ykcore.escape_markup(text)}[/] after")
    assert content.plain.replace("\u200b", "") == f"{text} after"
    assert [str(s.style) for s in content.spans] == ["b"]


def test_control_characters_are_shown_not_sent():
    raw = "Term:\x1b]0;pwned\x07\x1b[2J\u202eevil\r\nnext\tline"
    clean = ykcore.clean_text(raw)
    assert clean == "Term:\\x1b]0;pwned\\x07\\x1b[2J\\u202eevil\nnext\tline"
    assert not ykcore.has_unsafe_chars(clean)


def test_ykman_output_is_cleaned(env, monkeypatch):
    monkeypatch.setenv("FAKE_YK", "hostile")
    r = ykcore.Ykman(env["ykman"]).run("oath", "accounts", "list", "-o", "-P")
    assert r.ok and "\x1b" not in r.out and "\\x1b]0;pwned" in r.out


def test_hostile_names_in_the_dashboard(env, monkeypatch):
    async def go():
        app = make_app(env, "hostile", monkeypatch)
        async with app.run_test(size=(150, 46)) as pilot:
            await loaded(app, pilot)
            await wait_until(pilot, lambda: app.state.oath_listed)
            app.switch_tab("oath")
            await pilot.pause(0.3)
            ids = [a.cred_id for a in app.visible_accounts()]
            table = app.query_one("#oath-table", DataTable)
            for cid in ids:
                table.move_cursor(row=ids.index(cid))
                await pilot.pause(0.15)
                title = app.query_one("#oath-hero-title", Static)
                spans = Content.from_markup(str(title.content)).spans
                assert not any("@click" in str(s.style) for s in spans), cid
            evil = next(a for a in app.state.oath_accounts if a.cred_id.startswith("[$"))
            assert evil.issuer == "[$accent @click=app.quit]Evil"
            assert any(c.startswith("Term:\\x1b") for c in ids)
            assert app.is_running

    asyncio.run(go())


def test_hovering_buttons_with_hostile_names(env, monkeypatch):
    """Tooltips name the selected passkey or account; they must not parse it."""

    async def go():
        app = make_app(env, "hostile", monkeypatch)
        async with app.run_test(size=(150, 46), tooltips=True) as pilot:
            await loaded(app, pilot)
            await wait_until(pilot, lambda: app.state.oath_listed)
            app.state.passkeys = ykcore.parse_fido_csv(
                "credential_id,rp_id,user_name,user_display_name,user_id\n"
                "99887766,evil.example,x[/]y,[$accent @click=app.quit]Me,beef\n")
            app.fido_selected = "99887766"
            for tab in ("fido", "oath"):
                app.switch_tab(tab)
                await pilot.pause(0.3)
                app.render_tab(tab)
                await pilot.pause(0.2)
                for button in app.screen.query(Button):
                    if button.tooltip is not None and button.display:
                        await pilot.hover(button)
                        await pilot.pause(0.6)
            assert app.is_running

    asyncio.run(go())


# ---- ykman's lone-account rule -----------------------------------------------------------


def hotp_used(env):
    import json

    if not env["state"].exists():
        return 0
    with open(env["state"]) as f:
        return sum(json.load(f).get("11111111", {}).get("hotp_used", {}).values())


def test_lone_hotp_account_is_not_advanced_by_loading(env, monkeypatch):
    async def go():
        app = make_app(env, "onehotp", monkeypatch)
        async with app.run_test(size=(150, 46)) as pilot:
            await loaded(app, pilot)
            await wait_until(pilot, lambda: app.state.oath_listed)
            for _ in range(2):
                app.action_reload()
                await loaded(app, pilot)
                await wait_until(pilot, lambda: app.state.oath_listed)
            assert hotp_used(env) == 0
            assert calls(app, "oath accounts code") == 0
            app.switch_tab("oath")
            await pilot.pause(0.3)
            app.query_one("#oath-table", DataTable).focus()
            acct = app.state.oath_accounts[0]
            await pilot.press("enter")
            # Wait for results, not fixed times: the suite can run slowly under load.
            assert await wait_until(pilot, lambda: acct.has_code and not app.oath_generating)
            assert hotp_used(env) == 1
            first = acct.code
            assert await wait_until(pilot, lambda: env["clip"].read_text() == first)
            await pilot.press("c")  # copy again: no new code
            await pilot.pause(0.3)
            assert hotp_used(env) == 1
            acct.made_at = time.monotonic()  # as if the code was made just now
            await pilot.press("enter")  # within 2 s: a double press, copied again
            await pilot.pause(0.3)
            assert not app.oath_generating and hotp_used(env) == 1
            acct.made_at -= 5  # the 2 s window has passed
            await pilot.press("enter")  # later: a new code, the shown one may be used
            assert await wait_until(pilot, lambda: hotp_used(env) == 2
                                    and not app.oath_generating)
            assert await wait_until(pilot, lambda: acct.code != first)

    asyncio.run(go())


def test_lone_touch_account_asks_for_a_touch_once(env, monkeypatch):
    async def go():
        app = make_app(env, "onetouch", monkeypatch)
        async with app.run_test(size=(150, 46)) as pilot:
            await loaded(app, pilot)
            await wait_until(pilot, lambda: app.state.oath_listed)
            assert calls(app, "oath accounts code") == 1
            for _ in range(2):
                app.action_reload()
                await loaded(app, pilot)
                await wait_until(pilot, lambda: app.state.oath_listed)
            assert calls(app, "oath accounts code") == 1
            assert app.state.oath_accounts[0].needs_touch

    asyncio.run(go())


def test_lone_totp_account_still_shows_its_code(env, monkeypatch):
    async def go():
        app = make_app(env, "onetotp", monkeypatch)
        async with app.run_test(size=(150, 46)) as pilot:
            await loaded(app, pilot)
            await wait_until(pilot, lambda: app.state.oath_listed)
            assert app.state.oath_accounts[0].has_code

    asyncio.run(go())


def test_enter_on_an_expired_code_makes_a_new_one(env, monkeypatch):
    async def go():
        app = make_app(env, "full", monkeypatch)
        async with app.run_test(size=(150, 46)) as pilot:
            await loaded(app, pilot)
            await wait_until(pilot, lambda: app.state.oath_listed)
            app.switch_tab("oath")
            await pilot.pause(0.3)
            app.state.oath_retry_at = time.time() + 60  # as after a failed refresh
            ids = [a.cred_id for a in app.visible_accounts()]
            gh = next(a for a in app.state.oath_accounts if a.issuer == "GitHub")
            gh.valid_to = time.time() - 1
            table = app.query_one("#oath-table", DataTable)
            table.focus()
            table.move_cursor(row=ids.index(gh.cred_id))
            await pilot.pause(0.2)
            await pilot.press("enter")
            await pilot.pause(1.0)
            assert calls(app, f"code -s -- {gh.cred_id}") == 1

    asyncio.run(go())


def test_names_starting_with_a_dash(env, monkeypatch):
    r = ykcore.Ykman(env["ykman"]).run("oath", "accounts", "add", "--force", "--", "-dash",
                                       secret="JBSWY3DP")
    assert r.ok
    monkeypatch.setenv("FAKE_YK", "full")
    yk = ykcore.Ykman(env["ykman"])
    assert yk.run("oath", "accounts", "code", "-s", "--", "-dash").ok


# ---- OATH writes that ykman would resolve by search -----------------------------------------


def test_delete_of_a_vanished_account_touches_nothing_else(env, monkeypatch):
    async def go():
        app = make_app(env, "full", monkeypatch)
        notices = record_notices(app, monkeypatch)
        async with app.run_test(size=(150, 46)) as pilot:
            await loaded(app, pilot)
            await wait_until(pilot, lambda: app.state.oath_listed)
            app.switch_tab("oath")
            await pilot.pause(0.3)
            app.oath_selected = "plain-name"
            # Meanwhile, elsewhere: plain-name is removed and a similar name is added.
            yk = ykcore.Ykman(env["ykman"])
            assert yk.run("oath", "accounts", "delete", "--force", "--", "plain-name").ok
            assert yk.run("oath", "accounts", "add", "--force", "--issuer", "Work", "--",
                          "plain-name-2", secret="JBSWY3DP").ok
            app.start_action("oath_delete")
            await wait_until(pilot, lambda: isinstance(app.screen, ConfirmDialog))
            await pilot.pause(0.3)
            app.screen.query_one("#confirm-typed", Input).value = "plain-name"
            await pilot.pause(0.2)
            await pilot.press("enter")
            await wait_until(pilot, lambda: not app.writing)
            await pilot.pause(1.0)
            assert calls(app, "oath accounts delete") == 0
            left = yk.run("oath", "accounts", "list").out
            assert "Work:plain-name-2" in left
            assert any("no longer on the key" in n for n, _, _ in notices)

    asyncio.run(go())


def test_no_matches_is_a_failure(env, monkeypatch):
    """ykman exits 0 with "No matches"; keydash must not report a delete."""

    async def go():
        app = make_app(env, "full", monkeypatch)
        notices = record_notices(app, monkeypatch)
        async with app.run_test(size=(150, 46)) as pilot:
            await loaded(app, pilot)
            await wait_until(pilot, lambda: app.state.oath_listed)
            # The account goes away between keydash's check and ykman's delete.
            monkeypatch.setattr(app, "oath_target_problem", lambda *a: "")
            app.action_key = app.state.device.key
            app.run_write(ykcore.oath_delete_action("zz-not-there", None), "oath",
                          "Deleted zz-not-there.", oath_target="zz-not-there")
            await pilot.pause(0.3)
            await wait_until(pilot, lambda: not app.writing)
            await pilot.pause(0.3)
            assert not any(n.startswith("Deleted") for n, _, _ in notices)
            assert any("was not found" in n for n, _, _ in notices)

    asyncio.run(go())


# ---- write results survive a reload --------------------------------------------------------


def test_generated_secret_is_shown_after_a_reload_during_the_write(env, monkeypatch):
    async def go():
        app = make_app(env, "full", monkeypatch)
        async with app.run_test(size=(150, 46)) as pilot:
            await loaded(app, pilot)
            real = app.yk.run

            def run(*args, **kwargs):
                res = real(*args, **kwargs)
                if args[:2] == ("otp", "chalresp"):
                    # As if the selection changed while ykman was writing.
                    app.call_from_thread(app.reload)
                return res

            monkeypatch.setattr(app.yk, "run", run)
            req = ykcore.OtpRequest(slot=2, kind="chalresp", generate=True)
            app.action_key = app.state.device.key
            app.run_otp(ykcore.otp_program_action(req), req)
            assert await wait_until(pilot, lambda: isinstance(app.screen, InfoScreen))
            assert "ab" * 20 in str(app.screen.body)

    asyncio.run(go())


def test_reload_and_key_switch_wait_for_a_write(env, monkeypatch):
    async def go():
        app = make_app(env, "full", monkeypatch)
        notices = record_notices(app, monkeypatch)
        async with app.run_test(size=(150, 46)) as pilot:
            await loaded(app, pilot)
            gen = app.load_gen
            app.writing = True
            app.action_reload()
            await pilot.pause(0.2)
            assert app.load_gen == gen and any(t == "Busy" for _, _, t in notices)
            app.writing = False

    asyncio.run(go())


# ---- values checked before anything is sent ------------------------------------------------


@pytest.mark.parametrize("uri", [
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=10",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=0",
    "otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP&counter=4294967296",
    "otpauth://totp/a%1Bb?secret=JBSWY3DPEHPK3PXP",
])
def test_otpauth_values_the_key_cannot_store(uri):
    with pytest.raises(ValueError) as e:
        ykcore.parse_otpauth(uri)
    assert "JBSWY3DP" not in str(e.value)


def test_chalresp_base32_key_is_sent_as_ykman_reads_it():
    req = ykcore.OtpRequest(slot=2, kind="chalresp", key="JBSW-Y3DP-EHPK-3PXP")
    assert ykcore.validate_otp_request(req) == ""
    assert ykcore.otp_program_action(req).lines[0] == "JBSWY3DPEHPK3PXP"


def test_self_signed_replacement_removes_the_old_certificate_first():
    req = ykcore.PivKeyRequest(slot="9A", cert="self", subject="CN=x", remove_old_cert=True)
    steps = [" ".join(s.args[:3]) for s in ykcore.piv_key_steps(req, ykcore.PivAuth(False),
                                                                 "/tmp/x")]
    assert steps == ["piv keys generate", "piv certificates delete",
                     "piv certificates generate"]


def test_subject_with_an_escaped_comma():
    assert ykcore.validate_piv_subject("CN=Doe\\, John,O=Example") == ""
    assert ykcore.validate_piv_subject("CN=Doe, John") != ""


@pytest.mark.parametrize(("err", "msg"), [
    ("Enter PIN: Error: Wrong PIN, 2 tries left.", "Wrong PIN, 2 tries left."),
    ("ERROR: Something broke", "Something broke"),
    ("Error: plain", "plain"),
])
def test_error_messages_without_prompts(err, msg):
    assert ykcore.RunResult([], 1, "", err, 0).message() == msg


def test_keys_without_serials_are_told_apart():
    devs = ykcore.parse_list("YubiKey 5 NFC (5.4.3) [OTP+FIDO+CCID]\n"
                             "YubiKey 5 NFC (5.4.3) [OTP+FIDO+CCID]\n")
    assert len({d.key for d in devs}) == 2


def test_quit_stops_a_waiting_ykman(tmp_path):
    sleeper = tmp_path / "ykman"
    sleeper.write_text("#!/bin/sh\nsleep 30\n")
    sleeper.chmod(0o755)
    yk = ykcore.Ykman(str(sleeper))
    result = {}
    t = threading.Thread(target=lambda: result.update(r=yk.run("oath", "accounts", "code")))
    started = time.monotonic()
    t.start()
    time.sleep(0.5)
    yk.kill()
    t.join(5)
    assert not t.is_alive() and time.monotonic() - started < 5
    assert result["r"].rc == 125
    assert yk.run("list").rc == 125  # nothing new starts after quit


def test_wrong_oath_password_is_reported_once(env, monkeypatch):
    async def go():
        app = make_app(env, "locked", monkeypatch)
        notices = record_notices(app, monkeypatch)
        async with app.run_test(size=(150, 46)) as pilot:
            await loaded(app, pilot)
            await pilot.pause(0.5)
            app.state.oath_password = "wrong"
            app.unlock_oath_worker("wrong")
            await pilot.pause(1.5)
            assert len([n for n in notices if n[1] == "error"]) == 1

    asyncio.run(go())


# ---- advisories --------------------------------------------------------------------------


PAGE = """<html><body><h1>Security Advisory YSA-2099-01 - Test issue</h1>
<p>Published Date: 2099-01-01</p><h2>Summary</h2><p>A test.</p>
<h2>Affected Products</h2><p>YubiKey 5 Series: 5.4.0 to 5.4.2; FIPS Series: 5.4.2;
CSPN Series: {cspn}</p><h2>Mitigation</h2><p>Update.</p><h2>Timeline</h2></body></html>"""


def test_short_product_names_in_a_list_are_read():
    adv = ykcore.parse_advisory_page("YSA-2099-01", "https://x", PAGE.format(cspn="5.4.2"))
    fams = {r["family"] for r in adv.affected}
    assert adv.kind == "firmware" and {"yk5", "yk5_fips", "yk5_cspn"} <= fams


def test_unreadable_product_line_goes_to_review():
    adv = ykcore.parse_advisory_page("YSA-2099-01", "https://x",
                                     PAGE.format(cspn="see 5.4.2 notes (5.4.3?)"))
    assert adv.kind in ("firmware", "unknown")
    if adv.kind == "firmware":  # read after all: then every line is covered
        assert "yk5_cspn" in {r["family"] for r in adv.affected}


def test_advisory_versions_must_be_text():
    raw = {"reviewed": "2099-01-01", "advisories": [{
        "id": "YSA-2099-01", "url": "https://x", "severity": 3,
        "affected": [{"family": "yk5", "through": 5.4}]}]}
    problems = " ".join(ykcore.validate_advisory_json(raw))
    assert "bad version" in problems and "'severity' must be text" in problems


def test_bad_urls_raise_oserror():
    for url in ("https://exa\x01mple.com/", "https://[::1"):
        with pytest.raises(OSError):
            ykcore.fetch_url(url, "test")


def test_check_prints_its_error_after_the_report(tmp_path):
    env = dict(os.environ, KEYDASH_ADVISORIES_URL="", XDG_CONFIG_HOME=str(tmp_path),
               NO_COLOR="1")
    r = subprocess.run([sys.executable, os.path.join(ROOT, "keydash"), "--check",
                        "--ykman", str(tmp_path / "missing")], stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, text=True, env=env, timeout=60)
    lines = [ln for ln in r.stdout.splitlines() if ln.strip()]
    assert r.returncode != 0 and lines[-1].startswith("error:")
