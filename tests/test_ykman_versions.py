# SPDX-License-Identifier: GPL-3.0-or-later
"""Output that differs between ykman releases: keydash reads each layout the same way.

The fake ykman imitates 5.5.1 by default and the layouts of ykman 5.6 and later with
FAKE_YK_VERSION=5.9.2 (written from ykman's source for those releases)."""

import asyncio
import json
import os
import subprocess
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from helpers import loaded, make_app  # noqa: E402
from textual.widgets import Select, Static  # noqa: E402

import ykcore  # noqa: E402
from ykdialogs import PgpTouchDialog  # noqa: E402

FAKE = os.path.join(HERE, "fake_ykman.py")


def fake(version, *args, scenario="full"):
    e = {k: v for k, v in os.environ.items() if not k.startswith("FAKE_YK")}
    e.update(FAKE_YK=scenario, FAKE_YK_VERSION=version)
    return subprocess.run([sys.executable, FAKE, *args], capture_output=True, text=True,
                          env=e, timeout=30)


# ---- OpenPGP touch policies ----------------------------------------------------------------


def test_touch_policies_in_both_layouts():
    old = ykcore.parse_tree(fake("5.5.1", "openpgp", "info").stdout)
    assert ykcore.pgp_touch_policies(old) == {"sig": "on", "dec": "off", "aut": "cached",
                                              "att": "off"}
    assert not ykcore.pgp_touch_per_key(old)
    new = ykcore.parse_tree(fake("5.9.2", "openpgp", "info").stdout)
    # A section per stored key; "Decryption key" is the encryption key; no attestation.
    assert ykcore.pgp_touch_policies(new) == {"sig": "on", "dec": "off", "aut": "cached"}
    assert ykcore.pgp_touch_per_key(new)
    assert new.get("Admin PIN tries remaining") == "3"


def test_touch_policy_none_and_no_stored_keys():
    tree = ykcore.parse_tree("KDF enabled:                False\n"
                             "Signature key:             \n"
                             "  Fingerprint:  0000 0000\n  Touch policy: None\n")
    assert ykcore.pgp_touch_policies(tree) == {}  # "None": the key has no touch setting
    empty = ykcore.parse_tree("KDF enabled:                False\n")
    assert ykcore.pgp_touch_policies(empty) == {} and ykcore.pgp_touch_per_key(empty)


def wait_screen(app, pilot, cls):
    async def go():
        for _ in range(40):
            if isinstance(app.screen, cls):
                return
            await pilot.pause(0.1)
        raise AssertionError(f"no {cls.__name__}")
    return go()


def test_touch_policies_with_ykman_5_9(env, monkeypatch):
    monkeypatch.setenv("FAKE_YK_VERSION", "5.9.2")

    async def run():
        app = make_app(env, "full", monkeypatch)
        async with app.run_test(size=(150, 50)) as pilot:
            await loaded(app, pilot)
            app.switch_tab("openpgp")
            await pilot.pause(0.3)
            card = str(app.query_one("#pgp-touch", Static).render())
            assert "Signature key" in card and "Cached" in card
            assert "stored keys only" in card
            app.start_action("pgp_touch")
            await wait_screen(app, pilot, PgpTouchDialog)
            await pilot.pause(0.4)
            dlg = app.screen
            assert dlg.query("#pol-sig") and dlg.query("#pol-dec") and dlg.query("#pol-aut")
            assert not dlg.query("#pol-att")  # ykman 5.6+ does not report it
            dlg.query_one("#pol-dec", Select).value = "on"
            dlg.query_one("#admin-pin").value = "12345678"
            await pilot.pause(0.2)
            await pilot.click("#ok")
            for _ in range(40):
                await pilot.pause(0.1)
                pol = ykcore.pgp_touch_policies(app.state.sections["openpgp"].tree)
                if pol.get("dec") == "on":
                    break
            assert pol == {"sig": "on", "dec": "on", "aut": "cached"}

    asyncio.run(run())


def test_no_stored_openpgp_keys_with_ykman_5_9(env, monkeypatch):
    monkeypatch.setenv("FAKE_YK_VERSION", "5.9.2")

    async def run():
        app = make_app(env, "pgpempty", monkeypatch)
        async with app.run_test(size=(150, 50)) as pilot:
            await loaded(app, pilot)
            app.switch_tab("openpgp")
            await pilot.pause(0.3)
            card = str(app.query_one("#pgp-touch", Static).render())
            assert "No OpenPGP keys are stored" in card
            item = next(i for i in app.menu_items("openpgp") if i.id == "pgp_touch")
            assert not item.enabled and "No OpenPGP keys" in item.note

    asyncio.run(run())


# ---- errors, names and FIDO2 lines ---------------------------------------------------------


@pytest.mark.parametrize("version", ["5.5.1", "5.9.2"])
def test_several_keys_hint_in_both_layouts(version):
    p = fake(version, "info", scenario="two")
    res = ykcore.RunResult(["ykman", "info"], p.returncode, p.stdout, p.stderr, 0.0)
    assert "Several keys are connected" in ykcore.hint_for(res.message())


def test_fips_protect_refusal_has_a_hint():
    msg = "YubiKey FIPS must be in FIPS approved mode prior to using --protect."
    assert "not in FIPS approved mode" in ykcore.hint_for(msg)


def test_device_as_a_value_never_reaches_ykman_without_a_serial(env):
    yk = ykcore.Ykman(env["ykman"])
    res = yk.run("oath", "accounts", "add", "--force", "--", "--device", secret="JBSWY3DP")
    assert res.rc != 0 and '"--device"' in res.message()
    with open(env["log"]) as f:
        assert "--device" not in f.read()  # ykman never ran
    # With a serial first, ykman leaves the rest alone.
    res = yk.run("oath", "accounts", "list", serial="11111111")
    assert res.rc == 0


def test_fido_lines_of_ykman_5_6_and_later():
    off = ykcore.parse_tree("CTAP2: Disabled\nPIN:   Disabled\n")
    assert not ykcore.fido_pin_set(off) and ykcore.fido2_supported(off)
    u2f = ykcore.parse_tree("CTAP2: Not supported\nPIN:   Not supported\n")
    assert not ykcore.fido2_supported(u2f) and not ykcore.fido_pin_set(u2f)
    fips4 = ykcore.parse_tree("CTAP2: Not supported\n")  # YubiKey FIPS, not approved
    assert not ykcore.fido2_supported(fips4)
    new = ykcore.parse_tree(fake("5.9.2", "fido", "info").stdout)
    assert new.get("AAGUID") and ykcore.fido2_supported(new)


def test_names_of_ykman_5_9():
    assert ykcore.device_family("YubiKey C Bio - FIDO Edition", "5.7.2") == "bio"
    assert ykcore.device_family("YubiKey C Bio - Multi-protocol Edition", "5.7.2") == "bio"
    assert ykcore.device_family("YubiKey 5 NFC - Enhanced PIN", "5.7.4") == "yk5"
    adv = ykcore.Advisory(id="YSA-X", cves=[], published="", title="t", severity="Low",
                          cvss="", url="u", apps=[], fixed_in="", when="", action="",
                          affected=[{"family": "yk5", "names": ["YubiKey 5 NFC"],
                                     "from": "5.0.0", "through": "5.9.9"}])
    assert adv.matches("YubiKey 5 NFC - Enhanced PIN", "5.7.4")
    assert not adv.matches("YubiKey 5C - Enhanced PIN", "5.7.4")


def test_version_line():
    assert "5.9.2" in fake("5.9.2", "--version").stdout


# ---- ykman before 5.3 and 5.5 (Ubuntu 24.04 ships 5.2.1) -----------------------------------


def test_otp_row_and_fido_sentences_of_ykman_5_2():
    info = ykcore.parse_info(fake("5.2.1", "info").stdout)
    assert info.app_state(ykcore.APP_OTP, "USB") == "Enabled"  # the row says "OTP"
    for line, pin, retries in (("PIN is set, with 8 attempt(s) remaining.", True, 8),
                               ("PIN is set, but has been blocked.", True, 0),
                               ("PIN is not set.", False, None)):
        tree = ykcore.parse_tree(line + "\n")
        assert ykcore.fido_pin_set(tree) is pin and ykcore.fido_pin_retries(tree) == retries
        assert ykcore.fido2_supported(tree)
    u2f = ykcore.parse_tree("PIN is not supported.\n")
    assert not ykcore.fido2_supported(u2f)
    fips4 = ykcore.parse_tree("FIPS Approved Mode: No\n")
    assert not ykcore.fido2_supported(fips4)


def test_piv_slots_of_ykman_5_2():
    slots = ykcore.piv_slots(ykcore.parse_tree(fake("5.2.1", "piv", "info").stdout))
    assert slots and all(s.key_type and s.subject for s in slots)  # cert slots, with keys


def test_old_command_names_are_refused_before_ykman_5_5(env, monkeypatch):
    monkeypatch.setenv("FAKE_YK_VERSION", "5.2.1")
    yk = ykcore.Ykman(env["ykman"])
    assert yk.version() == (5, 2, 1) and yk.older_than(5, 5)
    res = yk.run("oath", "accounts", "code", "-s", "--", "mode", serial="11111111")
    assert res.rc == 2 and "old command" in res.message()
    res = yk.run("oath", "accounts", "rename", "--force", "--", "oath", "list",
                 serial="11111111")
    assert res.rc == 2 and '"oath list"' in res.message()
    assert ykcore.old_alias_in(["config", "mode"]) == ""
    monkeypatch.setenv("FAKE_YK_VERSION", "5.5.1")
    newer = ykcore.Ykman(env["ykman"])
    assert not newer.older_than(5, 5)
    assert newer.run("oath", "accounts", "code", "-s", "--", "mode",
                     serial="11111111").rc != 2


def test_missing_serial_message_of_ykman_5_2(env, monkeypatch):
    monkeypatch.setenv("FAKE_YK_VERSION", "5.2.1")
    res = ykcore.Ykman(env["ykman"]).run("info", serial="44444444")
    assert "Failed connecting to a YubiKey with that serial" in res.message()
    assert "Traceback" not in res.message()


def test_protect_keeps_the_management_key_type():
    a = ykcore.piv_protect_mgmt_action("654321", False, None, algorithm="AES192")
    assert a.args[a.args.index("--algorithm") + 1] == "AES192"
    assert a.lines == ["654321"]


def test_key_types_and_delete_follow_the_ykman_version():
    assert "RSA4096" in ykcore.piv_algorithms("5.7.1", ykman=(5, 5, 1))
    assert "RSA4096" not in ykcore.piv_algorithms("5.7.1", ykman=(5, 2, 1))
    assert "RSA2048" in ykcore.piv_algorithms("5.7.1", ykman=(5, 2, 1))
    assert "RSA4096" in ykcore.piv_algorithms("5.7.1")  # version unknown: no limit


def test_dashboard_with_ykman_5_2(env, monkeypatch):
    monkeypatch.setenv("FAKE_YK_VERSION", "5.2.1")

    async def run():
        app = make_app(env, "full", monkeypatch)
        async with app.run_test(size=(150, 50)) as pilot:
            await loaded(app, pilot)
            st = app.state
            assert st.sections["otp"].tree is not None  # OTP was found and read
            assert ykcore.fido_pin_set(st.sections["fido"].tree)
            ids = {i.id: i for i in app.menu_items("piv")}
            assert not ids["piv_delete_key"].enabled
            assert "ykman 5.3" in ids["piv_delete_key"].note

    asyncio.run(run())


def test_generating_into_a_slot_without_certificate_asks_before_ykman_5_3(env, monkeypatch):
    """Slot 9D holds a key but no certificate; ykman 5.2 does not list it at all."""
    monkeypatch.setenv("FAKE_YK_VERSION", "5.2.1")
    from ykdialogs import ConfirmDialog, PivKeyDialog

    async def run():
        app = make_app(env, "full", monkeypatch)
        async with app.run_test(size=(150, 50)) as pilot:
            await loaded(app, pilot)
            app.switch_tab("piv")
            await pilot.pause(0.3)
            app.start_action("piv_generate")
            await wait_screen(app, pilot, PivKeyDialog)
            await pilot.pause(0.4)
            app.screen.query_one("#slot", Select).value = "9D"
            app.screen.query_one("#algorithm", Select).value = "ECCP256"
            await pilot.pause(0.2)
            await pilot.click("#ok")
            await wait_screen(app, pilot, ConfirmDialog)
            assert "this ykman (before 5.3)" in str(app.screen.body)
            assert app.screen.typed == "9D"
            # Finish the write on the 5.2.1 layout: typed slot, then the PIN.
            from ykdialogs import SecretFormDialog

            app.screen.query_one("#confirm-typed").value = "9D"
            await pilot.pause(0.1)
            await pilot.click("#ok")
            await wait_screen(app, pilot, SecretFormDialog)
            for f in app.screen.form.fields:
                app.screen.query_one(f"#f-{f.id}").value = "654321" if f.id == "pin" else ""
            await pilot.click("#ok")
            for _ in range(40):
                await pilot.pause(0.1)
                state = json.loads(open(env["state"]).read())["11111111"]["piv_slots"]
                if state["9D"]["key"] == "ECCP256" and state["9D"].get("cert"):
                    break
            assert state["9D"]["key"] == "ECCP256" and state["9D"]["cert"]

    asyncio.run(run())


def test_ykman_is_pointed_at_the_system_pcscd_socket(monkeypatch, tmp_path):
    sock = tmp_path / "pcscd.comm"
    sock.write_text("")
    monkeypatch.setattr(ykcore, "SYSTEM_PCSCD_SOCKETS", (str(tmp_path / "none"), str(sock)))
    monkeypatch.delenv("PCSCLITE_CSOCK_NAME", raising=False)
    assert ykcore.ykman_env()["PCSCLITE_CSOCK_NAME"] == str(sock)
    monkeypatch.setenv("PCSCLITE_CSOCK_NAME", "/elsewhere")  # the user's choice wins
    assert ykcore.ykman_env()["PCSCLITE_CSOCK_NAME"] == "/elsewhere"
    monkeypatch.delenv("PCSCLITE_CSOCK_NAME")
    monkeypatch.setattr(ykcore, "SYSTEM_PCSCD_SOCKETS", (str(tmp_path / "none"),))
    assert "PCSCLITE_CSOCK_NAME" not in ykcore.ykman_env()


def test_pc_sc_not_available_is_the_reason_shown():
    err = ("WARNING: PC/SC not available. Smart card (CCID) protocols will not function.\n"
           "ERROR: Failed connecting to a YubiKey with serial: 1.\n")
    res = ykcore.RunResult(["ykman"], 1, "", err, 0.0)
    assert res.message().startswith("PC/SC not available")
    assert "pcscd" in ykcore.hint_for(res.message())


def test_a_real_error_beats_the_pc_sc_warning():
    err = ("WARNING: PC/SC not available. Smart card (CCID) protocols will not function.\n"
           "ERROR: Unable to list devices for connection\n"
           "Enter your current PIN: ERROR: Wrong PIN, 7 attempts remaining.\n")
    assert ykcore.RunResult(["ykman"], 1, "", err, 0.0).message() == \
        "Wrong PIN, 7 attempts remaining."


def test_full_help_never_reaches_ykman(env):
    res = ykcore.Ykman(env["ykman"]).run("oath", "accounts", "delete", "--force", "--",
                                         "--full-help", serial="11111111")
    assert res.rc == 2 and '"--full-help"' in res.message()
    with open(env["log"]) as f:
        assert "--full-help" not in f.read()


def test_version_is_read_once_even_when_asked_twice_at_once(env, monkeypatch):
    import threading

    monkeypatch.setenv("FAKE_YK_VERSION", "5.2.1")
    yk = ykcore.Ykman(env["ykman"])
    got = []
    threads = [threading.Thread(target=lambda: got.append(yk.version())) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert got == [(5, 2, 1)] * 4
    assert open(env["log"]).read().count("--version") == 1


def test_no_touch_block_on_old_ykman_is_not_the_per_key_layout():
    no_touch = ykcore.parse_tree("OpenPGP version: 2.0\nKDF enabled: False\n")
    assert not ykcore.pgp_touch_per_key(no_touch, (5, 5, 1))  # a NEO: no touch support
    assert ykcore.pgp_touch_per_key(no_touch, (5, 9, 2))  # newer ykman: no keys stored


def test_lower_case_fido_values_of_ykman_5_3_and_5_4():
    t = ykcore.parse_tree(fake("5.4.0", "fido", "info", scenario="fresh").stdout)
    assert t.get("PIN") == "not set" and not ykcore.fido_pin_set(t) and ykcore.fido2_supported(t)
    assert not ykcore.fido2_supported(ykcore.parse_tree("PIN: not supported\n"))
    assert ykcore.fido_pin_retries(ykcore.parse_tree("PIN: blocked\n")) == 0


def test_ykman_runs_with_the_socket_setting(env, monkeypatch, tmp_path):
    sock = tmp_path / "pcscd.comm"
    sock.write_text("")
    log = tmp_path / "envlog"
    monkeypatch.setattr(ykcore, "SYSTEM_PCSCD_SOCKETS", (str(sock),))
    monkeypatch.delenv("PCSCLITE_CSOCK_NAME", raising=False)
    monkeypatch.setenv("FAKE_YK_ENVLOG", str(log))
    yk = ykcore.Ykman(env["ykman"])
    yk.version()
    yk.run("list")
    assert log.read_text().split() == [str(sock), str(sock)]  # version() and run()
