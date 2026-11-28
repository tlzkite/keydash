# SPDX-License-Identifier: GPL-3.0-or-later
"""PIV keys and certificates, and OpenPGP touch policies."""

import asyncio
import json
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from helpers import loaded, make_app  # noqa: E402
from textual.widgets import Button, Select  # noqa: E402

import ykcore  # noqa: E402
from ykdialogs import (  # noqa: E402
    ConfirmDialog,
    InfoScreen,
    PgpTouchDialog,
    PivImportDialog,
    PivKeyDialog,
    SecretFormDialog,
)

PIN = "654321"  # the PIV PIN in the "full" scenario
CUSTOM = "00112233445566778899aabbccddeeff0011223344556677"


def key_state(env, serial="11111111"):
    with open(env["state"]) as f:
        return json.load(f)[serial]


# ---- builders ----------------------------------------------------------------------------


def test_algorithms_follow_firmware():
    assert "ED25519" in ykcore.piv_algorithms("5.7.1")
    assert "ED25519" not in ykcore.piv_algorithms("5.4.3")
    assert "RSA4096" not in ykcore.piv_algorithms("5.4.3")
    assert not any(a.startswith("RSA") for a in ykcore.piv_algorithms("4.3.4"))  # ROCA
    assert "RSA1024" not in ykcore.piv_algorithms("4.4.5")  # YubiKey FIPS (4 Series)


def test_auth_lines_follow_ykman_prompts():
    # Default management key: a blank answer, so the key never goes on argv.
    assert ykcore.PivAuth(False, "", PIN).lines() == [""]
    assert ykcore.PivAuth(False, "", PIN).lines(need_pin=True) == ["", PIN]
    assert ykcore.PivAuth(False, CUSTOM, PIN).lines(need_pin=True) == [CUSTOM, PIN]
    # Stored behind the PIN: ykman asks only for the PIN.
    assert ykcore.PivAuth(True, "", PIN).lines(need_pin=True) == [PIN]


def test_key_steps():
    auth = ykcore.PivAuth(False, "", PIN)
    req = ykcore.PivKeyRequest("9E", "ECCP256", touch_policy="ALWAYS", cert="self",
                               subject="Door badge", days=30)
    gen, cert = ykcore.piv_key_steps(req, auth, "/t/pub.pem")
    assert gen.args == ["piv", "keys", "generate", "--algorithm", "ECCP256",
                        "--touch-policy", "ALWAYS", "9e", "/t/pub.pem"]
    assert gen.lines == [""]
    assert cert.args[3:6] == ["--subject", "CN=Door badge", "--valid-days"]
    assert cert.lines == ["", PIN]
    # A new key with no certificate removes the old one, which would not match.
    req = ykcore.PivKeyRequest("9A", cert="none", remove_old_cert=True)
    assert [s.args[:3] for s in ykcore.piv_key_steps(req, auth, "p")] == [
        ["piv", "keys", "generate"], ["piv", "certificates", "delete"]]
    # A certificate for the key already there: read its public key first.
    req = ykcore.PivKeyRequest("9C", "RSA2048", cert="csr", subject="CN=x",
                               csr_path="/t/x.csr", new_key=False)
    export, csr = ykcore.piv_key_steps(req, auth, "p")
    assert export.args == ["piv", "keys", "export", "9c", "p"] and export.lines == []
    assert csr.args[-1] == "/t/x.csr" and csr.lines == [PIN]
    imp = ykcore.piv_import_action("9A", "/t/a.crt", ykcore.PivAuth(True, "", PIN))
    assert "--verify" in imp.args and imp.lines == [PIN, PIN]


@pytest.mark.parametrize(
    ("req", "problem"),
    [(ykcore.PivKeyRequest("9A", subject="CN=a"), ""),
     (ykcore.PivKeyRequest("9A", subject=""), "empty"),
     (ykcore.PivKeyRequest("9A", subject="CN=a,=b"), "NAME=value"),
     (ykcore.PivKeyRequest("9A", subject="CN=a", days=0), "1 to 36500"),
     (ykcore.PivKeyRequest("9A", "X25519", subject="CN=a"), "cannot sign"),
     (ykcore.PivKeyRequest("9A", "X25519", cert="none"), ""),
     (ykcore.PivKeyRequest("9A", "ED25519", cert="none"), "cannot generate")],
)
def test_validate_request(req, problem):
    found = ykcore.validate_piv_request(req, "5.4.3" if req.algorithm == "ED25519" else "5.7.1")
    assert (problem in found) if problem else found == ""


def test_cert_file_checks(tmp_path):
    pem = tmp_path / "a.crt"
    pem.write_text("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")
    assert ykcore.cert_file_problem(str(pem)) == ""
    both = tmp_path / "b.pem"
    both.write_text(pem.read_text() + "-----BEGIN PRIVATE KEY-----\n")
    assert "private key" in ykcore.cert_file_problem(str(both))
    der = tmp_path / "c.der"
    der.write_bytes(bytes([0x30, 0x82, 0x01, 0x00, 0x30, 0x82]))
    assert ykcore.cert_file_problem(str(der)) == ""
    p12 = tmp_path / "d.p12"
    p12.write_bytes(bytes([0x30, 0x82, 0x01, 0x00, 0x02, 0x01, 0x03]))
    assert "PKCS#12" in ykcore.cert_file_problem(str(p12))
    assert "not a file" in ykcore.cert_file_problem(str(tmp_path / "missing"))
    assert ykcore.validate_csr_path(str(pem)).endswith("Pick another name.")


def test_pgp_builders():
    tree = ykcore.parse_tree("Touch policies:\n  Signature key:      On (fixed)\n"
                             "  Encryption key:     Off\n  Authentication key: Cached\n")
    assert ykcore.pgp_touch_policies(tree) == {"sig": "fixed", "dec": "off", "aut": "cached"}
    a = ykcore.pgp_touch_action("dec", "cached-fixed", "12345678")
    assert a.args == ["openpgp", "keys", "set-touch", "--force", "dec", "cached-fixed"]
    assert a.lines == ["12345678"]
    assert ykcore.validate_pgp_admin_pin("123456")


# ---- in the dashboard --------------------------------------------------------------------


async def wait_for(app, pilot, cls, secs=5.0):
    """Wait until the top screen is a `cls` (a fixed pause is flaky under load)."""
    for _ in range(int(secs * 10)):
        if isinstance(app.screen, cls):
            return app.screen
        await pilot.pause(0.1)
    raise AssertionError(f"{cls.__name__} did not open; top screen is {app.screen!r}")


async def piv_tab(app, pilot):
    await loaded(app, pilot)
    app.switch_tab("piv")
    await pilot.pause(0.3)


async def credentials(app, pilot, values, wait=2.0):
    assert isinstance(app.screen, SecretFormDialog)
    for k, v in values.items():
        app.screen.query_one(f"#f-{k}").value = v
    await pilot.click("#ok")
    await pilot.pause(wait)


async def typed(app, pilot, text):
    assert isinstance(app.screen, ConfirmDialog)
    app.screen.query_one("#confirm-typed").value = text
    await pilot.pause(0.1)
    await pilot.click("#ok")
    await pilot.pause(0.4)


def select_row(app, slot_id):
    table = app.query_one("#piv-table")
    table.move_cursor(row=table.get_row_index(slot_id))


def test_generate_into_empty_slot_with_self_signed_cert(env, monkeypatch):
    # Slot and touch layouts of ykman 5.3 to 5.5 (test_ykman_versions.py covers the rest).
    monkeypatch.setenv("FAKE_YK_VERSION", "5.5.1")
    async def run():
        app = make_app(env, "full", monkeypatch)
        async with app.run_test(size=(150, 50)) as pilot:
            await piv_tab(app, pilot)
            buttons = {b.name: b for b in app.query(".action-btn").results(Button)}
            assert str(buttons["piv_generate"].label) == "Generate key"
            app.start_action("piv_generate")
            await pilot.pause(0.4)
            dlg = app.screen
            assert isinstance(dlg, PivKeyDialog)
            assert dlg.query_one("#slot", Select).value == "9E"
            dlg.query_one("#algorithm", Select).value = "ECCP256"
            dlg.query_one("#touch-policy", Select).value = "ALWAYS"
            await pilot.pause(0.2)
            dlg.query_one("#subject").value = "Door badge"
            await pilot.click("#ok")
            await pilot.pause(0.4)
            # Empty slot: no replace question; default management key: only the PIN.
            assert [f.id for f in app.screen.form.fields] == ["pin"]
            await credentials(app, pilot, {"pin": PIN})
            slot = key_state(env)["piv_slots"]["9E"]
            assert slot["key"] == "ECCP256" and slot["touch"] == "ALWAYS"
            assert slot["cert"]["subject"] == "CN=Door badge"
            assert "9E" in {ykcore.piv_slot_id(s.slot)
                            for s in ykcore.piv_slots(app.state.sections["piv"].tree)}
        log = open(env["log"]).read()
        assert "piv keys generate --algorithm ECCP256 --touch-policy ALWAYS 9e" in log

    asyncio.run(run())


def test_replace_key_needs_typed_slot_and_csr_is_saved(env, monkeypatch, tmp_path):
    # Slot and touch layouts of ykman 5.3 to 5.5 (test_ykman_versions.py covers the rest).
    monkeypatch.setenv("FAKE_YK_VERSION", "5.5.1")
    async def run():
        app = make_app(env, "full", monkeypatch)
        async with app.run_test(size=(150, 50)) as pilot:
            await piv_tab(app, pilot)
            select_row(app, "9A")
            await pilot.pause(0.2)
            app.start_action("piv_generate")
            await pilot.pause(0.4)
            dlg = app.screen
            assert dlg.query_one("#slot", Select).value == "9E"  # starts on a free slot
            dlg.query_one("#slot", Select).value = "9A"
            dlg.query_one("#cert", Select).value = "csr"
            await pilot.pause(0.2)
            csr = tmp_path / "alice.csr"
            dlg.query_one("#csr-path").value = str(csr)
            dlg.query_one("#subject").value = "CN=alice,O=Example Corp"
            await pilot.click("#ok")
            await pilot.pause(0.4)
            assert isinstance(app.screen, ConfirmDialog)
            assert "ECCP256 private key" in str(app.screen.body)
            await typed(app, pilot, "9A")
            await credentials(app, pilot, {"pin": PIN})
            assert isinstance(app.screen, InfoScreen) and str(csr) in str(app.screen.body)
            assert "CERTIFICATE REQUEST" in csr.read_text()
            slot = key_state(env)["piv_slots"]["9A"]
            assert slot["key"] == "RSA2048" and slot["cert"] is None  # old cert removed

    asyncio.run(run())


def test_renew_expired_certificate_keeps_the_key(env, monkeypatch):
    async def run():
        app = make_app(env, "full", monkeypatch)
        async with app.run_test(size=(150, 50)) as pilot:
            await piv_tab(app, pilot)
            select_row(app, "9C")
            await pilot.pause(0.2)
            item = next(i for i in app.menu_items("piv") if i.id == "piv_cert")
            assert item.enabled and "expired" in item.note
            app.start_action("piv_cert")
            await pilot.pause(0.4)
            dlg = app.screen
            assert isinstance(dlg, PivKeyDialog)
            assert dlg.query_one("#subject").value == "CN=alice signing"
            await pilot.click("#ok")
            await pilot.pause(0.4)
            await typed(app, pilot, "9C")  # replaces the current certificate
            await credentials(app, pilot, {"pin": PIN})
            cert = key_state(env)["piv_slots"]["9C"]["cert"]
            assert cert["key"] == "RSA2048" and cert["after"] > "2026"
            assert not any("9C" in f.text for f in app.current_findings())

    asyncio.run(run())


def test_import_checks_the_file_then_the_key(env, monkeypatch, tmp_path):
    # Slot and touch layouts of ykman 5.3 to 5.5 (test_ykman_versions.py covers the rest).
    monkeypatch.setenv("FAKE_YK_VERSION", "5.5.1")
    good = tmp_path / "9d.crt"
    good.write_text("-----BEGIN CERTIFICATE-----\nFAKECERT key=ECCP384;subject=CN=alice "
                    "enc;issuer=CN=Example CA;days=400\n-----END CERTIFICATE-----\n")
    other = tmp_path / "other-key.crt"  # (not "wrong": that is in the SECRETS list)
    other.write_text(good.read_text().replace("ECCP384", "RSA2048"))

    async def run():
        app = make_app(env, "full", monkeypatch)
        async with app.run_test(size=(150, 50)) as pilot:
            await piv_tab(app, pilot)
            select_row(app, "9D")
            await pilot.pause(0.2)
            app.start_action("piv_import")
            await pilot.pause(0.4)
            dlg = app.screen
            assert isinstance(dlg, PivImportDialog)
            assert dlg.query_one("#slot", Select).value == "9D"
            dlg.query_one("#path").value = str(tmp_path / "nope.crt")
            await pilot.click("#ok")
            await pilot.pause(0.2)
            assert "not a file" in str(dlg.query_one("#form-error").render())
            dlg.query_one("#path").value = str(other)
            await pilot.click("#ok")
            await pilot.pause(0.4)
            await credentials(app, pilot, {"pin": PIN})
            assert not os.path.exists(env["state"])  # ykman refused: nothing written

            app.start_action("piv_import")
            await pilot.pause(0.4)
            app.screen.query_one("#path").value = str(good)
            await pilot.click("#ok")
            await pilot.pause(0.4)
            await credentials(app, pilot, {"pin": PIN})
            assert key_state(env)["piv_slots"]["9D"]["cert"]["subject"] == "CN=alice enc"

    asyncio.run(run())


def test_delete_certificate_and_key_with_custom_mgmt_key(env, monkeypatch):
    # Slot and touch layouts of ykman 5.3 to 5.5 (test_ykman_versions.py covers the rest).
    monkeypatch.setenv("FAKE_YK_VERSION", "5.5.1")
    async def run():
        app = make_app(env, "custommgmt", monkeypatch)
        async with app.run_test(size=(150, 50)) as pilot:
            await piv_tab(app, pilot)
            select_row(app, "9A")
            await pilot.pause(0.2)
            app.start_action("piv_delete_cert")
            await pilot.pause(0.3)
            await typed(app, pilot, "9a")  # wrong case: still disabled
            assert isinstance(app.screen, ConfirmDialog)
            await typed(app, pilot, "9A")
            assert [f.id for f in app.screen.form.fields] == ["key"]  # no PIN needed
            await credentials(app, pilot, {"key": "ab" * 24})
            assert not os.path.exists(env["state"])  # wrong management key: nothing written
            app.start_action("piv_delete_cert")
            await pilot.pause(0.3)
            await typed(app, pilot, "9A")
            await credentials(app, pilot, {"key": CUSTOM})
            assert key_state(env)["piv_slots"]["9A"]["cert"] is None

            app.start_action("piv_delete_key")
            await pilot.pause(0.3)
            await typed(app, pilot, "9A")
            await credentials(app, pilot, {"key": CUSTOM})
            assert "9A" not in key_state(env)["piv_slots"]
            assert app.piv_selected != "9A"

    asyncio.run(run())


def test_protected_mgmt_key_asks_only_for_the_pin(env, monkeypatch):
    # Slot layout of ykman 5.3 and later (before 5.3 a slot confirm comes first).
    monkeypatch.setenv("FAKE_YK_VERSION", "5.5.1")
    async def run():
        app = make_app(env, "protected", monkeypatch)
        async with app.run_test(size=(150, 50)) as pilot:
            await piv_tab(app, pilot)
            app.start_action("piv_generate")
            await pilot.pause(0.4)
            app.screen.query_one("#cert", Select).value = "none"
            await pilot.pause(0.2)
            await pilot.click("#ok")
            await pilot.pause(0.4)
            assert [f.id for f in app.screen.form.fields] == ["pin"]
            await credentials(app, pilot, {"pin": "111111"})  # wrong PIN
            assert key_state(env)["piv_pin_tries"] == 1
            assert "9E" not in key_state(env)["piv_slots"]

    asyncio.run(run())


def test_older_firmware_cannot_delete_keys(env, monkeypatch):
    async def run():
        app = make_app(env, "two", monkeypatch, device="22222222")
        async with app.run_test(size=(150, 50)) as pilot:
            await piv_tab(app, pilot)
            items = {i.id: i for i in app.menu_items("piv")}
            assert not items["piv_delete_key"].enabled
            assert not items["piv_cert"].enabled  # no slots in use on this key
            app.start_action("piv_generate")
            await pilot.pause(0.4)
            values = {v for _, v in app.screen.query_one("#algorithm", Select)._options}
            assert "ED25519" not in values and "RSA2048" in values

    asyncio.run(run())


# ---- OpenPGP -----------------------------------------------------------------------------


def test_pgp_touch_policies(env, monkeypatch):
    # Slot and touch layouts of ykman 5.3 to 5.5 (test_ykman_versions.py covers the rest).
    monkeypatch.setenv("FAKE_YK_VERSION", "5.5.1")
    async def run():
        app = make_app(env, "full", monkeypatch)
        async with app.run_test(size=(150, 50)) as pilot:
            await loaded(app, pilot)
            app.switch_tab("openpgp")
            await pilot.pause(0.3)
            app.start_action("pgp_touch")
            await pilot.pause(0.4)
            dlg = app.screen
            assert isinstance(dlg, PgpTouchDialog)
            await pilot.click("#ok")
            await pilot.pause(0.2)
            assert "Nothing changed" in str(dlg.query_one("#form-error").render())
            dlg.query_one("#pol-dec", Select).value = "on"
            dlg.query_one("#pol-att", Select).value = "fixed"
            dlg.query_one("#admin-pin").value = "12345678"
            await pilot.pause(0.2)
            await pilot.click("#ok")
            await wait_for(app, pilot, ConfirmDialog)  # a fixed policy is permanent
            assert "attestation key" in str(app.screen.body)
            await pilot.click("#ok")
            await pilot.pause(2.0)
            touch = key_state(env)["pgp_touch"]
            assert touch["dec"] == "On" and touch["att"] == "On (fixed)"
            pgp = app.state.sections["openpgp"].tree
            assert ykcore.pgp_touch_policies(pgp)["att"] == "fixed"

            app.start_action("pgp_touch")  # the fixed one is no longer a choice
            await pilot.pause(0.4)
            assert not app.screen.query("#pol-att")
            app.screen.query_one("#pol-sig", Select).value = "off"
            app.screen.query_one("#admin-pin").value = "87654321"  # wrong
            await pilot.click("#ok")
            await pilot.pause(2.0)
            assert key_state(env)["pgp_touch"]["sig"] == "On"
            assert key_state(env)["pgp_admin_tries"] == 2

    asyncio.run(run())


def test_pgp_touch_unavailable_when_admin_pin_blocked(env, monkeypatch):
    async def run():
        app = make_app(env, "pgpblocked", monkeypatch)
        async with app.run_test(size=(150, 50)) as pilot:
            await loaded(app, pilot)
            item = next(i for i in app.menu_items("openpgp") if i.id == "pgp_touch")
            assert not item.enabled and "blocked" in item.note

    asyncio.run(run())
