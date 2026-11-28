# SPDX-License-Identifier: GPL-3.0-or-later
"""Programming OTP slots (static, challenge-response, HOTP, Yubico OTP)."""

import asyncio
import json
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from helpers import loaded, make_app  # noqa: E402

import ykcore  # noqa: E402
from ykdialogs import ConfirmDialog, InfoScreen, OtpProgramDialog, SecretFormDialog  # noqa: E402

AC = "9f8e7d6c5b4a"
PW = "Sup3rStatic!"
HOTP_KEY = "JBSWY3DPEHPK3PXP"


def R(**kw):
    return ykcore.OtpRequest(**{"slot": 2, "kind": "static", **kw})


# ---- validation and commands -------------------------------------------------------------


@pytest.mark.parametrize(
    ("req", "problem"),
    [(R(password=PW), ""), (R(password="x" * 39), "38"), (R(password=""), "empty"),
     (R(password="abc", layout="MODHEX"), "MODHEX"), (R(password="cbdef", layout="MODHEX"), ""),
     (R(password="caf\u00e9"), "ASCII"), (R(generate=True, length=0), "1 to 38"),
     (R(kind="chalresp", key="zz"), "hex"), (R(kind="chalresp", key="ab" * 21), "20 bytes"),
     (R(kind="chalresp", generate=True), ""), (R(kind="hotp", key="!!"), "base32"),
     (R(kind="yubiotp", public_id="xyz"), "modhex"), (R(kind="yubiotp"), ""),
     (R(password=PW, access_code="0102"), "12 hexadecimal"), (R(slot=3, password=PW), "1 or 2")],
)
def test_validate(req, problem):
    found = ykcore.validate_otp_request(req)
    assert (problem in found) if problem else found == ""


def test_commands_and_stdin_order():
    a = ykcore.otp_program_action(R(password=PW, access_code=AC))
    assert a.args[:3] == ["otp", "--access-code", "-"]  # access code is prompted first
    assert a.lines == [AC, PW] and PW not in a.args and "--force" in a.args
    g = ykcore.otp_program_action(R(generate=True, length=20, enter=False))
    assert "--generate" in g.args and "--no-enter" in g.args and g.lines == []
    c = ykcore.otp_program_action(R(kind="chalresp", key="ab" * 20, touch=True))
    assert "--force" not in c.args and "--touch" in c.args
    assert c.lines == ["ab" * 20, "y"]  # key, then ykman's "Program ...?" question
    cg = ykcore.otp_program_action(R(kind="chalresp", generate=True))
    assert cg.args[-3:] == ["--generate", "--force", "2"] and cg.lines == []
    h = ykcore.otp_program_action(R(kind="hotp", key="jbsw y3dp ehpk 3pxp", digits=8))
    assert h.lines == [HOTP_KEY] and "8" in h.args
    y = ykcore.otp_program_action(R(kind="yubiotp"))
    assert "--serial-public-id" in y.args and y.lines == []
    assert ykcore.otp_delete_action(1, AC).lines == [AC]
    assert ykcore.otp_swap_action().args == ["otp", "swap", "--force"]
    assert ykcore.validate_access_code(AC) == "" and ykcore.validate_access_code("01")


def test_generated_values():
    out = ("Using YubiKey serial as public ID: vvccccfiluij\n"
           "Using a randomly generated private ID: 0a0b0c0d0e0f\n"
           "Using a randomly generated secret key: " + "cd" * 16 + "\n")
    assert ykcore.otp_generated_values(out) == [
        ("Public ID", "vvccccfiluij"), ("Private ID", "0a0b0c0d0e0f"), ("Secret key", "cd" * 16)]


# ---- in the dashboard ------------------------------------------------------------------------


def otp_state(env, serial="11111111"):
    with open(env["state"]) as f:
        return json.load(f)[serial]["otp"]


async def open_program(app, pilot, slot):
    app.start_action(f"otp_program_{slot}")
    await pilot.pause(0.4)
    assert isinstance(app.screen, OtpProgramDialog)
    return app.screen


async def submit(app, pilot, wait=1.5):
    await pilot.click("#ok")
    await pilot.pause(wait)


def test_static_into_empty_slot_then_replace(env, monkeypatch):
    async def run():
        app = make_app(env, "fresh", monkeypatch)
        async with app.run_test(size=(150, 50)) as pilot:
            await loaded(app, pilot)
            dlg = await open_program(app, pilot, 2)
            dlg.query_one("#password").value = PW
            dlg.query_one("#password2").value = PW + "x"
            await submit(app, pilot, 0.3)
            assert "do not match" in str(dlg.query_one("#form-error").render())
            dlg.query_one("#password2").value = PW
            await submit(app, pilot)  # empty slot: no replace question
            assert otp_state(env)["2"] == "static"
            assert app.state.otp_slots["Slot 2"] == "programmed"

            dlg = await open_program(app, pilot, 2)
            dlg.query_one("#kind").value = "hotp"
            await pilot.pause(0.2)
            dlg.query_one("#hotp-key").value = "not base32!"
            await submit(app, pilot, 0.3)
            assert "base32" in str(dlg.query_one("#form-error").render())
            dlg.query_one("#hotp-key").value = HOTP_KEY
            await submit(app, pilot, 0.4)
            assert isinstance(app.screen, ConfirmDialog)  # slot 2 is programmed now
            app.screen.query_one("#confirm-typed").value = "Slot 2"
            await pilot.pause(0.1)
            await submit(app, pilot)
            assert otp_state(env)["2"] == "hotp"

    asyncio.run(run())


def test_generated_values_are_shown_once(env, monkeypatch):
    async def run():
        app = make_app(env, "fresh", monkeypatch)
        async with app.run_test(size=(150, 50)) as pilot:
            await loaded(app, pilot)
            dlg = await open_program(app, pilot, 2)
            dlg.query_one("#kind").value = "chalresp"
            await pilot.pause(0.2)
            await submit(app, pilot)
            assert isinstance(app.screen, InfoScreen)
            assert "ab" * 20 in str(app.screen.body)
            await pilot.press("escape")
            await pilot.pause(0.2)

            dlg = await open_program(app, pilot, 1)  # slot 1 holds Yubico OTP already
            dlg.query_one("#kind").value = "yubiotp"
            await pilot.pause(0.2)
            await submit(app, pilot, 0.4)
            app.screen.query_one("#confirm-typed").value = "Slot 1"
            await pilot.pause(0.1)
            await submit(app, pilot)
            assert isinstance(app.screen, InfoScreen)
            body = str(app.screen.body)
            assert "vvccccfiluij" in body and "upload.yubico.com" in body

    asyncio.run(run())


def test_protected_slot_asks_for_access_code(env, monkeypatch):
    async def run():
        app = make_app(env, "otplocked", monkeypatch)
        async with app.run_test(size=(150, 50)) as pilot:
            await loaded(app, pilot)
            app.start_action("otp_delete_1")
            await pilot.pause(0.3)
            assert "factory Yubico OTP credential" in str(app.screen.body)  # slot 1
            app.screen.query_one("#confirm-typed").value = "Slot 1"
            await pilot.pause(0.1)
            await submit(app, pilot)
            assert isinstance(app.screen, SecretFormDialog)  # refused: asks for the code
            assert not os.path.exists(env["state"])  # nothing was written
            app.screen.query_one("#f-code").value = AC
            await submit(app, pilot)
            assert otp_state(env)["1"] == ""
            assert app.state.otp_slots["Slot 1"] == "empty"
        log = open(env["log"]).read()
        assert "--access-code -" in log and AC not in log

    asyncio.run(run())


def test_swap(env, monkeypatch):
    async def run():
        app = make_app(env, "fresh", monkeypatch)
        async with app.run_test(size=(150, 50)) as pilot:
            await loaded(app, pilot)
            app.start_action("otp_swap")
            await pilot.pause(0.3)
            await submit(app, pilot)
            assert otp_state(env) == {"1": "", "2": "yubiotp"}

    asyncio.run(run())
