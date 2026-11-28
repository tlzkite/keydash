# SPDX-License-Identifier: GPL-3.0-or-later
"""The authenticity check: attestation chains, the FIDO2 path, the PIV fallback, and
Yubico's certificate files. Uses a made-up hierarchy (genuine_helpers.py)."""

import os
import shutil
import sys
from dataclasses import dataclass

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from genuine_helpers import (  # noqa: E402
    FakeCtap,
    FakeDevice,
    default_signer,
    make_cert,
    make_pki,
    new_key,
    pem,
    piv_files,
    write_signed_pki,
)

import ykgenuine  # noqa: E402

ROOT = os.path.dirname(HERE)


@pytest.fixture
def pki(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    t = make_pki(str(tmp_path / "data" / "keydash" / "pki"))
    loaded = ykgenuine.load_pki()
    assert loaded.origin == "bundled + local" and not loaded.error
    return t, loaded


def check(pki_pair, ctap, pin=None, devices=None):
    _, loaded = pki_pair
    return ykgenuine.fido_check(loaded, pin, devices=devices or (lambda: [FakeDevice()]),
                                ctap_for=ctap)


# ---- Yubico's certificate files ------------------------------------------------------------


def test_the_shipped_files_are_yubicos_roots_and_intermediates(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "none"))
    p = ykgenuine.load_pki()
    assert p.origin == "bundled" and not p.error
    names = {ykgenuine.name_of(c) for c in p.roots}
    assert {"Yubico Attestation Root 1", "Yubico FIDO Root CA Serial 450203556",
            "Yubico PIV Root CA Serial 263751", "Yubico U2F Root CA Serial 457200631"} <= names
    inter = {ykgenuine.name_of(c) for c in p.intermediates}
    assert "Yubico FIDO Attestation B 1" in inter and "Yubico PIV Attestation B 1" in inter


def test_unusable_local_files_fall_back_to_the_shipped_ones(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    local = tmp_path / "data" / "keydash" / "pki"
    local.mkdir(parents=True)
    (local / "yubico-ca-certs.txt").write_text("no certificates here")
    p = ykgenuine.load_pki()
    assert p.origin == "bundled" and len(p.roots) >= 5


def test_check_pki_refuses_what_is_not_a_root_set():
    t = make_pki()
    ok, problem = ykgenuine.check_pki(pem(t.root), pem(t.inter, t.fido_ca))
    assert not problem and len(ok.roots) == 1 and len(ok.intermediates) == 2
    assert "no root" in ykgenuine.check_pki("", "")[1]
    assert "not a self-signed root" in ykgenuine.check_pki(pem(t.inter), "")[1]
    stray = make_cert("Stray CA", new_key())
    _, problem = ykgenuine.check_pki(pem(t.root), pem(make_cert("Other", new_key(), stray,
                                                                 None)))
    assert "does not chain" in problem


# ---- FIDO2 ---------------------------------------------------------------------------------


def test_a_genuine_key_chains_to_the_root(pki):
    ctap = FakeCtap(pki[0])
    v = check(pki, ctap)
    assert v.genuine, v.detail
    assert v.method == "FIDO2"
    assert v.chain == ["Test Yubico FIDO EE Serial 1", "Test FIDO Attestation B 1",
                       "Test Attestation Intermediate B 1", "Test Attestation Root 1"]
    assert "a25342c0-3cdc-4414-8e46-f4807fca511c" in v.detail
    call = ctap.calls[0]
    assert call["options"] == {"rk": False}  # nothing is saved on the key
    assert call["rp"]["id"] == ykgenuine.RP_ID and call["pin"] is None


def test_an_attestation_from_another_ca_is_not_genuine(pki):
    other_key = new_key()
    other = make_cert("Some Other Vendor CA", other_key)
    v = check(pki, FakeCtap(pki[0], signer=(other, other_key)))
    assert not v.genuine and "Yubico root" in v.detail


def test_a_forged_signature_is_not_genuine(pki):
    ctap = FakeCtap(pki[0])
    real = ctap.make_credential

    def forged(*a, **kw):
        r = real(*a, **kw)
        r.att_stmt["sig"] = bytes(len(r.att_stmt["sig"]))  # not what the leaf signed
        return r

    ctap.make_credential = forged
    v = check(pki, ctap)
    assert not v.genuine and "does not check out" in v.detail


def test_an_expired_intermediate_is_not_genuine(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    t = make_pki()
    old = make_cert("Test FIDO Attestation B 1", t.fido_ca_key, t.inter, t.inter_key,
                    days=(-400, -1))
    folder = tmp_path / "data" / "keydash" / "pki"
    write_signed_pki(t, folder, default_signer())
    (folder / "yubico-intermediate.pem").write_text(pem(t.inter, old))
    v = ykgenuine.fido_check(ykgenuine.load_pki(), devices=lambda: [FakeDevice()],
                             ctap_for=FakeCtap(t))
    assert not v.genuine and "not valid today" in v.detail


def test_a_pin_is_asked_for_when_the_key_needs_one(pki):
    ctap = FakeCtap(pki[0], options={"clientPin": True, "makeCredUvNotRqd": False})
    with pytest.raises(ykgenuine.NeedPin):
        check(pki, ctap)
    assert not ctap.calls  # asked before touching the key
    # Keys that allow credentials without the PIN are checked without asking.
    v = check(pki, FakeCtap(pki[0], options={"clientPin": True, "makeCredUvNotRqd": True}))
    assert v.genuine


def test_a_pin_required_error_asks_for_the_pin(pki):
    with pytest.raises(ykgenuine.NeedPin):
        check(pki, FakeCtap(pki[0], want_pin=True))


def test_fido_errors_become_a_reason(pki):
    from fido2.ctap import CtapError

    # No touch, a wrong PIN: the check could not run; that says nothing about the key.
    with pytest.raises(ykgenuine.CannotCheck, match="not touched in time"):
        check(pki, FakeCtap(pki[0], error=CtapError.ERR.USER_ACTION_TIMEOUT))
    with pytest.raises(ykgenuine.CannotCheck, match="not touched in time"):
        check(pki, FakeCtap(pki[0], error=CtapError.ERR.OPERATION_DENIED))  # firmware 5.7
    with pytest.raises(ykgenuine.CannotCheck, match="not touched in time"):
        check(pki, FakeCtap(pki[0], error=CtapError.ERR.ACTION_TIMEOUT))  # firmware 5.2
    with pytest.raises(ykgenuine.CannotCheck, match="PIN is wrong"):
        check(pki, FakeCtap(pki[0], error=CtapError.ERR.PIN_INVALID))


def test_fido_cannot_check_without_exactly_one_key(pki):
    with pytest.raises(ykgenuine.CannotCheck, match="no YubiKey FIDO"):
        check(pki, FakeCtap(pki[0]), devices=lambda: [])
    with pytest.raises(ykgenuine.CannotCheck, match="more than one"):
        check(pki, FakeCtap(pki[0]), devices=lambda: [FakeDevice(), FakeDevice()])

    def broken():
        raise PermissionError("no access to /dev/hidraw3")

    with pytest.raises(ykgenuine.CannotCheck, match="hidraw"):
        check(pki, FakeCtap(pki[0]), devices=broken)


def test_the_device_is_closed_afterward(pki):
    dev = FakeDevice()
    check(pki, FakeCtap(pki[0]), devices=lambda: [dev])
    assert dev.closed


# ---- PIV -----------------------------------------------------------------------------------


@dataclass
class Res:
    ok: bool
    msg: str = ""

    def message(self):
        return self.msg


def fake_run(folder, log, pin="123456"):
    """ykman for the PIV check: attestation files from `folder`, and certificate
    requests signed with folder/SLOT.key when the PIN on stdin is `pin`."""
    def run(*args, secret=None):
        log.append(args)
        if args[:4] == ("piv", "certificates", "export", "f9"):
            src = os.path.join(folder, "f9.pem")
        elif args[:3] == ("piv", "keys", "attest"):
            src = os.path.join(folder, f"{args[3]}.pem")
        elif args[:3] == ("piv", "certificates", "request"):
            return _fake_request(folder, args, secret, pin)
        else:
            return Res(False, "unexpected")
        if not os.path.exists(src):
            return Res(False, "Attestation failed.")
        shutil.copy(src, args[-1])
        return Res(True)
    return run


def _fake_request(folder, args, secret, pin):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization

    subject, slot, _pub, out = args[4], args[5], args[6], args[7]
    if secret != [pin]:
        return Res(False, "PIN verification failed, 2 tries left.")
    keyfile = os.path.join(folder, f"{slot}.key")
    if not os.path.exists(keyfile):
        return Res(False, "Signing failed.")
    with open(keyfile, "rb") as f:
        key = serialization.load_pem_private_key(f.read(), None)
    csr = (x509.CertificateSigningRequestBuilder()
           .subject_name(x509.Name.from_rfc4514_string(subject)).sign(key, hashes.SHA256()))
    with open(out, "wb") as f:
        f.write(csr.public_bytes(serialization.Encoding.PEM))
    return Res(True)


def test_piv_attestation_chains_through_slot_f9(pki, tmp_path):
    piv_files(pki[0], str(tmp_path / "piv"))
    log = []
    v = ykgenuine.piv_check(fake_run(str(tmp_path / "piv"), log), ["9a", "9c"], pki[1],
                            "123456")
    assert v.genuine and v.fresh and v.method == "PIV slot 9A", v.detail
    assert v.chain == ["YubiKey PIV Attestation 9A", "Test Yubico PIV Attestation",
                       "Test PIV Attestation B 1", "Test Attestation Intermediate B 1",
                       "Test Attestation Root 1"]
    assert log[0][:4] == ("piv", "certificates", "export", "f9")


def test_piv_skips_imported_keys(pki, tmp_path):
    piv_files(pki[0], str(tmp_path / "piv"), imported=("9a",))
    v = ykgenuine.piv_check(fake_run(str(tmp_path / "piv"), []), ["9a", "9c"], pki[1],
                            "123456")
    assert v.genuine and v.method == "PIV slot 9C"


def test_piv_without_an_attestable_key_cannot_check(pki, tmp_path):
    piv_files(pki[0], str(tmp_path / "piv"), imported=("9a", "9c"))
    with pytest.raises(ykgenuine.CannotCheck, match="imported key"):
        ykgenuine.piv_check(fake_run(str(tmp_path / "piv"), []), ["9a", "9c"], pki[1])
    with pytest.raises(ykgenuine.CannotCheck, match="no PIV slot"):
        ykgenuine.piv_check(fake_run(str(tmp_path / "piv"), []), [], pki[1])


def test_a_ca_that_only_copies_yubicos_names_is_not_genuine(pki):
    """Same subject and issuer names as Yubico's CA, but signed by someone else's key."""
    t = pki[0]
    fake_key = new_key()
    fake_ca = make_cert("Test FIDO Attestation B 1", fake_key, t.inter, fake_key)
    v = check(pki, FakeCtap(t, signer=(fake_ca, fake_key)))
    assert not v.genuine and "Yubico root" in v.detail


# ---- in the dashboard ----------------------------------------------------------------------

import asyncio  # noqa: E402

from helpers import loaded, make_app  # noqa: E402


def run_check(env, monkeypatch, scenario="full", before=None, pins=("123456",)):
    """Run the check from the dashboard. `pins` answers each PIN form in turn (None
    cancels it); returns the result screen's title and body."""
    from ykdialogs import ConfirmDialog, InfoScreen, SecretFormDialog

    async def go():
        app = make_app(env, scenario, monkeypatch)
        async with app.run_test(size=(150, 50)) as pilot:
            await loaded(app, pilot)
            if before:
                before(app)
            app.start_action("genuine")
            await pilot.pause(0.3)
            assert isinstance(app.screen, ConfirmDialog)
            await pilot.click("#ok")
            answers = list(pins)
            while True:
                for _ in range(80):
                    await pilot.pause(0.1)
                    if isinstance(app.screen, (InfoScreen, SecretFormDialog)):
                        break
                if not isinstance(app.screen, SecretFormDialog):
                    break
                form = app.screen
                answer = answers.pop(0)
                if answer is None:
                    await pilot.press("escape")
                else:
                    form.query_one("#f-pin").value = answer
                    form.query_one("#ok").press()  # a click can miss while the form settles
                for _ in range(80):  # wait for this form to close before looking again
                    await pilot.pause(0.1)
                    if app.screen is not form:
                        break
            assert isinstance(app.screen, InfoScreen)
            return app.screen.title_text, str(app.screen.body)

    return asyncio.run(go())


def test_dashboard_fido_check(env, monkeypatch, pki):
    seen = []

    def fake(p, pin=None, **kw):
        seen.append(pin)
        if pin is None:
            raise ykgenuine.NeedPin()
        return ykgenuine.Verdict(True, "FIDO2", ["Leaf", "Test Attestation Root 1"], "AAGUID x",
                                fresh=True)

    monkeypatch.setattr(ykgenuine, "fido_check", fake)
    title, body = run_check(env, monkeypatch)
    assert title == "Genuine YubiKey" and "Test Attestation Root 1" in body
    assert seen == [None, "123456"]  # asked for the PIN, then checked with it


def test_dashboard_falls_back_to_piv(env, monkeypatch, pki, tmp_path):
    piv_files(pki[0], str(tmp_path / "att"))
    monkeypatch.setenv("FAKE_YK_ATTEST", str(tmp_path / "att"))

    def no_fido(*a, **kw):
        raise ykgenuine.CannotCheck("no YubiKey FIDO interface found")

    monkeypatch.setattr(ykgenuine, "fido_check", no_fido)
    title, body = run_check(env, monkeypatch, pins=["654321"])  # the fake key's PIV PIN
    assert title == "Genuine YubiKey", body
    assert "PIV slot 9A key signed a random challenge" in body and "FIDO2 was not used" in body
    log = open(env["log"]).read()
    assert "piv certificates export f9" in log and "piv keys attest 9a" in log
    assert "piv certificates request --subject CN=keydash challenge" in log


def test_dashboard_piv_without_the_pin_says_it_is_weaker(env, monkeypatch, pki, tmp_path):
    piv_files(pki[0], str(tmp_path / "att"))
    monkeypatch.setenv("FAKE_YK_ATTEST", str(tmp_path / "att"))
    monkeypatch.setattr(ykgenuine, "fido_check", lambda *a, **kw: (_ for _ in ()).throw(
        ykgenuine.CannotCheck("no YubiKey FIDO interface found")))
    title, body = run_check(env, monkeypatch, pins=[None])
    assert title == "Yubico certificates check out", body
    assert "did not sign a fresh challenge" in body
    assert "certificates request" not in open(env["log"]).read()


def test_dashboard_piv_with_a_wrong_pin_cannot_check(env, monkeypatch, pki, tmp_path):
    piv_files(pki[0], str(tmp_path / "att"))
    monkeypatch.setenv("FAKE_YK_ATTEST", str(tmp_path / "att"))
    monkeypatch.setattr(ykgenuine, "fido_check", lambda *a, **kw: (_ for _ in ()).throw(
        ykgenuine.CannotCheck("no YubiKey FIDO interface found")))
    title, body = run_check(env, monkeypatch, pins=["999999"])
    assert title == "Could not check" and "tries left" in body, body


def test_dashboard_reports_a_failed_check(env, monkeypatch, pki):
    monkeypatch.setattr(ykgenuine, "fido_check", lambda *a, **kw: ykgenuine.Verdict(
        False, "FIDO2", ["Leaf"], "nothing signed Leaf that leads to a Yubico root"))
    title, body = run_check(env, monkeypatch)
    assert title == "Not verified" and "counterfeit" in body and "-u" in body


def test_dashboard_with_nothing_to_check_with(env, monkeypatch, pki):
    monkeypatch.setattr(ykgenuine, "fido_check", lambda *a, **kw: (_ for _ in ()).throw(
        ykgenuine.CannotCheck("no YubiKey FIDO interface found")))
    monkeypatch.delenv("FAKE_YK_ATTEST", raising=False)
    title, body = run_check(env, monkeypatch)
    assert title == "Could not check" and "FIDO2:" in body and "PIV:" in body


def test_overview_has_a_check_authenticity_button(env, monkeypatch, pki):
    from textual.widgets import Button

    from ykdialogs import ConfirmDialog

    async def go():
        app = make_app(env, "full", monkeypatch)
        async with app.run_test(size=(150, 50)) as pilot:
            await loaded(app, pilot)
            btn = next(b for b in app.query(".action-btn").results(Button)
                       if b.name == "genuine")
            assert btn.display and str(btn.label) == "Check authenticity"
            btn.press()
            await pilot.pause(0.3)
            assert isinstance(app.screen, ConfirmDialog)
            assert "attestation key" in str(app.screen.body)

    asyncio.run(go())


# ---- attacks found in review ----------------------------------------------------------------


def _genuine_piv_key(t):
    """A genuine key's F9 certificate and slot 9A attestation (with their private keys)."""
    f9k = new_key()
    f9 = make_cert("Genuine F9", f9k, t.piv_ca, t.piv_ca_key)
    s9k = new_key()
    s9a = make_cert("YubiKey PIV Attestation 9A", s9k, f9, f9k, ca=False)
    return f9, f9k, s9a, s9k


def test_a_piv_slot_key_cannot_vouch_for_a_fido_leaf(pki):
    """A counterfeit signs its FIDO leaf with a genuine key's PIV slot key and sends the
    genuine PIV certificates along in x5c: still not genuine."""
    from cryptography.hazmat.primitives import serialization

    t = pki[0]
    f9, _, s9a, s9k = _genuine_piv_key(t)

    class Counterfeit(FakeCtap):
        def make_credential(self, *a, **kw):
            r = super().make_credential(*a, **kw)
            r.att_stmt["x5c"] += [c.public_bytes(serialization.Encoding.DER) for c in (s9a, f9)]
            return r

    v = check(pki, Counterfeit(t, signer=(s9a, s9k)))
    assert not v.genuine


def test_a_fido_leaf_through_a_piv_ca_is_refused(pki):
    t = pki[0]
    v = check(pki, FakeCtap(t, signer=(t.piv_ca, t.piv_ca_key)))
    assert not v.genuine and "does not issue FIDO attestations" in v.detail


def test_path_length_limits_are_enforced(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    t = make_pki()
    import datetime as _dt

    from cryptography import x509 as _x509
    from cryptography.hazmat.primitives import hashes

    # A FIDO CA limited to no CAs below it, then a sub-CA under it: the leaf must fail.
    now = _dt.datetime.now(_dt.UTC)
    tight_key = new_key()
    tight = (_x509.CertificateBuilder().subject_name(_x509.Name([_x509.NameAttribute(
        _x509.NameOID.COMMON_NAME, "Test FIDO Attestation Tight")])).issuer_name(t.inter.subject)
        .public_key(tight_key.public_key()).serial_number(1)
        .not_valid_before(now - _dt.timedelta(days=1)).not_valid_after(now + _dt.timedelta(days=9))
        .add_extension(_x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(t.inter_key, hashes.SHA256()))
    sub_key = new_key()
    sub = make_cert("Test FIDO Sub CA", sub_key, tight, tight_key)
    pki2 = ykgenuine.Pki([t.root], [t.inter, tight, sub])
    v = ykgenuine.fido_check(pki2, devices=lambda: [FakeDevice()],
                             ctap_for=FakeCtap(t, signer=(sub, sub_key)))
    assert not v.genuine and "may not have 1 certificate authorities below it" in v.detail


def test_piv_attestation_must_be_signed_by_slot_f9(pki, tmp_path):
    """A copied F9 certificate handed back as the slot attestation is refused."""
    t = pki[0]
    f9, *_ = _genuine_piv_key(t)
    folder = tmp_path / "att"
    folder.mkdir()
    (folder / "f9.pem").write_text(pem(f9))
    (folder / "9a.pem").write_text(pem(f9))
    v = ykgenuine.piv_check(fake_run(str(folder), []), ["9a"], pki[1], "123456")
    assert not v.genuine


def test_without_the_pin_the_piv_check_asks_for_it(pki, tmp_path):
    piv_files(pki[0], str(tmp_path / "piv"))
    log = []
    with pytest.raises(ykgenuine.NeedPivPin) as e:
        ykgenuine.piv_check(fake_run(str(tmp_path / "piv"), log), ["9a"], pki[1])
    weak = e.value.verdict
    assert weak.genuine and not weak.fresh and "did not sign a fresh challenge" in weak.detail
    assert not any(a[:3] == ("piv", "certificates", "request") for a in log)


def test_the_challenge_is_random_and_signed_by_the_attested_key(pki, tmp_path):
    piv_files(pki[0], str(tmp_path / "piv"))
    log = []
    for _ in range(2):
        assert ykgenuine.piv_check(fake_run(str(tmp_path / "piv"), log), ["9a"], pki[1],
                                   "123456").fresh
    subjects = [a[4] for a in log if a[:3] == ("piv", "certificates", "request")]
    assert len(subjects) == 2 and subjects[0] != subjects[1]
    assert all(s.startswith("CN=keydash challenge ") and len(s) > 40 for s in subjects)


def test_copied_certificates_without_the_private_key_are_not_genuine(pki, tmp_path):
    """A counterfeit replays a genuine key's attestation but signs with its own key."""
    folder = tmp_path / "piv"
    piv_files(pki[0], str(folder))
    impostor = new_key()
    from cryptography.hazmat.primitives import serialization

    (folder / "9a.key").write_bytes(impostor.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    v = ykgenuine.piv_check(fake_run(str(folder), []), ["9a"], pki[1], "123456")
    assert not v.genuine and "does not match the attested key" in v.detail


def test_a_wrong_piv_pin_stops_without_trying_more_slots(pki, tmp_path):
    piv_files(pki[0], str(tmp_path / "piv"))
    log = []
    with pytest.raises(ykgenuine.CannotCheck, match="tries left"):
        ykgenuine.piv_check(fake_run(str(tmp_path / "piv"), log), ["9a", "9c"], pki[1],
                            "999999")
    assert sum(a[:3] == ("piv", "certificates", "request") for a in log) == 1


def test_a_slot_that_cannot_sign_moves_to_the_next(pki, tmp_path):
    folder = tmp_path / "piv"
    piv_files(pki[0], str(folder))
    os.remove(folder / "9a.key")  # say, an X25519 key: attested, but it cannot sign
    v = ykgenuine.piv_check(fake_run(str(folder), []), ["9a", "9c"], pki[1], "123456")
    assert v.genuine and v.fresh and v.method == "PIV slot 9C"


def test_a_malformed_extra_certificate_is_ignored(pki):
    ctap = FakeCtap(pki[0])
    real = ctap.make_credential

    def junk(*a, **kw):
        r = real(*a, **kw)
        r.att_stmt["x5c"].append(b"junk")
        return r

    ctap.make_credential = junk
    assert check(pki, ctap).genuine  # only the leaf counts; nothing crashes


def test_an_issuer_that_is_not_a_ca_is_refused(tmp_path, monkeypatch):
    t = make_pki()
    k = new_key()
    not_ca = make_cert("Test FIDO Attestation NotCA", k, t.inter, t.inter_key, ca=False)
    p = ykgenuine.Pki([t.root], [t.inter, not_ca])
    v = ykgenuine.fido_check(p, devices=lambda: [FakeDevice()],
                             ctap_for=FakeCtap(t, signer=(not_ca, k)))
    assert not v.genuine and "is not a certificate authority" in v.detail


def test_piv_attestation_not_from_f9_is_refused(pki, tmp_path):
    """Signed by a PIV-named CA from the files instead of the key's own F9."""
    t = pki[0]
    xk = new_key()
    x = make_cert("Test PIV Something", xk, t.piv_ca, t.piv_ca_key)
    f9, *_ = _genuine_piv_key(t)
    leaf = make_cert("YubiKey PIV Attestation 9A", new_key(), x, xk, ca=False)
    p = ykgenuine.Pki(pki[1].roots, pki[1].intermediates + [x])
    with pytest.raises(ValueError, match="slot F9"):
        ykgenuine.build_chain(leaf, [f9], p, "piv")


def test_the_fido_device_must_be_the_selected_key(pki):
    ctap = FakeCtap(pki[0])
    ctap.info.firmware_version = 0x050704
    _, loaded = pki
    with pytest.raises(ykgenuine.CannotCheck, match="not the selected key"):
        ykgenuine.fido_check(loaded, devices=lambda: [FakeDevice()], ctap_for=ctap,
                             firmware=(5, 4, 3))
    v = ykgenuine.fido_check(loaded, devices=lambda: [FakeDevice()], ctap_for=ctap,
                             firmware=(5, 7, 4))
    assert v.genuine


def test_an_unexpected_error_is_shown_not_fatal(env, monkeypatch, pki):
    def boom(*a, **kw):
        raise RuntimeError("something odd")

    monkeypatch.setattr(ykgenuine, "fido_check", boom)
    title, body = run_check(env, monkeypatch)
    assert title == "Could not check" and "something odd" in body


def test_quitting_cancels_a_waiting_fido_call(env, monkeypatch):
    import ykcore

    yk = ykcore.Ykman(env["ykman"])
    assert not yk.cancel.is_set()
    yk.kill()
    assert yk.cancel.is_set()  # passed to make_credential as its event


def test_save_keeps_the_signed_roots_byte_for_byte(tmp_path):
    t = make_pki()
    signer = default_signer()
    folder = tmp_path / "pki"
    roots = ("Test roots\n" + pem(t.root)).encode()
    inter = "stray header\n" + pem(t.inter) + "trailing text\n"
    ykgenuine.save_pki(roots, signer.sign(roots), inter, str(folder), keys=[signer.public])
    assert (folder / "yubico-ca-certs.txt").read_bytes() == roots  # the signature still fits
    text = (folder / "yubico-intermediate.pem").read_text(encoding="ascii")
    assert text.startswith("# Downloaded by keydash -u") and "stray" not in text
    assert not list(folder.glob(".*.tmp"))
    with pytest.raises(ValueError):
        bad = b"no certificates"
        ykgenuine.save_pki(bad, signer.sign(bad), "", str(folder), keys=[signer.public])
    with pytest.raises(ykgenuine.BadSignature):
        ykgenuine.save_pki(roots + b"\n", signer.sign(roots), inter, str(folder),
                           keys=[signer.public])
    assert (folder / "yubico-ca-certs.txt").read_bytes() == roots  # kept


def test_an_old_local_copy_does_not_hide_shipped_certificates(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    t = make_pki(str(tmp_path / "data" / "keydash" / "pki"))  # an unrelated "old" copy
    p = ykgenuine.load_pki()
    names = {ykgenuine.name_of(c) for c in p.roots}
    assert "Yubico Attestation Root 1" in names and ykgenuine.name_of(t.root) in names


def test_the_pin_path_asks_for_a_make_credential_token(pki):
    from fido2.ctap2.pin import ClientPin
    from genuine_helpers import FakeClientPin

    FakeClientPin.calls = []
    ctap = FakeCtap(pki[0], options={"clientPin": True, "makeCredUvNotRqd": False})
    v = ykgenuine.fido_check(pki[1], "123456", devices=lambda: [FakeDevice()], ctap_for=ctap,
                             client_pin_for=FakeClientPin)
    assert v.genuine
    assert FakeClientPin.calls == [("123456", ClientPin.PERMISSION.MAKE_CREDENTIAL,
                                    ykgenuine.RP_ID)]
    assert ctap.calls[0]["pin"] is not None


def test_dashboard_skips_fido_with_other_keys_plugged_in(env, monkeypatch, pki, tmp_path):
    piv_files(pki[0], str(tmp_path / "att"))
    monkeypatch.setenv("FAKE_YK_ATTEST", str(tmp_path / "att"))
    called = []
    monkeypatch.setattr(ykgenuine, "fido_check", lambda *a, **kw: called.append(1))
    title, body = run_check(env, monkeypatch, scenario="two", pins=["654321"])
    assert not called and "other keys are plugged in" in body and title == "Genuine YubiKey"


def test_dashboard_skips_fido_when_it_is_off(env, monkeypatch, pki):
    called = []
    monkeypatch.setattr(ykgenuine, "fido_check", lambda *a, **kw: called.append(1))

    def fido_off(app):
        app.state.info.apps["FIDO2"]["USB"] = "Disabled"

    title, body = run_check(env, monkeypatch, before=fido_off)
    assert not called and "FIDO2 is turned off over USB" in body


def test_dashboard_without_certificates(env, monkeypatch, pki):
    monkeypatch.setattr(ykgenuine, "load_pki", lambda: ykgenuine.Pki(error="both broken"))
    title, body = run_check(env, monkeypatch)
    assert title == "Could not check" and "both broken" in body and "-u" in body


def test_dashboard_pin_form_checks_the_length(env, monkeypatch, pki):
    from ykdialogs import ConfirmDialog, InfoScreen, SecretFormDialog

    seen = []

    def fake(p, pin=None, **kw):
        seen.append(pin)
        if pin is None:
            raise ykgenuine.NeedPin()
        return ykgenuine.Verdict(True, "FIDO2", ["Leaf", "Root"], fresh=True)

    monkeypatch.setattr(ykgenuine, "fido_check", fake)

    async def go():
        app = make_app(env, "full", monkeypatch)
        async with app.run_test(size=(150, 50)) as pilot:
            await loaded(app, pilot)
            app.start_action("genuine")
            await pilot.pause(0.3)
            assert isinstance(app.screen, ConfirmDialog)
            await pilot.click("#ok")
            for _ in range(60):
                await pilot.pause(0.1)
                if isinstance(app.screen, SecretFormDialog):
                    break
            app.screen.query_one("#f-pin").value = "12"
            await pilot.click("#ok")
            await pilot.pause(0.3)
            assert "at least 4" in str(app.screen.query_one("#form-error").render())
            assert seen == [None]
            app.screen.query_one("#f-pin").value = "123456"
            await pilot.click("#ok")
            for _ in range(60):
                await pilot.pause(0.1)
                if isinstance(app.screen, InfoScreen):
                    break
            assert seen == [None, "123456"]

    asyncio.run(go())
