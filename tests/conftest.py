# SPDX-License-Identifier: GPL-3.0-or-later
"""Shared fixture for the TUI tests: a sandbox with a fake ykman and a stub wl-copy.

Nothing here touches a real key, the real clipboard, or the user's settings.
"""

import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

SECRETS = (
    "123456",
    "hunter2",
    "0000",
    "wrong",
    "4321",
    "246813",
    "13572468",
    "newpass1",
    "999999",
    "654321",
    "12345678",
    "JBSWY3DP",  # OATH secrets used in test_oath_accounts.py
    "MFRGGZDF",
    "jbsw",
    "00112233445566778899aabbccddeeff",  # configuration lock code (test_apps.py)
    "ffffffffffffffffffffffffffffffff",
    "9f8e7d6c5b4a",  # OTP access code (test_otp.py)
    "Sup3rStatic",  # static password (test_otp.py)
)


@pytest.fixture(autouse=True)
def no_real_fido_devices(monkeypatch):
    """No test may open a real FIDO device: a plugged-in YubiKey would blink."""
    try:
        from fido2.hid import CtapHidDevice
    except ImportError:
        return

    def refuse():
        raise AssertionError("a test tried to open a real FIDO device")

    monkeypatch.setattr(CtapHidDevice, "list_devices", staticmethod(refuse))


@pytest.fixture(autouse=True)
def trust_the_test_signer(monkeypatch):
    """In-process tests sign their made-up roots with a test OpenPGP key; trust it
    alongside Yubico's. keydash run as a subprocess trusts only Yubico's key."""
    from genuine_helpers import default_signer

    import ykgenuine

    monkeypatch.setattr(ykgenuine, "TRUSTED_SIGNERS",
                        ykgenuine.TRUSTED_SIGNERS | {default_signer().fpr})


@pytest.fixture
def env(tmp_path, monkeypatch):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    fake = bin_dir / "ykman"
    fake.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{HERE}/fake_ykman.py" "$@"\n')
    fake.chmod(0o755)
    clip = tmp_path / "clip.txt"
    wl = bin_dir / "wl-copy"
    wl.write_text(f'#!/bin/sh\ncat > "{clip}"\n')
    wl.chmod(0o755)
    log = tmp_path / "argv.log"
    log.write_text("")
    monkeypatch.setenv("PATH", f"{bin_dir}:{os.environ['PATH']}")
    monkeypatch.setenv("WAYLAND_DISPLAY", "fake")
    monkeypatch.delenv("DISPLAY", raising=False)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    # -u reads CVSS scores from NVD once they are 30 days old; tests never go online.
    monkeypatch.setenv("KEYDASH_NVD_URL", (tmp_path / "no-nvd").as_uri() + "/{cve}.json")
    # -u also refreshes Yubico's certificates; here it reads the shipped copies.
    from pathlib import Path

    monkeypatch.setenv("KEYDASH_PKI_URL", Path(os.path.dirname(HERE), "pki").as_uri() + "/")
    monkeypatch.setenv("KEYDASH_SIGNING_KEY_URL",
                       Path(os.path.dirname(HERE), "pki", "yubico-signing-key.asc").as_uri())
    # Every -u address points somewhere local unless a test sets its own.
    monkeypatch.setenv("KEYDASH_ADVISORIES_URL", "")
    monkeypatch.setenv("KEYDASH_ADVISORY_INDEX_URL", (tmp_path / "no-index.html").as_uri())
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    monkeypatch.setenv("FAKE_YK_LOG", str(log))
    monkeypatch.setenv("FAKE_YK_STATE", str(tmp_path / "keys.json"))
    yield {
        "ykman": str(fake),
        "clip": clip,
        "log": log,
        "cfg": tmp_path / "cfg",
        "state": tmp_path / "keys.json",
    }
    argv = log.read_text()
    assert not any(s in argv for s in SECRETS), "a secret reached ykman's command line"
