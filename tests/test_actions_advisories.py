# SPDX-License-Identifier: GPL-3.0-or-later
"""Tests for ykcore's write-action builders, validation, and advisory matching."""

import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import ykcore  # noqa: E402

# ---- action builders: stdin lines must follow ykman's prompt order exactly ----------


def test_fido_pin_set_and_change():
    a = ykcore.fido_pin_action("4567", None)
    assert a.args == ["fido", "access", "change-pin"] and a.lines == ["4567"]
    assert a.label == "Set FIDO2 PIN"
    b = ykcore.fido_pin_action("4567", "1234")
    assert b.lines == ["1234", "4567"] and b.label == "Change FIDO2 PIN"


def test_piv_pin_and_puk():
    assert ykcore.piv_pin_action("123456", "246813").lines == ["123456", "246813"]
    assert ykcore.piv_puk_action("12345678", "87654321").args == ["piv", "access", "change-puk"]


def test_piv_mgmt_variants():
    default = ykcore.piv_protect_mgmt_action("246813", already_protected=False, current_key=None)
    assert "--protect" in default.args
    assert default.args[-2:] == ["--management-key", ykcore.PIV_DEFAULT_MGMT_KEY]
    assert default.lines == ["246813"]  # the public default key is on argv, the PIN is not
    custom = ykcore.piv_protect_mgmt_action("246813", already_protected=False,
                                            current_key="aa" * 24)
    assert "--management-key" not in custom.args and custom.lines == ["aa" * 24, "246813"]
    prot = ykcore.piv_protect_mgmt_action("246813", already_protected=True, current_key=None)
    assert prot.lines == ["246813"] and "--management-key" not in prot.args


def test_oath_password_lines():
    assert ykcore.oath_password_action("new", None).lines == ["new"]
    assert ykcore.oath_password_action("new", "old").lines == ["old", "new"]


def test_ykman_run_writes_one_line_per_prompt(tmp_path):
    fake = tmp_path / "ykman"
    fake.write_text('#!/bin/sh\nread -r a\nread -r b\necho "1=$a 2=$b"\n')
    fake.chmod(0o755)
    r = ykcore.Ykman(str(fake)).run("x", secret=["first", "second"])
    assert r.out.strip() == "1=first 2=second"


# ---- validation ------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("pin", "min_len", "ok"),
    [("1234", 4, True), ("123", 4, False), ("abcdef", 6, True), ("x" * 63, 4, True),
     ("x" * 64, 4, False), ("\u00e9" * 32, 4, False)],  # 64 bytes in UTF-8
)
def test_validate_fido_pin(pin, min_len, ok):
    assert (ykcore.validate_fido_pin(pin, min_len) == "") is ok


@pytest.mark.parametrize(
    ("code", "ok"),
    [("123456", True), ("12345678", True), ("12345", False), ("123456789", False),
     ("12\u00e9456", False)],
)
def test_validate_piv_code(code, ok):
    assert (ykcore.validate_piv_code(code, "PIN") == "") is ok


def test_validate_oath_password():
    assert ykcore.validate_oath_password("") and not ykcore.validate_oath_password("x")


# ---- findings carry fixes ------------------------------------------------------------------


def test_findings_have_fix_ids():
    fido = ykcore.parse_tree("PIN: Not set\n")
    oath = ykcore.parse_tree("Password protection: disabled\n")
    piv = ykcore.parse_tree("PIN tries remaining: 3/3\nPUK tries remaining: 3/3\n"
                            "WARNING: Using default PIN!\nWARNING: Using default PUK!\n"
                            "WARNING: Using default Management key!\n")
    fixes = {f.fix for f in ykcore.security_findings(fido, oath, piv, None) if f.fix}
    assert fixes == {"fido_pin", "oath_password", "piv_pin", "piv_puk", "piv_mgmt"}


# ---- advisories -----------------------------------------------------------------------------


def test_parse_version_and_family():
    assert ykcore.parse_version("5.7.1") == (5, 7, 1)
    assert ykcore.parse_version("5.7") == (5, 7, 0)
    assert ykcore.parse_version("") is None and ykcore.parse_version("unknown") is None
    fam = ykcore.device_family
    assert fam("YubiKey 5 NFC", "5.7.1") == "yk5"
    assert fam("YubiKey 5C NFC FIPS", "5.7.4") == "yk5_fips"
    assert fam("YubiKey FIPS (4 Series)", "4.4.5") == "fips4"
    assert fam("YubiKey Bio - FIDO Edition", "5.7.2") == "bio"
    assert fam("Security Key NFC by Yubico", "5.4.3") == "security_key"
    assert fam("Security Key C NFC by Yubico - Enterprise Edition", "5.7.4") == "security_key"
    assert fam("YubiKey 4", "4.3.1") == "yk4"
    assert fam("YubiKey NEO", "3.4.3") == "neo"


ADV = ykcore.load_advisories()


def ids(name, fw):
    return sorted(a.id for a in ADV.for_device(name, fw))


def test_advisory_data_loads():
    assert ADV.error == "" and ADV.reviewed and len(ADV.advisories) >= 8
    for a in ADV.advisories:
        assert a.url.startswith("https://") and a.affected and a.when and a.action


@pytest.mark.parametrize(
    ("name", "fw", "expected"),
    [
        ("YubiKey 5 NFC", "5.7.1", ["YSA-2025-02"]),
        ("YubiKey 5 NFC", "5.7.4", []),
        ("YubiKey 5 NFC", "5.7.0", ["YSA-2025-02"]),           # EUCLEAK fixed in 5.7.0
        ("YubiKey 5C Nano", "5.6.9", ["YSA-2024-03", "YSA-2025-02"]),
        ("YubiKey 5C Nano", "5.4.3", ["YSA-2024-02", "YSA-2024-03", "YSA-2025-02"]),
        ("YubiKey 5C Nano", "5.4.0", ["YSA-2024-02", "YSA-2024-03"]),  # 2025-02 starts at 5.4.1
        ("YubiKey 5 NFC", "5.2.6", ["YSA-2020-04", "YSA-2024-02", "YSA-2024-03"]),
        ("YubiKey 5 NFC", "5.2.7", ["YSA-2024-02", "YSA-2024-03"]),
        ("YubiKey 5C", "5.2.6", ["YSA-2024-02", "YSA-2024-03"]),  # 2020-04 is 5 NFC only
        ("YubiKey Bio - FIDO Edition", "5.7.1", ["YSA-2024-03", "YSA-2025-02"]),
        ("YubiKey Bio - FIDO Edition", "5.7.2", ["YSA-2025-02"]),
        ("YubiKey Bio - FIDO Edition", "5.6.4", ["YSA-2024-03", "YSA-2025-02"]),
        ("Security Key NFC by Yubico", "5.7.4", []),
        ("YubiKey 5 CSPN", "5.4.2", ["YSA-2024-02", "YSA-2024-03", "YSA-2025-02"]),
        ("YubiKey 4", "4.3.4", ["YSA-2017-01"]),
        ("YubiKey 4", "4.3.5", []),
        ("YubiKey FIPS (4 Series)", "4.4.4", ["YSA-2019-02"]),
        ("YubiKey FIPS (4 Series)", "4.4.5", []),
        ("YubiKey NEO", "3.4.9", ["YSA-2015-1", "YSA-2018-01"]),
        ("YubiKey NEO", "3.5.0", ["YSA-2015-1"]),
        ("YubiKey 5 NFC", "", []),  # unknown firmware: no claims
    ],
)
def test_advisory_matching(name, fw, expected):
    assert ids(name, fw) == expected


def test_advisory_labels_are_yubicos():
    by_id = {a.id: a for a in ADV.advisories}
    assert by_id["YSA-2025-02"].label == "Low"
    assert by_id["YSA-2024-03"].label == "Moderate"
    assert by_id["YSA-2017-01"].label == "Not rated"  # Yubico gave none
    cvss_only = ykcore.Advisory("YSA-2099-01", [], "", "", "", "6.1", "", [], [], "", "", "")
    # No Yubico word: "Not rated", never a word made up from a score, and not the
    # number on Yubico's page (its CVSS scores come from NVD and show beside it).
    assert cvss_only.label == "Not rated"
    assert ykcore.most_serious([by_id["YSA-2025-02"], by_id["YSA-2024-03"]]).id == "YSA-2024-03"
    assert ykcore.most_serious([]) is None


def test_advisory_file_errors(tmp_path):
    bad = tmp_path / "a.json"
    bad.write_text("{not json")
    assert "could not read" in ykcore.load_advisories(str(bad)).error
    assert ykcore.load_advisories(str(tmp_path / "missing.json")).error
    ok = tmp_path / "b.json"
    ok.write_text(json.dumps({"reviewed": "x", "advisories": []}))
    assert ykcore.load_advisories(str(ok)).advisories == []
