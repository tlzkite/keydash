# SPDX-License-Identifier: GPL-3.0-or-later
"""Tests for reading Yubico advisory pages (ykcore.parse_advisory_page and the merge).

The pages here are short stand-ins written in the layout Yubico uses since 2024
(heading, Published Date, CVE, Summary, Affected Devices, Not Affected Devices,
Mitigation). They include the phrasings that tripped up early versions of the
parser on the real pages.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import ykcore  # noqa: E402

FIRMWARE_PAGE = """<html><head><script>var x = "Affected YubiKey 9.9.9";</script></head>
<body><nav>YubiKey 5 Series Learn more Security Key Series</nav>
<h1>Security Advisory YSA-2027-01</h1><h1>Security Advisory YSA-2027-01 &ndash;
Made Up OTP Timing Issue</h1>
<p>Published Date: 2027-02-03</p><p>Tracking IDs: YSA-2027-01</p>
<p>CVE: CVE-2027-11111</p><p>CVSS: 4.1</p>
<h2>Summary</h2><p>A moderate severity issue affects the OTP and PIV applications.</p>
<h2>Affected Devices</h2>
<ul><li>All YubiKey 5 Series versions up to and including 5.7.4. Fixed in version 5.8.0
and newer</li>
<li>YubiKey FIPS Series versions 5.4.1 through 5.7.4</li>
<li>YubiKey CSPN Series 5.4.2.</li>
<li>YubiKey Bio Series versions prior to 5.7.5</li>
<li>Security Key Series all versions prior to 5.8</li>
<li>YubiHSM 2 versions prior to 2.4.0</li></ul>
<h2>Not Affected Devices</h2>
<ul><li>YubiKey 5 Series versions 5.8.0 and newer</li><li>YubiKey 4 Series</li></ul>
<h2>How To Tell If You Are Affected</h2><p>The YubiKey is a YubiKey 5C NFC version
5.7.0.</p>
<h2>Mitigation</h2><p>Keep physical control of the key.</p>
<h2>Issue Details</h2><p>Long text.</p></body></html>
"""

NO_DASH_PAGE = """<p>Security Advisory YSA-2027-02 Security Advisory YSA-2027-02 Older Layout Title
Published Date: 2027-03-01</p><p>Summary A low severity issue.</p>
<p>Affected YubiKey 5 NFC with firmware versions 5.0.0 to 5.2.6 and 5.3.0 to 5.3.1.</p>
<p>Not affected devices YubiKey 5C</p>"""

SOFTWARE_PAGE = """<p>Security Advisory YSA-2027-03 - Library Bug Published Date: 2027-04-01</p>
<p>Not Affected Devices No Yubico hardware is affected. This does not affect any
YubiKey Series.</p><p>Affected Software The libexample package with a version prior to
1.2.3 is affected. See Issue Details.</p>"""

SDK_PAGE = """<p>Security Advisory YSA-2027-04 - SDK Bug Published Date: 2027-05-01</p>
<p>Affected products The affected component is the PKCS11 module of the YubiHSM 2 SDK.
YubiKey 5 Series, YubiKey 4 Series and Security Key Series are not impacted.</p>
<p>How to tell if you are affected ...</p>"""

VAGUE_PAGE = """<p>Security Advisory YSA-2027-05 - Something Published Date: 2027-06-01</p>
<p>Affected Devices YubiKey 5 Series, some models. Contact support.</p>
<p>Mitigation Wait.</p>"""


def rules(page, ysa="YSA-2027-01"):
    p = ykcore.parse_advisory_page(ysa, "https://example.invalid/" + ysa.lower(), page)
    return p, sorted((r["family"], tuple(sorted((k, str(v)) for k, v in r.items()
                                                if k != "family"))) for r in p.affected)


def test_modern_firmware_page():
    p, got = rules(FIRMWARE_PAGE)
    assert p.kind == "firmware"
    assert p.title == "Made Up OTP Timing Issue"
    assert p.published == "2027-02-03" and p.cves == ["CVE-2027-11111"] and p.cvss == "4.1"
    assert p.severity == "Moderate"
    assert p.mitigation.startswith("Keep physical control")
    assert got == [
        ("bio", (("before", "5.7.5"),)),
        ("security_key", (("before", "5.8"), ("from", "5.0.0"))),
        ("yk5", (("through", "5.7.4"),)),  # "Fixed in 5.8.0 and newer" is not a range
        ("yk5_cspn", (("versions", "['5.4.2']"),)),
        ("yk5_fips", (("from", "5.4.1"), ("through", "5.7.4"))),  # 5.x FIPS is yk5_fips
    ]  # nothing from the YubiHSM line, Not Affected list, or the 5.7.0 example


def test_page_without_dash_and_model_specific():
    p, got = rules(NO_DASH_PAGE, "YSA-2027-02")
    assert p.title == "Older Layout Title" and p.severity == "Low"
    assert got == [
        ("yk5", (("from", "5.0.0"), ("names", "['YubiKey 5 NFC']"), ("through", "5.2.6"))),
        ("yk5", (("from", "5.3.0"), ("names", "['YubiKey 5 NFC']"), ("through", "5.3.1"))),
    ]


def test_software_pages():
    p, _ = rules(SOFTWARE_PAGE, "YSA-2027-03")
    assert p.kind == "software" and "libexample" in p.reason
    p, _ = rules(SDK_PAGE, "YSA-2027-04")
    assert p.kind == "software" and "SDK" in p.reason


def test_vague_page_needs_review():
    p, _ = rules(VAGUE_PAGE, "YSA-2027-05")
    assert p.kind == "unknown" and p.affected == []
    p, _ = rules("<p>nothing useful here</p>", "YSA-2027-06")
    assert p.kind == "unknown"


def test_page_text_is_ascii():
    assert ykcore.page_text("<p>a &ndash; b &rsquo;c&rsquo; caf\u00e9</p>").isascii()


def index(*pages):
    return "".join(f'<a href="https://example.invalid/{i.lower()}/">{i}</a>' for i in pages)


def test_refresh_merges_and_is_repeatable():
    raw = ykcore.read_raw(ykcore.ADVISORIES_FILE)
    before = len(raw["advisories"])
    pages = {"ysa-2027-01": FIRMWARE_PAGE, "ysa-2027-03": SOFTWARE_PAGE,
             "ysa-2027-05": VAGUE_PAGE}
    known = [a["id"] for a in raw["advisories"]]

    def fetch(url):
        key = url.rstrip("/").rsplit("/", 1)[-1]
        if key not in pages:
            raise OSError("404")
        return pages[key]

    html = index(*known, "YSA-2027-01", "YSA-2027-03", "YSA-2027-05", "YSA-2027-07")
    items = ykcore.refresh_from_index(raw, html, "https://example.invalid/", "t", fetch)
    outcomes = {i.id: i.outcome for i in items}
    assert outcomes == {"YSA-2027-01": "firmware", "YSA-2027-03": "software",
                        "YSA-2027-05": "review", "YSA-2027-07": "review"}
    assert len(raw["advisories"]) == before + 1
    added = raw["advisories"][-1]
    assert added["auto"] is True and added["id"] == "YSA-2027-01"
    assert set(added["apps"]) == {"OTP", "PIV"}
    assert "YSA-2027-03" in raw["reviewed_not_firmware"]
    assert [r["id"] for r in raw["needs_review"]] == ["YSA-2027-07", "YSA-2027-05"]
    assert not ykcore.validate_advisory_json(raw)

    data = ykcore.advisories_from_json(raw)
    hit = {a.id for a in data.for_device("YubiKey 5 NFC", "5.7.1")}
    assert "YSA-2027-01" in hit
    assert "YSA-2027-01" not in {a.id for a in data.for_device("YubiKey 5 NFC", "5.8.0")}

    # A second run only retries what still needs review.
    again = ykcore.refresh_from_index(raw, html, "https://example.invalid/", "t", fetch)
    assert {i.id for i in again} == {"YSA-2027-05", "YSA-2027-07"}
    assert len(raw["advisories"]) == before + 1
