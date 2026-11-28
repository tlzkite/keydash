# SPDX-License-Identifier: GPL-3.0-or-later
"""CVSS base scores: read from NVD only, kept with their version and scorer, and
shown next to Yubico's own rating everywhere an advisory appears."""

import asyncio
import json
import os
import subprocess
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

import ykcore  # noqa: E402

BUNDLED = json.load(open(os.path.join(ROOT, "advisories.json")))  # noqa: SIM115

# The shape of NVD's CVE API 2.0 answer, trimmed to what keydash reads (values as NVD
# published them for CVE-2017-15361 on 2026-11-27).
NVD_ROCA = json.dumps({"vulnerabilities": [{"cve": {"id": "CVE-2017-15361", "metrics": {
    "cvssMetricV30": [{"source": "nvd@nist.gov", "type": "Primary", "cvssData": {
        "version": "3.0", "vectorString": "CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "baseScore": 5.9, "baseSeverity": "MEDIUM"}}],
    "cvssMetricV2": [{"source": "nvd@nist.gov", "type": "Primary", "baseSeverity": "MEDIUM",
                      "cvssData": {"version": "2.0", "vectorString":
                                   "AV:N/AC:M/Au:N/C:P/I:N/A:N", "baseScore": 4.3}}],
    "ssvcV203": [{"source": "x", "ssvcData": {}}]}}}]})


def test_nvd_scores_keep_every_version_and_source():
    scores = ykcore.parse_nvd_scores("CVE-2017-15361", NVD_ROCA)
    assert [(s["version"], s["score"], s["severity"], s["source"]) for s in scores] == [
        ("3.0", "5.9", "MEDIUM", "NIST"), ("2.0", "4.3", "MEDIUM", "NIST")]
    assert scores[1]["vector"] == "AV:N/AC:M/Au:N/C:P/I:N/A:N"
    with pytest.raises(ValueError):
        ykcore.parse_nvd_scores("CVE-1999-0001", '{"vulnerabilities": []}')


def test_newest_version_from_nist_leads():
    adv = ykcore.Advisory("YSA-2017-01", ["CVE-2017-15361"], "", "t", "", "", "https://x",
                          [], [], "", "", "",
                          scores=list(reversed(ykcore.parse_nvd_scores("CVE-2017-15361",
                                                                       NVD_ROCA))))
    assert adv.headline_score() == "CVSS 3.0: 5.9 MEDIUM (NVD, scored by NIST)"
    assert adv.score_texts() == ["CVSS 3.0: 5.9 MEDIUM (NVD, scored by NIST)",
                                 "CVSS 2.0: 4.3 MEDIUM (NVD, scored by NIST)"]
    assert adv.label == "Not rated"  # Yubico's word stays as is
    assert adv.rank == 2  # but the CVSS severity decides how prominent it is


def test_nist_leads_other_scorers_on_nvd():
    adv = ykcore.Advisory("YSA-2024-03", [], "", "t", "Moderate", "4.9", "https://x", [],
                          [], "", "", "", scores=[
                              {"source": "CISA-ADP", "version": "3.1", "score": "4.2",
                               "severity": "MEDIUM"},
                              {"source": "NIST", "version": "3.1", "score": "4.2",
                               "severity": "MEDIUM"}])
    assert adv.score_texts() == ["CVSS 3.1: 4.2 MEDIUM (NVD, scored by NIST)",
                                 "CVSS 3.1: 4.2 MEDIUM (NVD, scored by CISA-ADP)"]
    assert "4.9" not in " ".join(adv.score_texts())  # Yubico's page number is not shown
    assert adv.label == "Moderate"


def test_shipped_data_has_nvd_scores_for_every_cve():
    data = ykcore.advisories_from_json(BUNDLED)
    for a in data.advisories:
        if a.cves:
            assert any(s.get("version") for s in a.scores), a.id
    roca = next(a for a in data.advisories if a.id == "YSA-2017-01")
    assert roca.headline_score() == "CVSS 3.0: 5.9 MEDIUM (NVD, scored by NIST)"
    for a in data.advisories:
        assert all(sc["source"] != "Yubico" for sc in a.scores)


@pytest.mark.parametrize("bad", [
    {"source": "NIST", "version": "3.1", "score": "high"},
    {"source": "NIST", "version": "5.0", "score": "5.0"},
    {"source": "Yubico", "score": "2.2"},  # no CVSS version: not a usable score
    {"version": "3.1", "score": "5.0"},
    {"source": "NIST", "version": "3.1", "score": 5.0},
])
def test_bad_scores_are_refused(bad):
    raw = json.loads(json.dumps(BUNDLED))
    raw["advisories"][0]["scores"] = [bad]
    assert any("bad CVSS score" in p for p in ykcore.validate_advisory_json(raw))


def test_fill_scores_reads_missing_and_old_scores_from_nvd():
    raw = json.loads(json.dumps(BUNDLED))
    for a in raw["advisories"]:
        a["scores_checked"] = "2026-11-20"  # recent: left alone
    raw["advisories"].append({"id": "YSA-2099-01", "url": "https://x", "cves":
                              ["CVE-2017-15361"], "affected": [{"family": "yk5",
                                                                "before": "5.0.0"}]})
    old = next(a for a in raw["advisories"] if a["id"] == "YSA-2017-01")
    old["scores_checked"] = "2026-09-01"  # older than 30 days: read again
    asked = []

    def fetch(url):
        asked.append(url)
        return NVD_ROCA

    results = ykcore.fill_scores(raw, "test", fetch=fetch, pause=0, today="2026-11-27")
    assert asked == [ykcore.NVD_URL.format(cve="CVE-2017-15361")] * 2
    assert [r[0] for r in results] == ["YSA-2017-01", "YSA-2099-01"]
    assert raw["advisories"][-1]["scores_checked"] == "2026-11-27"
    assert len(raw["advisories"][-1]["scores"]) == 2
    assert ykcore.validate_advisory_json(raw) == []


def test_failed_nvd_lookup_keeps_the_scores_it_had():
    raw = json.loads(json.dumps(BUNDLED))
    roca = next(a for a in raw["advisories"] if a["id"] == "YSA-2017-01")
    roca["scores_checked"] = "2020-01-01"
    before = json.loads(json.dumps(roca["scores"]))

    def fetch(url):
        raise OSError("NVD is down")

    results = dict(ykcore.fill_scores(raw, "test", fetch=fetch, pause=0, today="2026-11-27"))
    assert "NVD is down" in results["YSA-2017-01"]
    assert roca["scores"] == before and roca["scores_checked"] == "2020-01-01"


def test_update_fills_scores_from_nvd(env, tmp_path):
    from test_yubico_pages import FIRMWARE_PAGE

    page = tmp_path / "ysa-2027-01.html"
    page.write_text(FIRMWARE_PAGE.replace("CVE-2027-11111", "CVE-2017-15361"))
    ids = [a["id"] for a in BUNDLED["advisories"]] + list(BUNDLED["reviewed_not_firmware"])
    index = tmp_path / "index.html"
    index.write_text("<html><body>" + "".join(f"<p>{i}</p>" for i in ids)
                     + f'<a href="{page.as_uri()}">YSA-2027-01</a></body></html>')
    nvd = tmp_path / "nvd"
    nvd.mkdir()
    (nvd / "CVE-2017-15361.json").write_text(NVD_ROCA)
    e = dict(os.environ, NO_COLOR="1", KEYDASH_ADVISORIES_URL="",
             XDG_DATA_HOME=str(tmp_path / "data"), KEYDASH_ADVISORY_INDEX_URL=index.as_uri(),
             KEYDASH_NVD_URL=(nvd.as_uri() + "/{cve}.json"))
    p = subprocess.run([sys.executable, os.path.join(ROOT, "keydash"), "--ykman",
                        env["ykman"], "-u"], capture_output=True, text=True, env=e, timeout=60)
    assert p.returncode == 0, p.stdout + p.stderr
    assert "YSA-2027-01: CVSS 3.0: 5.9 MEDIUM (NVD, scored by NIST)" in p.stdout
    local = json.loads((tmp_path / "data" / "keydash" / "advisories.json").read_text())
    added = next(a for a in local["advisories"] if a["id"] == "YSA-2027-01")
    assert {s["version"] for s in added["scores"] if s.get("version")} == {"3.0", "2.0"}


def test_check_and_dashboard_show_the_score(env, monkeypatch):
    e = dict(os.environ, NO_COLOR="1", KEYDASH_ADVISORIES_URL="", FAKE_YK="full")
    p = subprocess.run([sys.executable, os.path.join(ROOT, "keydash"), "--ykman",
                        env["ykman"], "--check"], capture_output=True, text=True, env=e,
                       timeout=60)
    from helpers import loaded, make_app

    import ykoverview

    async def go():
        app = make_app(env, "full", monkeypatch)
        async with app.run_test(size=(160, 50)) as pilot:
            await loaded(app, pilot)
            items = list(app.query(ykoverview.AdvisoryItem))
            assert items
            return [(i.advisory, str(i.render().renderables[0])) for i in items]

    shown = asyncio.run(go())
    for adv, head in shown:
        if adv.headline_score():
            assert adv.headline_score() in head
            assert adv.headline_score() in p.stdout
