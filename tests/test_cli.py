# SPDX-License-Identifier: GPL-3.0-or-later
"""Tests for the launcher's --help, --check and --update-advisories output.

The launcher runs as a subprocess against the fake ykman from conftest.py. All
"downloads" are file:// URLs in a temp folder, so no test touches the network.
"""

import json
import os
import re
import shutil
import subprocess
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import ykcore  # noqa: E402

LAUNCHER = os.path.join(ROOT, "keydash")
BUNDLED = json.load(open(os.path.join(ROOT, "advisories.json")))  # noqa: SIM115


def run(env, *args, scenario="three", extra_env=None):
    # No download URL unless a test passes one: the tests never touch the network.
    e = dict(os.environ, FAKE_YK=scenario, NO_COLOR="1", KEYDASH_ADVISORIES_URL="",
             **(extra_env or {}))
    p = subprocess.run([sys.executable, LAUNCHER, "--ykman", env["ykman"], *args],
                       capture_output=True, text=True, env=e, timeout=60)
    return p.returncode, p.stdout, p.stderr


@pytest.fixture
def data_home(tmp_path, monkeypatch):
    home = tmp_path / "data"
    monkeypatch.setenv("XDG_DATA_HOME", str(home))
    return home


def index_page(tmp_path, extra_ids=()):
    """A stand-in for Yubico's index page: relative links, like the real one."""
    ids = [a["id"] for a in BUNDLED["advisories"]] + list(BUNDLED["reviewed_not_firmware"])
    ids += list(extra_ids)
    links = "\n".join(
        f'<a href="/support/issue-rating-system/security-advisories/{i.lower()}/">'
        f"Security advisory: {i}</a>" for i in ids)
    page = tmp_path / "index.html"
    page.write_text(f"<html><body>{links}</body></html>")
    return {"KEYDASH_ADVISORY_INDEX_URL": page.as_uri()}


def data_file(tmp_path, name, **changes):
    raw = json.loads(json.dumps(BUNDLED))
    raw.update(changes)
    path = tmp_path / name
    path.write_text(json.dumps(raw))
    return path.as_uri()


# ---- --help -------------------------------------------------------------------------


def test_help_layout(env):
    rc, out, _ = run(env, "--help")
    assert rc == 0
    lines = out.split("\n")
    assert lines[0] == "" and lines[1].startswith("keydash ")
    assert lines[2] == ""  # blank line before the description
    head = lines[3:lines.index("Usage:")]
    paragraphs = [p for p in "\n".join(head).split("\n\n") if p.strip()]
    assert len(paragraphs) == 3
    assert all(line.startswith("  ") for line in head if line)
    for opt in ("-u, --update-advisories", "--advisories-url URL", "--check"):
        assert opt in out
    order = out[out.index("Order of operations:"):]
    assert order.index("-u") < order.index("--check")


# ---- --check --------------------------------------------------------------------------


def test_check_has_two_sections(env, data_home):
    rc, out, err = run(env, "--check")
    assert rc == 0, out + err
    deps = out.index("=== DEPENDENCIES CHECK ===")
    keys = out.index("=== CONNECTED YUBIKEYS ===")
    assert deps < keys
    for label in ("ykman", "pcscd", "clipboard", "uv", "advisories"):
        assert deps < out.index(label) < keys
    assert "certs       Yubico: 5 roots, 15 intermediates (bundled copy)" in out
    for name in ("YubiKey 5 NFC", "YubiKey 5C Nano", "Security Key NFC by Yubico"):
        assert out.index(name) > keys
    assert "3 firmware advisories:" in out and "no published firmware advisories" in out
    assert "2 of 3 keys are listed in firmware advisories (4 matches)" in out


def test_check_no_keys(env, data_home):
    rc, out, _ = run(env, "--check", scenario="none")
    assert rc == 0 and "no YubiKey connected" in out.split("=== CONNECTED YUBIKEYS ===")[1]


# ---- --update-advisories ----------------------------------------------------------------
LOCAL = ("keydash", "advisories.json")


def saved(data_home):
    path = data_home.joinpath(*LOCAL)
    return json.loads(path.read_text()) if path.exists() else None


def test_update_without_url_uses_yubico(env, data_home, tmp_path):
    rc, out, err = run(env, "-u", extra_env=index_page(tmp_path))
    assert rc == 0, out + err
    assert out.index("=== ADVISORY DATA ===") < out.index("=== YUBICO.COM ===")
    assert "no download URL set yet; updating from yubico.com instead" in out
    assert "24 advisories listed" in out and "already covered" in out
    local = saved(data_home)
    assert local and local["checked"] and local["reviewed"] == BUNDLED["reviewed"]
    _, out, _ = run(env, "--check")
    assert f"checked {local['checked']} (local)" in out


def test_update_adds_new_advisories_from_their_pages(env, data_home, tmp_path):
    sys.path.insert(0, HERE)
    from test_yubico_pages import FIRMWARE_PAGE, SOFTWARE_PAGE

    pages = {"ysa-2027-01": FIRMWARE_PAGE, "ysa-2027-03": SOFTWARE_PAGE}
    for name, html in pages.items():
        (tmp_path / f"{name}.html").write_text(html)
    links = "".join(f'<a href="{(tmp_path / (n + ".html")).as_uri()}">{n.upper()}</a>'
                    for n in [*pages, "ysa-2027-09"])
    extra = index_page(tmp_path)
    page = tmp_path / "index.html"
    page.write_text(page.read_text().replace("</body>", links + "</body>"))
    rc, out, err = run(env, "-u", extra_env=extra)
    assert rc == 0, out + err
    assert "added       YSA-2027-01 key firmware: Made Up OTP Timing Issue" in out
    assert "recorded    YSA-2027-03 is not about key firmware" in out
    assert "review      YSA-2027-09 could not be read" in out
    assert re.search(r"^Started \d{4}-\d\d-\d\d \d\d:\d\d:\d\d, finished "
                     r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d \((\d+m )?\d+s\)$", out, re.M), out
    local = saved(data_home)
    assert [a["id"] for a in local["advisories"] if a.get("auto")] == ["YSA-2027-01"]
    assert [r["id"] for r in local["needs_review"]] == ["YSA-2027-09"]
    # --check now flags the new advisory on the matching fake keys, marked as parsed.
    _, out, _ = run(env, "--check")
    assert "YSA-2027-01" in out and "(read from yubico.com automatically)" in out
    assert "YSA-2027-09 could not be read automatically" in out
    assert "1 need a manual look" in out


def test_update_downloads_newer_data(env, data_home, tmp_path):
    url = data_file(tmp_path, "new.json", reviewed="2027-01-15")
    rc, out, err = run(env, "-u", "--advisories-url", url, extra_env=index_page(tmp_path))
    assert rc == 0, out + err
    assert "reviewed 2027-01-15, saved to" in out
    assert saved(data_home)["reviewed"] == "2027-01-15"
    _, out, _ = run(env, "--check")
    assert "reviewed 2027-01-15" in out and "(local)" in out
    rc, out, _ = run(env, "-u", "--advisories-url", url, extra_env=index_page(tmp_path))
    assert rc == 0 and "already up to date" in out


def test_failed_download_still_updates_from_yubico(env, data_home, tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text('{"reviewed": "2027-01-15", "advisories": [{"id": "nope"}]}')
    rc, out, err = run(env, "-u", "--advisories-url", bad.as_uri(),
                       extra_env=index_page(tmp_path))
    assert rc == 0, out + err
    assert "not valid advisory data" in out and "updating from yubico.com instead" in out
    local = saved(data_home)
    assert local["reviewed"] == BUNDLED["reviewed"] and local["checked"]
    missing = (tmp_path / "missing.json").as_uri()
    rc, out, _ = run(env, "-u", "--advisories-url", missing, extra_env=index_page(tmp_path))
    assert rc == 0 and "could not reach" in out


def test_older_download_is_ignored(env, data_home, tmp_path):
    url = data_file(tmp_path, "old.json", reviewed="2020-01-01")
    rc, out, _ = run(env, "-u", "--advisories-url", url, extra_env=index_page(tmp_path))
    assert rc == 0 and "older than the data in use" in out
    assert saved(data_home)["reviewed"] == BUNDLED["reviewed"]


def test_unreachable_yubico_changes_nothing(env, data_home, tmp_path):
    rc, out, err = run(env, "-u", extra_env={"KEYDASH_ADVISORY_INDEX_URL":
                                             (tmp_path / "missing.html").as_uri()})
    assert rc == 1 and "FAIL  index" in out and "was not changed" in err
    assert saved(data_home) is None


# ---- ykcore pieces behind -u ---------------------------------------------------------------


def test_fetch_refuses_plain_http():
    with pytest.raises(OSError, match="non-https"):
        ykcore.fetch_url("http://example.com/a.json", "t")


def test_load_best_prefers_newer_valid_copy(data_home):
    dest = data_home / "keydash" / "advisories.json"
    dest.parent.mkdir(parents=True)
    raw = json.loads(json.dumps(BUNDLED))
    raw["reviewed"] = "2099-01-01"
    dest.write_text(json.dumps(raw))
    assert ykcore.load_best_advisories().origin == "local"
    dest.write_text("{broken")
    best = ykcore.load_best_advisories()
    assert best.origin == "bundled" and not best.error
    raw["reviewed"] = "2001-01-01"
    dest.write_text(json.dumps(raw))
    assert ykcore.load_best_advisories().origin == "bundled"


def test_staleness():
    assert ykcore.AdvisoryData(reviewed="2001-01-01").is_stale()
    assert not ykcore.AdvisoryData(reviewed="2999-01-01").is_stale()
    assert not ykcore.AdvisoryData(reviewed="").is_stale()


def test_ysa_ids_normalize():
    assert ykcore.ysa_key("YSA-2020-3") == ykcore.ysa_key("ysa-2020-03") == (2020, 3)
    assert ykcore.ysa_key("CVE-2020-3") is None


def test_bundled_data_covers_every_id_in_its_own_review():
    data = ykcore.load_advisories()
    assert len(data.known_keys()) == 24


def test_list_advisories_shows_everything(env, data_home):
    rc, out, err = run(env, "--list-advisories", scenario="none")
    assert rc == 0, out + err
    assert "(bundled)" in out
    for a in BUNDLED["advisories"]:
        assert a["id"] in out and a["title"] in out
    for ysa_id in BUNDLED["reviewed_not_firmware"]:
        assert ysa_id in out
    assert f"FIRMWARE ADVISORIES ({len(BUNDLED['advisories'])})" in out
    assert "affects YubiKey 5 NFC 5.0.0 to 5.2.6" in out  # a rule limited to one model
    assert "affects YubiKey NEO before 3.5.0" in out
    assert "NEED A MANUAL LOOK" not in out


def test_list_advisories_marks_automatic_and_review_entries(env, data_home, tmp_path):
    raw = json.loads(json.dumps(BUNDLED))
    raw["reviewed"] = "2099-01-01"
    auto = json.loads(json.dumps(raw["advisories"][0]))
    auto.update(id="YSA-2099-01", title="Read by the page reader", auto=True)
    raw["advisories"].append(auto)
    raw["needs_review"] = [{"id": "YSA-2099-02", "url": "https://example.com/ysa-2099-02",
                            "title": "Odd page", "published": "", "reason": "x"}]
    path = data_home.joinpath(*LOCAL)
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps(raw))
    rc, out, _ = run(env, "--list-advisories", scenario="none")
    assert rc == 0 and "(local)" in out
    block = out[out.index("YSA-2099-01"):]
    assert "read from yubico.com automatically" in block.split("\n\n")[0]
    assert "NEED A MANUAL LOOK (1)" in out and "Odd page" in out


def test_list_advisories_with_unusable_data(env, data_home):
    path = data_home.joinpath(*LOCAL)
    path.parent.mkdir(parents=True)
    path.write_text("{broken")
    rc, out, _ = run(env, "--list-advisories", scenario="none")
    assert rc == 0 and "(bundled)" in out  # a broken local copy falls back to the shipped one


def test_not_firmware_list_is_aligned_and_linked(env, data_home):
    rc, out, _ = run(env, "--list-advisories", scenario="none")
    block = out[out.index("NOT ABOUT KEY FIRMWARE"):].splitlines()[2:]
    entries = [ln for ln in block if ln.startswith("  YSA-")]
    links = [ln for ln in block if ln.startswith("      https://")]
    assert len(entries) == len(BUNDLED["reviewed_not_firmware"]) == len(links)
    width = max(len(i) for i in BUNDLED["reviewed_not_firmware"])
    assert {ln.index(" ", 2 + width) for ln in entries} == {2 + width}  # same text column
    short = next(ln for ln in entries if ln.startswith("  YSA-2020-3 "))
    assert short[2 + width:2 + width + 2] == "  " and short[2 + width + 2] != " "
    assert block[block.index(short) + 1].endswith("/ysa-2020-02/")  # one page, two ids


def test_index_links_read_ids_in_link_text():
    import ykcore

    html = ('<a href="/support/issue-rating-system/security-advisories/ysa-2020-02/">'
            "Security advisory: YSA-2020-02, YSA-2020-3</a>"
            '<a href="http://insecure.example/ysa-2020-01/">YSA-2020-01</a>')
    links = ykcore.index_links(html, "https://www.yubico.com/support/security-advisories/")
    assert links[(2020, 3)] == links[(2020, 2)] == (
        "https://www.yubico.com/support/issue-rating-system/security-advisories/ysa-2020-02/")
    assert (2020, 1) not in links  # only https pages


def test_update_fills_in_missing_not_firmware_links():
    import ykcore

    raw = json.loads(json.dumps(BUNDLED))
    raw.pop("not_firmware_urls")
    html = "".join(f'<a href="https://www.yubico.com/x/{i.lower()}/">{i}</a>'
                   for i in raw["reviewed_not_firmware"])
    html += "".join(f"<p>{a['id']}</p>" for a in raw["advisories"])
    items = ykcore.refresh_from_index(raw, html, ykcore.DEFAULT_INDEX_URL, "test",
                                      fetch=lambda url: "")
    assert items == []
    assert set(raw["not_firmware_urls"]) == set(raw["reviewed_not_firmware"])
    assert ykcore.validate_advisory_json(raw) == []


def test_not_firmware_urls_must_be_https():
    import ykcore

    raw = json.loads(json.dumps(BUNDLED))
    raw["not_firmware_urls"]["YSA-2018-02"] = "file:///etc/passwd"
    assert any("not_firmware_urls" in p for p in ykcore.validate_advisory_json(raw))


SYSTEM_PY = "/usr/bin/python3"


def old_python():
    """A python3 without textual, as the shebang may find (skip when there is none)."""
    if not os.path.exists(SYSTEM_PY):
        if os.environ.get("CI"):
            pytest.fail(f"{SYSTEM_PY} is missing on CI")
        pytest.skip(f"no {SYSTEM_PY}")
    p = subprocess.run([SYSTEM_PY, "-c", "import textual"], capture_output=True)
    if p.returncode == 0:
        if os.environ.get("CI"):
            pytest.fail("the system python3 has textual on CI")
        pytest.skip("the system python3 has textual")
    return SYSTEM_PY


def test_every_command_reruns_on_the_uv_python(tmp_path):
    py = old_python()
    stub = tmp_path / "bin"
    stub.mkdir()
    # The stub shows the loop guard and the kept name, then its own arguments.
    (stub / "uv").write_text('#!/bin/sh\necho "$KEYDASH_UV_ENV $KEYDASH_NAME uv $*"\n')
    (stub / "uv").chmod(0o755)
    e = {"PATH": f"{stub}:/usr/bin:/bin", "HOME": str(tmp_path), "NO_COLOR": "1"}
    script = os.path.realpath(LAUNCHER)
    for args in (["-v"], ["-h"], ["--list-advisories"], ["--check"], ["-u"]):
        p = subprocess.run([py, LAUNCHER, *args], capture_output=True, text=True, env=e,
                           timeout=30)
        assert p.stdout.strip() == (f"1 keydash uv run --quiet --no-dev --project {ROOT} "
                                    f"python {script} {' '.join(args)}"), (args, p)


def test_another_python_3_15_with_textual_still_reruns(tmp_path):
    """The right version is not enough: it must be this project's own environment."""
    stub = tmp_path / "bin"
    stub.mkdir()
    (stub / "uv").write_text('#!/bin/sh\necho "uv $*"\n')
    (stub / "uv").chmod(0o755)
    e = dict(os.environ, PATH=f"{stub}:/usr/bin:/bin", NO_COLOR="1",
             UV_PROJECT_ENVIRONMENT=str(tmp_path / "elsewhere"))
    e.pop("KEYDASH_UV_ENV", None)
    p = subprocess.run([sys.executable, LAUNCHER, "-v"], capture_output=True, text=True,
                       env=e, timeout=30)
    assert p.stdout.startswith("uv run "), p.stdout + p.stderr
    # Its own environment runs it directly.
    e.pop("UV_PROJECT_ENVIRONMENT")
    p = subprocess.run([sys.executable, LAUNCHER, "-v"], capture_output=True, text=True,
                       env=e, timeout=30)
    assert "keydash 26." in p.stdout and "uv run" not in p.stdout, p.stdout + p.stderr


def test_the_real_uv_runs_it_on_python_3_15(env, tmp_path):
    py = old_python()
    link = tmp_path / "kd"
    link.symlink_to(LAUNCHER)  # started through a symlink with another name
    e = dict(os.environ, NO_COLOR="1", KEYDASH_ADVISORIES_URL="", FAKE_YK="none")
    e.pop("VIRTUAL_ENV", None)
    p = subprocess.run([py, str(link), "--check", "--ykman", env["ykman"]],
                       capture_output=True, text=True, env=e, timeout=120)
    assert "python      3.15" in p.stdout, p.stdout + p.stderr
    assert "kd --check" in p.stdout  # the name it was started as is kept


def test_missing_uv_and_a_broken_environment_are_clear_errors(tmp_path):
    py = old_python()
    e = {"PATH": "/usr/bin:/bin", "HOME": str(tmp_path), "NO_COLOR": "1"}
    if shutil.which("uv", path=e["PATH"]):
        pytest.skip("uv is installed system-wide")
    p = subprocess.run([py, LAUNCHER, "-v"], capture_output=True, text=True, env=e,
                       timeout=30)
    assert p.returncode == 4 and "uv not found" in p.stderr
    # Already re-run once and still not on 3.15 with textual: stop, never loop.
    p = subprocess.run([py, LAUNCHER, "-v"], capture_output=True, text=True,
                       env=dict(e, KEYDASH_UV_ENV="1"), timeout=30)
    assert p.returncode == 4 and "uv did not run keydash on Python 3.15" in p.stderr


# ---- -u refreshes Yubico's certificates ---------------------------------------------------


def pki_site(tmp_path, extra_root=False, broken=False):
    sys.path.insert(0, HERE)
    from genuine_helpers import make_cert, new_key, pem

    site = tmp_path / "pki-site"
    shutil.copytree(os.path.join(ROOT, "pki"), site)
    if extra_root:
        with open(site / "yubico-ca-certs.txt", "a") as f:
            f.write(pem(make_cert("Yubico Attestation Root 2", new_key())))
    if broken:
        (site / "yubico-ca-certs.txt").write_text("<html>maintenance</html>")
    return {"KEYDASH_PKI_URL": site.as_uri() + "/"}


def test_update_keeps_current_yubico_certificates(env, data_home, tmp_path):
    rc, out, err = run(env, "-u", extra_env={**index_page(tmp_path), **pki_site(tmp_path)})
    assert rc == 0, out + err
    assert "=== YUBICO CERTIFICATES ===" in out
    assert "up to date (5 roots, 15 intermediates, bundled copy)" in out
    assert not (data_home / "keydash" / "pki").exists()


def test_update_refuses_a_root_yubico_did_not_sign(env, data_home, tmp_path):
    """A root added to the download (a tampered mirror, say) breaks Yubico's signature."""
    rc, out, err = run(env, "-u", extra_env={**index_page(tmp_path),
                                             **pki_site(tmp_path, extra_root=True)})
    assert rc == 1, out + err
    assert "does not match Yubico's signature; kept the certificates in use" in out
    assert "were not updated" in err
    assert not (data_home / "keydash" / "pki").exists()


def test_update_refuses_a_broken_certificate_download(env, data_home, tmp_path):
    rc, out, err = run(env, "-u", extra_env={**index_page(tmp_path),
                                             **pki_site(tmp_path, broken=True)})
    assert rc == 1 and "does not match Yubico's signature" in out
    assert "were not updated" in err
    assert not (data_home / "keydash" / "pki").exists()


def test_update_refuses_a_download_without_its_signature(env, data_home, tmp_path):
    extra = pki_site(tmp_path)
    os.remove(tmp_path / "pki-site" / "yubico-ca-certs.txt.sig")
    rc, out, err = run(env, "-u", extra_env={**index_page(tmp_path), **extra})
    assert rc == 1 and "could not read" in out and "were not updated" in err
    assert not (data_home / "keydash" / "pki").exists()


def test_check_names_who_signed_the_certificates(env, tmp_path):
    rc, out, err = run(env, "--check")
    assert ("the 5 roots: one file (yubico-ca-certs.txt), signed 2025-02-03 by Yubico's key "
            "57A9 DEED 4C6D 962A 923B B691 816F 3ED9 9921 835E") in out
    assert ("the 15 intermediates: not PGP-signed; each one chains by X.509 signature to "
            "those roots") in out


def test_help_names_the_certificate_address():
    import ykgenuine

    p = subprocess.run([sys.executable, LAUNCHER, "-h"], capture_output=True, text=True,
                       env=dict(os.environ, NO_COLOR="1"), timeout=30)
    assert ykgenuine.PKI_BASE_URL in p.stdout and "KEYDASH_PKI_URL" in p.stdout
    assert ykgenuine.spaced(ykgenuine.YUBICO_SIGNER) in p.stdout  # the help's copy matches
    assert "KEYDASH_SIGNING_KEY_URL" in p.stdout and "gpgv" in p.stdout


def test_continuation_lines_are_indented_two_spaces(env):
    rc, out, err = run(env, "--check")
    lines = out.splitlines()
    i = next(n for n, ln in enumerate(lines) if " certs " in ln)
    text_col = lines[i].index("Yubico:")
    below = lines[i + 1]
    assert len(below) - len(below.lstrip()) == text_col + 2, below
