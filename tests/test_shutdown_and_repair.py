# SPDX-License-Identifier: GPL-3.0-or-later
"""keydash in a real pseudo-terminal: however it ends (q, a closed terminal, a kill,
a crash), a ykman call waiting for a touch must not outlive it. And -u must repair
advisory data that no longer loads."""

import json
import os
import pty
import select
import shutil
import signal
import struct
import subprocess
import sys
import threading
import time

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

DRIVER = """
import os, sys
sys.path.insert(0, {root!r})
import yktui

ykman, mode, pid_file = sys.argv[1:4]
if mode == "crash":
    mount = yktui.KeyDash.on_mount

    def on_mount(self):
        mount(self)

        seen = []

        def check():
            if os.path.exists(pid_file):
                seen.append(1)
            if len(seen) > 10:  # about 2 s into the wait, so the test sees it running
                raise RuntimeError("crash on purpose, while ykman waits")

        self.set_interval(0.2, check)

    yktui.KeyDash.on_mount = on_mount
yktui.run(ykman, None, None, "tokyo-night", "test")
"""


def alive(pid: int) -> bool:
    """Running (not gone, not a zombie waiting to be reaped)."""
    try:
        with open(f"/proc/{pid}/stat") as f:
            return f.read().rsplit(")", 1)[1].split()[0] != "Z"
    except OSError:
        return False


def wait_for(cond, secs: float) -> bool:
    end = time.monotonic() + secs
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(0.1)
    return cond()


@pytest.mark.parametrize("how", ["quit", "hangup", "terminate", "crash"])
def test_waiting_ykman_is_stopped_when_keydash_ends(env, tmp_path, how):
    import fcntl
    import termios

    driver = tmp_path / "driver.py"
    driver.write_text(DRIVER.format(root=ROOT))
    pid_file = tmp_path / "hang.pid"
    child_env = dict(os.environ, FAKE_YK="full", FAKE_YK_HANG="oath accounts code",
                     FAKE_YK_HANG_PID=str(pid_file), TERM="xterm-256color")
    pid, fd = pty.fork()
    if pid == 0:  # the child: a new session whose controlling terminal is the pty
        os.execve(sys.executable, [sys.executable, str(driver), env["ykman"], how,
                                   str(pid_file)], child_env)
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 46, 150, 0, 0))
    stop = threading.Event()

    def drain():  # keep reading, or the app blocks writing to the terminal
        while not stop.is_set():
            try:
                ready, _, _ = select.select([fd], [], [], 0.1)
                if ready:
                    os.read(fd, 65536)
            except OSError:
                return

    reader = threading.Thread(target=drain, daemon=True)
    reader.start()
    hang = None
    try:
        assert wait_for(pid_file.exists, 30), "the touch wait never started"
        time.sleep(0.3)
        hang = int(pid_file.read_text())
        assert alive(hang)
        if how == "quit":
            os.write(fd, b"q")
        elif how == "hangup":
            stop.set()
            reader.join()
            os.close(fd)  # the terminal window closes: the kernel sends SIGHUP
        elif how == "terminate":
            os.kill(pid, signal.SIGTERM)
        # "crash": the driver raises inside the app on its own.
        assert wait_for(lambda: os.waitpid(pid, os.WNOHANG)[0] != 0, 15), \
            "keydash did not exit"
        pid = 0
        assert wait_for(lambda: not alive(hang), 5), "ykman outlived keydash"
    finally:
        stop.set()
        if pid:
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)
        if hang and alive(hang):
            os.kill(hang, signal.SIGKILL)
        if how != "hangup":
            try:
                os.close(fd)
            except OSError:
                pass


# ---- -u repairs data that does not load ------------------------------------------------------


def index_page(tmp_path):
    bundled = json.load(open(os.path.join(ROOT, "advisories.json")))  # noqa: SIM115
    ids = [a["id"] for a in bundled["advisories"]] + list(bundled["reviewed_not_firmware"])
    links = "".join(f'<a href="/x/{i.lower()}/">{i}</a>' for i in ids)
    page = tmp_path / "index.html"
    page.write_text(f"<html><body>{links}</body></html>")
    return page.as_uri()


def broken_install(tmp_path):
    """A copy of keydash whose shipped advisories.json no longer loads."""
    app = tmp_path / "app"
    app.mkdir()
    for name in ("keydash", "ykcore.py", "ykgenuine.py"):
        shutil.copy(os.path.join(ROOT, name), app / name)
    shutil.copytree(os.path.join(ROOT, "pki"), app / "pki")
    (app / "advisories.json").write_text('{"reviewed": "2020-01-01", "advisories": [')
    (app / ".venv").symlink_to(os.path.join(ROOT, ".venv"))  # the copy's uv environment
    return app


def run_update(env, tmp_path, app, *args):
    e = dict(os.environ, NO_COLOR="1", KEYDASH_ADVISORIES_URL="",
             XDG_DATA_HOME=str(tmp_path / "data"),
             KEYDASH_ADVISORY_INDEX_URL=index_page(tmp_path))
    return subprocess.run([sys.executable, str(app / "keydash"), "--ykman", env["ykman"],
                           "-u", *args], capture_output=True, text=True, env=e, timeout=60)


def test_update_repairs_unusable_data_with_a_download(env, tmp_path):
    app = broken_install(tmp_path)
    good = tmp_path / "good.json"
    shutil.copy(os.path.join(ROOT, "advisories.json"), good)
    p = run_update(env, tmp_path, app, "--advisories-url", good.as_uri())
    assert p.returncode == 0, p.stdout + p.stderr
    assert "could not read" in p.stdout or "not valid" in p.stdout  # the broken data
    assert "saved to" in p.stdout
    local = json.loads((tmp_path / "data" / "keydash" / "advisories.json").read_text())
    assert local["advisories"] and local["checked"]
    # The repaired copy is what --check now uses.
    e = dict(os.environ, NO_COLOR="1", KEYDASH_ADVISORIES_URL="",
             XDG_DATA_HOME=str(tmp_path / "data"))
    check = subprocess.run([sys.executable, str(app / "keydash"), "--ykman", env["ykman"],
                            "--check"], capture_output=True, text=True, env=e, timeout=60)
    assert "(local)" in check.stdout


def yubico_site(tmp_path, readable=True):
    """A stand-in for Yubico's index: one firmware page, one software page, and one
    page that cannot be read (as with older page layouts)."""
    sys.path.insert(0, HERE)
    from test_yubico_pages import FIRMWARE_PAGE, SOFTWARE_PAGE

    pages = {"ysa-2027-03": SOFTWARE_PAGE, "ysa-2027-09": "<html>old layout</html>"}
    if readable:
        pages["ysa-2027-01"] = FIRMWARE_PAGE
    links = ""
    for name, html in pages.items():
        (tmp_path / f"{name}.html").write_text(html)
        links += f'<a href="{(tmp_path / (name + ".html")).as_uri()}">{name.upper()}</a>'
    index = tmp_path / "yubico.html"
    index.write_text(f"<html><body>{links}</body></html>")
    return index.as_uri()


def rebuild(env, tmp_path, *args, index=None):
    app = broken_install(tmp_path)
    e = dict(os.environ, NO_COLOR="1", KEYDASH_ADVISORIES_URL="",
             XDG_DATA_HOME=str(tmp_path / "data"),
             KEYDASH_ADVISORY_INDEX_URL=index or yubico_site(tmp_path))
    p = subprocess.run([sys.executable, str(app / "keydash"), "--ykman", env["ykman"],
                        "-u", *args], capture_output=True, text=True, env=e, timeout=60)
    return app, e, p


@pytest.mark.parametrize("why", ["no url", "unreachable url"])
def test_update_rebuilds_unusable_data_from_yubico(env, tmp_path, why):
    args = () if why == "no url" else ("--advisories-url",
                                       (tmp_path / "missing.json").as_uri())
    app, e, p = rebuild(env, tmp_path, *args)
    assert p.returncode == 0, p.stdout + p.stderr
    assert "rebuilding the data from yubico.com instead" in p.stdout
    local = json.loads((tmp_path / "data" / "keydash" / "advisories.json").read_text())
    assert [a["id"] for a in local["advisories"]] == ["YSA-2027-01"]
    assert all(a.get("auto") for a in local["advisories"])
    assert "YSA-2027-03" in local["reviewed_not_firmware"]
    assert [r["id"] for r in local["needs_review"]] == ["YSA-2027-09"]
    assert local["reviewed"] == "2000-01-01"  # any curated file is preferred later
    check = subprocess.run([sys.executable, str(app / "keydash"), "--ykman", env["ykman"],
                            "--check"], capture_output=True, text=True, env=e, timeout=60)
    assert "(local)" in check.stdout and "YSA-2027-09" in check.stdout


def test_rebuild_when_yubico_is_unreachable_too(env, tmp_path):
    _, _, p = rebuild(env, tmp_path, index=(tmp_path / "gone.html").as_uri())
    assert p.returncode == 1
    assert "still not usable" in p.stderr and "dashboard works without it" in p.stderr
    assert not (tmp_path / "data" / "keydash" / "advisories.json").exists()


def test_rebuild_with_nothing_readable_saves_nothing(env, tmp_path):
    _, _, p = rebuild(env, tmp_path, index=yubico_site(tmp_path, readable=False))
    assert p.returncode == 1 and "nothing to save" in p.stderr
    assert not (tmp_path / "data" / "keydash" / "advisories.json").exists()


def test_dashboard_runs_with_unusable_advisory_data(env, tmp_path, monkeypatch):
    import asyncio

    sys.path.insert(0, HERE)
    from helpers import loaded, make_app

    import ykcore

    bad = tmp_path / "advisories.json"
    bad.write_text("{not json")
    monkeypatch.setattr(ykcore, "ADVISORIES_FILE", str(bad))

    async def go():
        app = make_app(env, "full", monkeypatch)
        async with app.run_test(size=(150, 46)) as pilot:
            await loaded(app, pilot)
            assert app.is_running and app.advisories.error
            assert app.state and app.state.info is not None

    asyncio.run(go())


def test_list_advisories_with_unusable_data_points_to_repair(env, tmp_path):
    app = broken_install(tmp_path)
    e = dict(os.environ, NO_COLOR="1", XDG_DATA_HOME=str(tmp_path / "data"))
    p = subprocess.run([sys.executable, str(app / "keydash"), "--list-advisories"],
                       capture_output=True, text=True, env=e, timeout=60)
    assert p.returncode == 1 and "-u to repair it" in p.stderr
