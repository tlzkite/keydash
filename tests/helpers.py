# SPDX-License-Identifier: GPL-3.0-or-later
"""Helpers shared by the TUI tests."""

import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import yktui  # noqa: E402


def make_app(env, scenario, monkeypatch, device=None):
    monkeypatch.setenv("FAKE_YK", scenario)
    return yktui.KeyDash(env["ykman"], device, "tokyo-night", "test")


async def loaded(app, pilot, secs=6):
    """Wait for the selected key to finish loading. With no key to load (the "none"
    scenario), wait for the device scan instead. Fails rather than going on early."""
    for _tick in range(secs * 10):
        await pilot.pause(0.1)
        if app.state and app.state.loaded_at:
            break
        if app.device_scans and not app.devices:
            break  # the scan finished and found no key: nothing to load
    else:
        raise AssertionError(f"the dashboard did not finish loading in {secs} s")
    await pilot.pause(0.2)


async def clear_of_boundary(pilot, lo=2, hi=12):
    """Wait until we are safely inside a 30s TOTP window."""
    while not (lo < time.time() % 30 < hi):
        await pilot.pause(0.5)
