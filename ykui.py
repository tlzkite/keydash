# SPDX-License-Identifier: GPL-3.0-or-later
"""Shared pieces of the keydash dashboard: tab names, settings, clipboard,
markup helpers and the per-key state.
"""

import json
import os
import shutil
import subprocess
from dataclasses import dataclass, field
from typing import Any

from textual.app import App

import ykcore
from ykcore import Device, DeviceInfo, OathAccount, Tree
from ykcore import escape_markup as escape

TABS = ["overview", "oath", "fido", "piv", "openpgp", "otp", "hsm"]
TAB_TITLES = {
    "overview": "Overview",
    "oath": "OATH",
    "fido": "FIDO2",
    "piv": "PIV",
    "openpgp": "OpenPGP",
    "otp": "OTP",
    "hsm": "HSM Auth",
}
TAB_APP = {
    "oath": ykcore.APP_OATH,
    "fido": ykcore.APP_FIDO2,
    "piv": ykcore.APP_PIV,
    "openpgp": ykcore.APP_OPENPGP,
    "otp": ykcore.APP_OTP,
    "hsm": ykcore.APP_HSMAUTH,
}

# The widget to focus when a tab is shown.
PANE_FOCUS = {
    "oath": "#oath-table",
    "fido": "#fido-table",
    "piv": "#piv-table",
    "hsm": "#hsm-table",
}

KEY_ART = r"""
   .-----------------------------.
   |   .---.                      |
   |  ( (o) )      YubiKey        |====
   |   '---'                      |
   '-----------------------------'
"""


# ---- small helpers ---------------------------------------------------------------
def settings_path() -> str:
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config")
    return os.path.join(base, "keydash", "settings.json")


def load_settings() -> dict:
    try:
        with open(settings_path()) as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_settings(data: dict) -> None:
    path = settings_path()
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(data, f, indent=2)
        os.replace(tmp, path)
    except OSError:
        pass


def copy_to_system_clipboard(text: str) -> str:
    """Copy with wl-copy, xclip or xsel. Returns the tool used, or '' if none worked."""
    candidates = []
    if os.environ.get("WAYLAND_DISPLAY"):
        candidates.append(["wl-copy"])
    if os.environ.get("DISPLAY"):
        candidates += [["xclip", "-selection", "clipboard"], ["xsel", "--clipboard", "--input"]]
    for cmd in candidates:
        if not shutil.which(cmd[0]):
            continue
        try:
            # These tools fork to keep serving the selection, so do not capture
            # their output (that would wait for the forked child).
            p = subprocess.run(
                cmd,
                input=text,
                text=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=3,
            )
            if p.returncode == 0:
                return cmd[0]
        except (OSError, subprocess.TimeoutExpired):
            continue
    return ""


def group_code(code: str) -> str:
    """'123456' -> '123 456', '12345678' -> '1234 5678'."""
    if code.isdigit() and len(code) in (6, 8):
        half = len(code) // 2
        return f"{code[:half]} {code[half:]}"
    return code


class TouchMemory(set):
    """(key, account) pairs known to need a touch, for keys with a serial kept on
    disk too, so a key with a single touch account blinks only the first time.

    The file holds only hashes of serial and account name, never the names.
    """

    def __init__(self, path: str | None = None) -> None:
        super().__init__()
        base = os.environ.get("XDG_STATE_HOME") or os.path.expanduser("~/.local/state")
        self.path = path or os.path.join(base, "keydash", "touch.json")
        self.saved: set[str] = set()
        try:
            with open(self.path) as f:
                data = json.load(f)
            if isinstance(data, list):
                self.saved = {x for x in data if isinstance(x, str)}
        except (OSError, ValueError):
            pass

    @staticmethod
    def _hash(item: tuple[str, str]) -> str:
        import hashlib

        return hashlib.sha256("\0".join(item).encode()).hexdigest()

    def __contains__(self, item: object) -> bool:
        if super().__contains__(item):
            return True
        return isinstance(item, tuple) and self._hash(item) in self.saved

    def discard(self, item: tuple[str, str]) -> None:
        super().discard(item)
        h = self._hash(item)
        if h in self.saved:
            self.saved.discard(h)
            self._save()

    def _save(self) -> None:
        try:
            os.makedirs(os.path.dirname(self.path), exist_ok=True)
            tmp = self.path + ".tmp"
            with open(tmp, "w") as f:
                json.dump(sorted(self.saved), f)
            os.replace(tmp, self.path)
        except OSError:
            pass  # remembered for this session only

    def add(self, item: tuple[str, str]) -> None:
        super().add(item)
        if not item[0].isdigit():  # no serial: this session only
            return
        h = self._hash(item)
        if h in self.saved:
            return
        self.saved.add(h)
        self._save()


def m(text: object) -> str:
    """Escape a value for Textual markup."""
    return escape(str(text))


def badge(text: str, kind: str) -> str:
    if kind == "muted":
        return f"[$foreground-muted on $panel] {m(text)} [/]"
    return f"[bold $text-{kind} on ${kind}-muted] {m(text)} [/]"


def state_badge(state: str) -> str:
    s = state.lower()
    if s == "enabled":
        return badge("ON ", "success")
    if s == "disabled":
        return badge("OFF", "warning")
    if not s or s == "not available":
        return badge(" - ", "muted")
    return badge(state, "primary")


def styled_value(key: str, value: str) -> str:
    """Color a value by what it means. The key decides how numbers are read."""
    v = value.lower()
    k = key.lower()
    if "tries" in k or "retries" in k:
        left, total = ykcore.parse_tries(value)
        if left is None:
            return m(value)
        if k.startswith("reset code") and left == 0:
            return f"[$foreground-muted]{m(value)} (no reset code set)[/]"
        if left == 0:
            return f"[$text-error]{m(value)} (blocked)[/]"
        if (total and left < total) or (not total and left < 3):
            return f"[$text-warning]{m(value)}[/]"
        return f"[$text-success]{m(value)}[/]"
    if "attempt(s) remaining" in v:
        left, _ = ykcore.parse_tries(value)
        tone = "error" if left == 0 else "warning" if left is not None and left <= 3 else "success"
        return f"[$text-{tone}]{m(value)}[/]"
    if v in ("enabled", "programmed", "true", "on", "set"):
        return f"[$text-success]{m(value)}[/]"
    if v in ("disabled", "false", "off", "empty", "no data available", "not available"):
        return f"[$foreground-muted]{m(value)}[/]"
    if v == "not set" or "blocked" in v:
        return f"[$text-warning]{m(value)}[/]"
    return m(value)


def kv_block(pairs: list[tuple[str, str]], raw: bool = False) -> str:
    """Aligned key/value lines. Values are styled unless raw (already markup)."""
    if not pairs:
        return "[$foreground-muted]Nothing to show.[/]"
    width = max(len(k) for k, _ in pairs)
    lines = []
    for k, v in pairs:
        val = v if raw else styled_value(k, v)
        lines.append(f"[$foreground-muted]{m(k.ljust(width))}[/]  {val}")
    return "\n".join(lines)


def flat_pairs(tree: Tree, skip: tuple[str, ...] = ()) -> list[tuple[str, str]]:
    return [(k, v) for k, v in tree.values.items() if isinstance(v, str) and k not in skip]


def notes_block(notes: list[str]) -> str:
    out = []
    for n in notes:
        low = n.lower()
        if low.startswith("warning"):
            text = n.split(":", 1)[-1].strip()
            out.append(f"{badge('WARN', 'warning')} {m(text)}")
        else:
            out.append(f"{badge('NOTE', 'primary')} {m(n)}")
    return "\n".join(out)


# ---- state -------------------------------------------------------------------------
@dataclass
class Section:
    """What one ykman read produced for a tab."""

    loading: bool = True
    error: str = ""
    tree: Tree | None = None


@dataclass
class KeyState:
    device: Device
    info: DeviceInfo | None = None
    info_error: str = ""
    sections: dict[str, Section] = field(default_factory=lambda: {t: Section() for t in TABS})
    oath_accounts: list[OathAccount] = field(default_factory=list)
    oath_locked: bool = False
    oath_listed: bool = False  # the account list was read (it may be empty)
    oath_password: str | None = None
    passkeys: list[ykcore.Passkey] | None = None
    passkeys_error: str = ""
    hsm_creds: list[ykcore.HsmCredential] = field(default_factory=list)
    otp_slots: dict[str, str] = field(default_factory=dict)
    loaded_at: float = 0.0
    gen: int = 0  # the app's load_gen this state was loaded under
    oath_retry_at: float = 0.0  # after a failed code refresh, wait until then
    oath_codes_failed: bool = False  # the last code read failed; tick retries it


# ---- modal screens -----------------------------------------------------------------


class TabBase(App):
    """Base of the tab mixins (ykoverview, ykoath, ykfido, ykpiv, ykothers).

    It subclasses textual.App so Textual registers each tab's @on handlers. The
    names below are provided by KeyDash (yktui.py) and the other mixins; they
    are declared here only so type checkers know about them.
    """

    state: KeyState | None
    devices: list
    yk: ykcore.Ykman
    load_gen: int
    advisories: ykcore.AdvisoryData
    adv_open: set
    _adv_key: tuple
    oath_selected: str | None
    oath_pending_select: str | None
    oath_filter: str
    oath_busy: bool
    oath_generating: set
    oath_touch: set
    _deliver: Any
    fido_selected: str | None
    piv_selected: str | None
    color: Any
    set_msg: Any
    set_status: Any
    section_msg: Any
    loading_text: Any
    current_findings: Any
    menu_items: Any
    sync_action_buttons: Any
    switch_tab: Any
    render_overview: Any
    render_oath: Any
    render_fido: Any
    _post: Any
    load_oath_accounts: Any
