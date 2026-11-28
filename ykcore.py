# SPDX-License-Identifier: GPL-3.0-or-later
"""ykman adapter and output parsers for keydash (standard library only).

Every YubiKey operation goes through the ykman CLI. This module runs it, keeps a
history of the commands run (never secrets), and turns its text output into
plain data classes. PINs and passwords are written to ykman's stdin, never put on
the command line, so they do not show up in the process list.

It uses the standard library only, and runs on the project environment's Python
3.15 like the rest of keydash (the launcher re-runs itself there first).
"""

import csv
import io
import os
import re
import shutil
import subprocess
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import UTC, datetime

YUBICO_USB_VENDOR = "1050"

# Application names as ykman prints them in the `ykman info` table.
APP_OTP = "Yubico OTP"
APP_U2F = "FIDO U2F"
APP_FIDO2 = "FIDO2"
APP_OATH = "OATH"
APP_PIV = "PIV"
APP_OPENPGP = "OpenPGP"
APP_HSMAUTH = "YubiHSM Auth"

# stderr noise from getpass when the secret comes from stdin instead of a tty.
_STDERR_NOISE = (
    "GetPassWarning",
    "fallback_getpass",
    "Password input may be echoed",
    "Can not control echo",
)
_ERROR_RE = re.compile(r"(?:^|\s)(?:Error|ERROR):\s*(.*)$")

# Control and format characters (escape sequences, bidi overrides, zero-width
# characters) except newline and tab. Text from a key can hold anything a website
# or QR code chose, and these must never reach the terminal.
_UNSAFE_CHARS = re.compile(
    "[\x00-\x08\x0b-\x1f\x7f-\x9f\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e"
    "\u2060-\u206f\ufeff\ufff9-\ufffb]"
)


def clean_text(text: str) -> str:
    r"""Show control and format characters as visible escapes such as \x1b."""
    if not text:
        return text
    text = text.replace("\r\n", "\n")

    def show(m: re.Match) -> str:
        n = ord(m.group())
        return f"\\x{n:02x}" if n < 0x100 else f"\\u{n:04x}"

    return _UNSAFE_CHARS.sub(show, text)


def has_unsafe_chars(text: str) -> bool:
    return bool(_UNSAFE_CHARS.search(text.replace("\r\n", "\n")))


def escape_markup(text: object) -> str:
    """Make any text safe to place inside Textual markup.

    Textual's own escape() only escapes "[" before a lowercase letter, "#", "/" or
    "@", so names such as "[$accent @click=app.quit]x" or "[B]x" still become
    tags (and click actions). Here every "[" is escaped. A trailing backslash
    would escape the tag that follows the value, so it gets a zero-width space.
    """
    s = str(text).replace("[", "\\[")
    if s.endswith("\\"):
        s += "\u200b"
    return s


# ---- running ykman -----------------------------------------------------------
@dataclass
class RunResult:
    args: list[str]
    rc: int
    out: str  # control characters made visible (safe to show)
    err: str
    secs: float
    started: float = 0.0  # wall clock when ykman started (after waiting for the lock)
    finished: float = 0.0  # wall clock when it returned
    raw_out: str = ""  # stdout as ykman wrote it, for exact names sent back to ykman

    @property
    def ok(self) -> bool:
        return self.rc == 0

    def message(self) -> str:
        """Best one-line explanation of a failure, cleaned of prompt noise."""
        lines = []
        for raw in self.err.splitlines():
            line = raw.strip()
            if not line or any(n in line for n in _STDERR_NOISE):
                continue
            lines.append(line)
        pcsc = any("PC/SC not available" in line for line in lines) and self.rc != 0
        if any("Timed out waiting for state change" in line for line in lines):
            # ykman before 5.3: a --device serial that is not connected ends in a
            # traceback rather than ykman's later "Failed connecting ..." message.
            return "Failed connecting to a YubiKey with that serial (it may have been removed)."
        for line in reversed(lines):
            # ykman writes "Error: ..." or "ERROR: ...", sometimes after a prompt
            # such as "Enter PIN: " on the same line because stdin is not a tty.
            found = _ERROR_RE.search(line)
            if found:
                text = found.group(1).strip()
                # ykman warns about PC/SC whenever a command could also use the smart
                # card interface; it is the cause only when the error is about
                # connecting, not, say, a wrong PIN.
                if pcsc and any(g in text for g in _CONNECT_ERRORS):
                    break
                return text
        if pcsc:
            return "PC/SC not available: ykman cannot reach pcscd (smart card service)."
        if lines:
            return lines[-1]
        if self.rc != 0:
            return f"ykman exited with status {self.rc}"
        return ""


_CONNECT_ERRORS = ("Unable to list devices", "Failed connecting", "No YubiKey detected",
                   "Failed to connect")


@dataclass
class HistoryEntry:
    when: datetime
    args: list[str]
    rc: int
    secs: float
    used_secret: bool


# ykman before 5.5 rewrote these old 3.x command names wherever they appeared in the
# command line, account names included, and then refused to run (aliases.py there).
_OLD_ALIASES = [("mode",)] + [tuple(p.split()) for p in (
    "fido delete", "fido list", "fido set-pin", "fido unlock", "piv change-pin",
    "piv change-puk", "piv change-management-key", "piv set-pin-retries",
    "piv unblock-pin", "piv attest", "piv import-key", "piv generate-key",
    "piv import-certificate", "piv export-certificate", "piv generate-certificate",
    "piv delete-certificate", "piv generate-csr", "piv read-object", "piv write-object",
    "piv set-chuid", "piv set-ccc", "openpgp set-pin-retries", "openpgp import-certificate",
    "openpgp export-certificate", "openpgp delete-certificate", "openpgp attest",
    "openpgp import-attestation-key", "openpgp set-touch", "oath add", "oath code",
    "oath delete", "oath list", "oath uri", "oath set-password", "oath remember-password")]


def old_alias_in(args: tuple[str, ...] | list[str]) -> str:
    """The old ykman 3.x command name found in these arguments, or ''."""
    args = list(args)
    for i in range(len(args)):
        if args[i:i + 2] == ["config", "mode"]:
            return ""  # ykman checks this one first and leaves the line alone
        for alias in _OLD_ALIASES:
            if tuple(args[i:i + len(alias)]) == alias:
                return " ".join(alias)
    return ""


SYSTEM_PCSCD_SOCKETS = ("/run/pcscd/pcscd.comm", "/var/run/pcscd/pcscd.comm")


def ykman_env() -> dict[str, str]:
    """The environment ykman runs in.

    A ykman from Homebrew (or another prefix) brings its own pcsc-lite, which looks
    for pcscd's socket under that prefix, where none runs, so ykman says "PC/SC not
    available". When the user has not chosen a socket, point it at the system one.
    """
    env = dict(os.environ)
    if not env.get("PCSCLITE_CSOCK_NAME"):
        sock = next((s for s in SYSTEM_PCSCD_SOCKETS if os.path.exists(s)), None)
        if sock:
            env["PCSCLITE_CSOCK_NAME"] = sock
    return env


OLDEST_YKMAN = (5, 2, 1)  # the oldest release keydash is tested against


def ykman_limits(version: tuple[int, ...] | None) -> list[str]:
    """What keydash cannot do with this ykman release (shown by --check)."""
    if version is None:
        return []
    out = []
    if version < OLDEST_YKMAN:
        out.append("older than 5.2.1, which is the oldest release keydash is tested with")
    if version < (5, 3):
        out += ["PIV: slots holding a key but no certificate are not shown",
                "PIV: deleting a key, and RSA3072, RSA4096, Ed25519 and X25519 keys, "
                "need ykman 5.3"]
    if version < (5, 5):
        out.append('OATH: names such as "mode" or "oath list" are refused (ykman reads '
                   "them as old commands)")
    if version >= (5, 6):
        out += ["OpenPGP: touch policies are shown only for stored keys, not for empty "
                "slots or the attestation key",
                "PIV on a YubiKey 5 FIPS: protecting the management key needs the key in "
                "FIPS approved mode first"]
    return out


class Ykman:
    """Serialized access to the ykman CLI.

    Calls are serialized with a lock because the smart card (CCID) interface does
    not like several ykman processes talking to the same key at once.
    """

    def __init__(self, exe: str = "ykman") -> None:
        self.exe = exe
        self.lock = threading.Lock()
        self.history: deque[HistoryEntry] = deque(maxlen=300)
        self.proc: subprocess.Popen | None = None
        self.closing = False
        # Set on quit, so a FIDO2 call waiting for a touch (ykgenuine) stops too.
        self.cancel = threading.Event()
        self._version: tuple[int, ...] | None = None
        self._version_read = False
        self._version_lock = threading.Lock()

    def version(self) -> tuple[int, ...] | None:
        """ykman's own version, read once (None when it cannot be read).

        Output and commands differ between ykman releases (see ykman_limits); keydash
        reads each layout, and offers only what the installed ykman can do.
        """
        with self._version_lock:  # a second caller waits for the first read
            if self._version_read:
                return self._version
            try:
                p = subprocess.run([self.exe, "--version"], capture_output=True, text=True,
                                   timeout=15, stdin=subprocess.DEVNULL, env=ykman_env())
                m = re.search(r"version:?\s*(\d+\.\d+(?:\.\d+)?)", p.stdout)
                self._version = parse_version(m.group(1)) if m else None
            except (OSError, subprocess.SubprocessError, ValueError):
                self._version = None
            self._version_read = True
            return self._version

    def older_than(self, *wanted: int) -> bool:
        """The installed ykman is known to be older than this (unknown counts as new)."""
        v = self.version()
        return v is not None and v < wanted

    def kill(self) -> None:
        """Stop the running ykman call (used on quit) and refuse new ones."""
        self.closing = True
        self.cancel.set()
        proc = self.proc
        if proc is not None and proc.poll() is None:
            try:
                os.killpg(proc.pid, 9)
            except OSError:
                pass

    def path(self) -> str | None:
        if os.sep in self.exe:
            return self.exe if os.access(self.exe, os.X_OK) else None
        return shutil.which(self.exe)

    def run(
        self,
        *args: str,
        serial: str | None = None,
        secret: str | list[str] | None = None,
        timeout: float = 30.0,
    ) -> RunResult:
        """Run ykman. `secret` lines are written to stdin, one per ykman prompt."""
        cmd = [self.exe]
        if serial:
            cmd += ["--device", serial]
        elif "--device" in args:
            # ykman 5.6 and later moves a "--device" found anywhere (even after "--") to
            # the front, with the argument after it, which would garble the command.
            return RunResult([self.exe, *args], 2, "",
                             'Error: "--device" cannot be used as a name or value', 0.0)
        if "--full-help" in args:
            # Every ykman turns an argument "--full-help" into "--help", wherever it is,
            # so a name "--full-help" would act on an account named "--help".
            return RunResult([self.exe, *args], 2, "",
                             'Error: "--full-help" cannot be used as a name or value', 0.0)
        clash = old_alias_in(args)
        if clash and self.older_than(5, 5):
            return RunResult([self.exe, *args], 2, "",
                             f'Error: ykman before 5.5 reads "{clash}" as an old command; '
                             "use another name, or a newer ykman", 0.0)
        cmd += list(args)
        data = None
        if secret is not None:
            lines = [secret] if isinstance(secret, str) else list(secret)
            data = "".join(line + "\n" for line in lines)
        with self.lock:
            t0 = time.monotonic()
            started = time.time()  # after any wait for another call to finish
            if self.closing:
                res = RunResult(cmd, 125, "", "Error: keydash is quitting", 0.0)
            else:
                res = self._run(cmd, data, timeout)
            res.raw_out = res.out or ""
            res.out, res.err = clean_text(res.out), clean_text(res.err)
            res.started = started
            res.finished = time.time()
            res.secs = time.monotonic() - t0
            self.history.append(
                HistoryEntry(datetime.now(), cmd, res.rc, res.secs, secret is not None)
            )
        return res

    def _run(self, cmd: list[str], data: str | None, timeout: float) -> RunResult:
        try:
            # A new session has no controlling terminal, so ykman's hidden prompts
            # read from stdin instead of grabbing the TUI's tty. It also puts ykman
            # in its own process group, which kill() stops as a whole.
            # Bytes, not text mode: text mode turns a "\r" in an account name into
            # "\n", and the name sent back to ykman would then not be the stored one.
            proc = subprocess.Popen(
                cmd, stdin=subprocess.PIPE if data is not None else subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True,
                env=ykman_env())
        except FileNotFoundError:
            return RunResult(cmd, 127, "", f"Error: {self.exe} not found", 0.0)
        except ValueError:
            # An argument holding a NUL character (a crafted account name).
            return RunResult(cmd, 126, "", "Error: a name holds a NUL character, which "
                             "cannot be passed to ykman", 0.0)
        except OSError as e:
            return RunResult(cmd, 126, "", f"Error: {e}", 0.0)
        self.proc = proc
        try:
            raw, raw_err = proc.communicate(
                data.encode() if data is not None else None, timeout=timeout)
            out = raw.decode("utf-8", "replace")
            err = raw_err.decode("utf-8", "replace")
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, 9)
            except OSError:
                pass
            proc.communicate()
            return RunResult(cmd, 124, "", f"Error: timed out after {timeout:.0f}s", 0.0)
        finally:
            self.proc = None
        if self.closing and proc.returncode < 0:
            return RunResult(cmd, 125, out, "Error: stopped because keydash quit", 0.0)
        return RunResult(cmd, proc.returncode, out, err, 0.0)


def process_running(name: str, proc: str = "/proc") -> bool:
    try:
        pids = [p for p in os.listdir(proc) if p.isdigit()]
    except OSError:
        return False
    for pid in pids:
        try:
            with open(os.path.join(proc, pid, "comm")) as f:
                if f.read().strip() == name:
                    return True
        except OSError:
            continue
    return False


def hint_for(message: str) -> str:
    """A short fix-it hint for common Linux setup problems, or ''."""
    m = message.lower()
    if "pc/sc not available" in m:
        return ("ykman cannot reach pcscd. Is it running? Try: sudo systemctl enable --now "
                "pcscd.socket (keydash points ykman at its socket in /run/pcscd)")
    if "pcsc" in m or "smart card" in m or "failed to connect" in m or "no such reader" in m:
        if process_running("scdaemon"):
            return ("gpg's scdaemon is running and may be holding the key. "
                    "Try: gpgconf --kill scdaemon (gpg restarts it when needed)")
        return "Is pcscd running? Try: sudo systemctl enable --now pcscd.socket"
    # ykman 5.9 and later lists the keys, then ends with "Use --device SERIAL ...".
    if "multiple yubikeys" in m or "use --device serial" in m:
        return "Several keys are connected. Pick one in the list on the left."
    if "fips approved mode" in m:
        return ("This FIPS key is not in FIPS approved mode yet. Change the PIV PIN, PUK and "
                "management key from their defaults with ykman, then try again.")
    if "permission" in m or "access denied" in m or "errno 13" in m:
        return "Check the Yubico udev rules (package: libu2f-udev or yubikey-manager)."
    if "no yubikey" in m or "failed opening device" in m or "no device" in m:
        return "Is the key plugged in? It may have been removed."
    if "timed out" in m:
        return "The key did not answer in time. Touch it if it is blinking."
    return ""


# ---- device discovery --------------------------------------------------------
@dataclass
class Device:
    name: str
    firmware: str
    mode: str
    serial: str | None
    raw: str
    access_denied: bool = False
    dup: int = 0  # how many identical lines (no serial shown) came before this one

    @property
    def key(self) -> str:
        if self.serial:
            return self.serial
        return f"{self.raw}#{self.dup}" if self.dup else self.raw

    @property
    def label(self) -> str:
        return self.name


_LIST_RE = re.compile(
    r"^(?P<name>.+?)"
    r"(?: \((?P<fw>[^)]*)\))?"
    r"(?: \[(?P<mode>[^\]]*)\])?"
    r"(?: Serial: (?P<serial>\d+))?"
    r"(?P<denied> <access denied>)?\s*$"
)


def parse_list(text: str) -> list[Device]:
    """Parse `ykman list` output, one device per line."""
    devices = []
    seen: dict[str, int] = {}
    for line in text.splitlines():
        line = line.rstrip()
        if not line.strip():
            continue
        # Two keys that hide their serial print the same line; keep them apart.
        dup = seen.get(line, 0)
        seen[line] = dup + 1
        m = _LIST_RE.match(line)
        if not m:
            devices.append(Device(line.strip(), "", "", None, line, dup=dup))
            continue
        devices.append(
            Device(
                name=m.group("name").strip(),
                firmware=m.group("fw") or "",
                mode=m.group("mode") or "",
                serial=m.group("serial"),
                raw=line,
                access_denied=bool(m.group("denied")),
                dup=dup,
            )
        )
    return devices


def usb_signature(root: str = "/sys/bus/usb/devices") -> tuple[str, ...]:
    """Cheap fingerprint of the Yubico USB devices present (for hotplug polling)."""
    found = []
    try:
        entries = os.listdir(root)
    except OSError:
        return ()
    for entry in entries:
        base = os.path.join(root, entry)
        try:
            with open(os.path.join(base, "idVendor")) as f:
                if f.read().strip() != YUBICO_USB_VENDOR:
                    continue
            with open(os.path.join(base, "devnum")) as f:
                devnum = f.read().strip()
        except OSError:
            continue
        found.append(f"{entry}#{devnum}")
    return tuple(sorted(found))


# ---- generic "key: value" tree (ykman's pretty_print layout) ------------------
@dataclass
class Tree:
    values: dict = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)

    def get(self, *path: str, default: str = "") -> str:
        node = self.values
        for p in path:
            if not isinstance(node, dict) or p not in node:
                return default
            node = node[p]
        return node if isinstance(node, str) else default

    def has_note(self, needle: str) -> bool:
        n = needle.lower()
        return any(n in x.lower() for x in self.notes)


_NOTE_KEYS = {"WARNING", "NOTE", "ERROR"}


def parse_tree(text: str) -> Tree:
    """Parse ykman's indented `key: value` output into nested dicts.

    Lines with no `key:` part, and `WARNING:`/`NOTE:` lines, become notes.
    """
    tree = Tree()
    stack: list[tuple[int, dict]] = [(0, tree.values)]
    dn: tuple[int, dict, str] | None = None  # the last Subject/Issuer DN line
    saw_dn = False  # ykman prints its notes before any certificate
    for raw in text.splitlines():
        if not raw.strip():
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        level = indent // 2
        line = raw.strip()
        key, sep, val = line.partition(":")
        key = key.strip()
        if dn is not None:
            # A certificate's name may hold line breaks (ykman prints it as is).
            # Until the next field at the name's own depth, lines belong to the
            # name; they must never become notes or fields of their own.
            dn_level, dn_parent, dn_key = dn
            if level == dn_level and sep and key and key not in _NOTE_KEYS:
                dn = None
            elif level < dn_level and sep and key and val.strip() == "" and level == 0:
                dn = None  # the next slot section
            else:
                dn_parent[dn_key] += "\\n" + line
                continue
        if not sep or key in _NOTE_KEYS or not key:
            if level == 0 and not saw_dn:
                tree.notes.append(line)
            continue
        while len(stack) > 1 and stack[-1][0] > level:
            stack.pop()
        parent = stack[-1][1]
        val = val.strip()
        if val == "":
            child: dict = {}
            parent[key] = child
            stack.append((level + 1, child))
        else:
            parent[key] = val
            if key.endswith(" DN") and level > 0:
                dn, saw_dn = (level, parent, key), True
    _old_fido_lines(tree)
    return tree


_OLD_FIDO_PIN = [
    (re.compile(r"^PIN is set, with (\d+) attempt\(s\) remaining\.$"), r"\1 attempt(s) remaining"),
    (re.compile(r"^PIN is set, but has been blocked\.$"), "Blocked"),
    (re.compile(r"^PIN is not set\.$"), "Not set"),
    (re.compile(r"^PIN is not supported\.$"), "Not supported"),
]


def _old_fido_lines(tree: Tree) -> None:
    """ykman 5.2 wrote `fido info` as sentences ("PIN is not set."). Give them
    the "PIN:" value later releases print, so the rest of keydash reads one layout.
    A YubiKey FIPS (4 Series) there shows only "FIPS Approved Mode": no FIDO2 PIN."""
    if "PIN" in tree.values:
        return
    for note in tree.notes:
        for pattern, value in _OLD_FIDO_PIN:
            if pattern.match(note):
                tree.values["PIN"] = pattern.sub(value, note)
                return
    if list(tree.values) == ["FIPS Approved Mode"]:
        tree.values["PIN"] = "Not supported"


# ---- ykman info --------------------------------------------------------------
@dataclass
class DeviceInfo:
    fields: dict[str, str] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    transports: list[str] = field(default_factory=list)
    apps: dict[str, dict[str, str]] = field(default_factory=dict)

    def app_state(self, app: str, transport: str = "USB") -> str:
        return self.apps.get(app, {}).get(transport, "")

    def usable(self, app: str) -> bool:
        """True unless ykman reports the app as not enabled over USB."""
        state = self.app_state(app, "USB")
        return state == "" or state.lower() == "enabled"


def parse_info(text: str) -> DeviceInfo:
    info = DeviceInfo()
    in_table = False
    for raw in text.splitlines():
        line = raw.rstrip()
        if not line.strip():
            continue
        if line.strip() == "Applications":
            # A key without NFC: ykman prints the header alone, and one status column.
            info.transports = ["USB"]
            in_table = True
            continue
        if "\t" in line:
            cells = [c.strip() for c in line.split("\t")]
            if cells[0] == "Applications":
                info.transports = [c for c in cells[1:] if c]
                in_table = True
                continue
            if in_table:
                name = "Yubico OTP" if cells[0] == "OTP" else cells[0]  # ykman before 5.3
                info.apps[name] = dict(zip(info.transports, cells[1:], strict=False))
                continue
        in_table = False
        key, sep, val = line.partition(":")
        if sep and val.strip() and key.strip() not in _NOTE_KEYS:
            info.fields[key.strip()] = val.strip()
        else:
            info.notes.append(line.strip())
    return info


# ---- OATH ----------------------------------------------------------------------
CODE_TOUCH = "[Requires Touch]"
CODE_HOTP = "[HOTP Account]"
CODE_AMBIGUOUS = "[Ambiguous]"  # keydash's own: the name clashes with another account
TOUCH_PROMPT = "Touch your YubiKey"  # what ykman writes to stderr when it waits


@dataclass
class OathAccount:
    cred_id: str  # as shown: control characters made visible, unique on the key
    issuer: str
    name: str
    oath_type: str  # TOTP or HOTP
    period: int
    code: str = ""
    valid_from: float = 0.0  # epoch seconds, TOTP only
    valid_to: float = 0.0
    made_at: float = 0.0  # when enter last made a code for it (monotonic)
    raw_id: str = ""  # exactly as stored on the key; what is sent back to ykman
    ambiguous: bool = False  # another account has (or looks like) the same name

    def __post_init__(self) -> None:
        if not self.raw_id:
            self.raw_id = self.cred_id

    @property
    def needs_touch(self) -> bool:
        return self.code == CODE_TOUCH

    @property
    def is_hotp(self) -> bool:
        return self.oath_type.upper() == "HOTP"

    @property
    def has_code(self) -> bool:
        return bool(self.code) and not self.code.startswith("[")

    def remaining(self, now: float | None = None) -> float:
        if not self.has_code or self.is_hotp or not self.valid_to:
            return 0.0
        now = time.time() if now is None else now
        return max(0.0, self.valid_to - now)

    def set_code(self, code: str, now: float | None = None) -> None:
        self.code = code
        if self.has_code and not self.is_hotp and self.period > 0:
            now = time.time() if now is None else now
            start = now - (now % self.period)
            self.valid_from, self.valid_to = start, start + self.period
        else:
            self.valid_from = self.valid_to = 0.0


def split_cred_id(cred_id: str, oath_type: str, period: int) -> tuple[str, str]:
    """Split ykman's credential id ("[period/][issuer:]name") into issuer, name."""
    rest = cred_id
    prefix = f"{period}/"
    if oath_type.upper() == "TOTP" and period != 30 and rest.startswith(prefix):
        rest = rest[len(prefix):]
    if ":" in rest:
        issuer, name = rest.split(":", 1)
        return issuer, name
    return "", rest


_LIST_TAIL = re.compile(r", (TOTP|HOTP), (\d+)$")


def parse_oath_list(text: str) -> list[OathAccount]:
    """Parse `ykman oath accounts list -o -P` (id, TYPE, period per line).

    Pass ykman's raw output (RunResult.raw_out): raw_id keeps the name exactly as
    stored, for rename, delete and code; cred_id, issuer and name have control
    characters made visible. A name holding a newline spans several lines, so a
    line without the ", TYPE, period" tail continues onto the next one.

    That cannot catch everything: a crafted name such as "x, TOTP, 30" + newline +
    "GitHub:alice" prints exactly like two accounts. When such a name collides
    with a real account, the same name shows up twice; both entries are then marked
    ambiguous, and keydash shows no code for them and changes neither, since ykman
    would act on whichever one it matches first.
    """
    accounts: list[OathAccount] = []
    pending: list[str] = []
    for line in text.split("\n"):
        tail = _LIST_TAIL.search(line)
        if not tail:
            if line or pending:
                pending.append(line)
            continue
        raw_id = "\n".join(pending + [line[: tail.start()]])
        pending = []
        otype, period = tail.group(1), int(tail.group(2))
        shown = clean_text(raw_id).replace("\n", "\\n")
        issuer, name = split_cred_id(shown, otype, period)
        accounts.append(OathAccount(shown, issuer, name, otype, period, raw_id=raw_id))
    # Names that are the same, or look the same once hidden characters are made
    # visible: codes and writes could reach the wrong one.
    raw_count: dict[str, int] = {}
    shown_count: dict[str, int] = {}
    for a in accounts:
        raw_count[a.raw_id] = raw_count.get(a.raw_id, 0) + 1
        shown_count[a.cred_id] = shown_count.get(a.cred_id, 0) + 1
    seen: set[str] = set()
    for a in accounts:
        a.ambiguous = raw_count[a.raw_id] > 1 or shown_count[a.cred_id] > 1
        base, n = a.cred_id, 2
        while a.cred_id in seen:  # row keys must be unique
            a.cred_id, n = f"{base} ({n})", n + 1
        seen.add(a.cred_id)
    return accounts


def parse_oath_codes(text: str, cred_ids: list[str]) -> dict[str, str]:
    """Parse `ykman oath accounts code` output into {cred_id: code}.

    ykman pads names to a common width, so a name is matched as the longest known
    id that starts the line and is followed by whitespace or end of line.
    """
    # A name that spans lines (it holds a newline) is swapped for a one-line token
    # first, so its second line can never be read as another account's code.
    tokens = {}
    for n, cid in enumerate(sorted({c for c in cred_ids if "\\n" in c}, key=len,
                                   reverse=True)):
        multi = cid.replace("\\n", "\n")
        tokens[f"\x00{n}\x00"] = cid
        text = text.replace(multi, f"\x00{n}\x00")
    by_len = sorted(set(cred_ids) | set(tokens), key=len, reverse=True)
    result: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.rstrip()
        if not line:
            continue
        for cid in by_len:
            if line.startswith(cid) and (len(line) == len(cid) or line[len(cid)] == " "):
                result[tokens.get(cid, cid)] = line[len(cid):].strip()
                break
    return result


# ---- FIDO2 ---------------------------------------------------------------------
@dataclass
class Passkey:
    cred_id: str
    rp_id: str
    user_name: str
    display_name: str
    user_id: str


def parse_fido_csv(text: str) -> list[Passkey]:
    rows = list(csv.reader(io.StringIO(text.strip())))
    out = []
    for row in rows[1:]:
        if len(row) < 5:
            continue
        out.append(Passkey(row[0], row[1], row[2], row[3], row[4]))
    return out


_RETRIES_RE = re.compile(r"(\d+)\s*attempt")


def fido_pin_retries(tree: Tree) -> int | None:
    """Tries left for the FIDO2 PIN; 0 when ykman says "PIN: Blocked"."""
    if "blocked" in tree.get("PIN").lower():
        return 0
    m = _RETRIES_RE.search(tree.get("PIN"))
    return int(m.group(1)) if m else None


def fido_pin_set(tree: Tree) -> bool:
    """A FIDO2 PIN is set. ykman 5.6 and later shows "PIN: Disabled" when FIDO2 is off
    on this connection, and "PIN: Set" (or no PIN line) on a YubiKey FIPS (4 Series)."""
    pin = tree.get("PIN").lower()
    return bool(pin) and pin not in ("not set", "not supported", "disabled")


def fido2_supported(tree: Tree) -> bool:
    """False for a U2F-only key (such as a YubiKey 4): ykman shows "PIN: Not supported",
    and ykman 5.6 and later also "CTAP2: Not supported"."""
    return (tree.get("PIN").lower() != "not supported"
            and tree.get("CTAP2").lower() != "not supported")


# ---- PIV -----------------------------------------------------------------------
@dataclass
class PivSlot:
    slot: str
    key_type: str
    public_key_type: str
    subject: str
    issuer: str
    serial: str
    fingerprint: str
    not_before: str
    not_after: str
    error: str

    def days_left(self, now: datetime | None = None) -> int | None:
        if not self.not_after:
            return None
        try:
            end = datetime.fromisoformat(self.not_after)
        except ValueError:
            return None
        if end.tzinfo is None:
            end = end.replace(tzinfo=UTC)
        now = now or datetime.now(UTC)
        return (end - now).days


def piv_slots(tree: Tree) -> list[PivSlot]:
    slots = []
    for key, val in tree.values.items():
        if not key.startswith("Slot ") or not isinstance(val, dict):
            continue
        slots.append(
            PivSlot(
                slot=key[len("Slot "):],
                # ykman before 5.3 lists only slots with a certificate, with its
                # "Algorithm" (the key is the certificate's).
                key_type=val.get("Private key type", "") or val.get("Algorithm", ""),
                public_key_type=val.get("Public key type", "") or val.get("Algorithm", ""),
                subject=val.get("Subject DN", ""),
                issuer=val.get("Issuer DN", ""),
                serial=val.get("Serial", ""),
                fingerprint=val.get("Fingerprint", ""),
                not_before=val.get("Not before", ""),
                not_after=val.get("Not after", ""),
                error=val.get("Error", ""),
            )
        )
    return slots


_TRIES_RE = re.compile(r"^(\d+)(?:/(\d+))?")


def parse_tries(value: str) -> tuple[int | None, int | None]:
    """'3/3' -> (3, 3); '2' -> (2, None); '15 or more' -> (15, None)."""
    m = _TRIES_RE.match(value.strip())
    if not m:
        return None, None
    total = int(m.group(2)) if m.group(2) else None
    return int(m.group(1)), total


# ---- YubiHSM Auth ----------------------------------------------------------------
@dataclass
class HsmCredential:
    label: str
    algorithm: str
    touch: str
    retries: str


def parse_hsm_credentials(text: str) -> list[HsmCredential]:
    out = []
    header_seen = False
    for raw in text.splitlines():
        if "\t" not in raw:
            continue
        cells = [c.strip() for c in raw.split("\t")]
        if not header_seen and cells[0] == "Label":
            header_seen = True
            continue
        cells += [""] * (4 - len(cells))
        out.append(HsmCredential(*cells[:4]))
    return out


# ---- OTP -----------------------------------------------------------------------
def parse_otp(text: str) -> dict[str, str]:
    """`Slot 1: programmed` -> {'Slot 1': 'programmed'}."""
    return {k: v for k, v in parse_tree(text).values.items() if isinstance(v, str)}


# ---- security checkup ----------------------------------------------------------
@dataclass
class Finding:
    level: str  # "bad", "warn", "info", "good"
    app: str
    text: str
    fix: str = ""  # an action id (see ACTIONS) that addresses this finding
    label: str = ""  # shown instead of the level's badge (e.g. Yubico's severity)
    tone: str = ""  # color for `label`


def security_findings(
    fido: Tree | None,
    oath: Tree | None,
    piv: Tree | None,
    pgp: Tree | None,
) -> list[Finding]:
    """Turn the app status trees into a short list of things worth knowing."""
    out: list[Finding] = []
    if fido is not None and fido2_supported(fido):
        if not fido_pin_set(fido):
            out.append(Finding("warn", "FIDO2", "No FIDO2 PIN set. Set one to protect passkeys.",
                               "fido_pin"))
        else:
            r = fido_pin_retries(fido)
            if r == 0 or "blocked" in fido.get("PIN").lower():
                out.append(Finding("bad", "FIDO2", "FIDO2 PIN is blocked. Only a reset helps."))
            elif r is not None and r <= 3:
                out.append(Finding("warn", "FIDO2", f"FIDO2 PIN has only {r} attempts left."))
            else:
                out.append(Finding("good", "FIDO2", "FIDO2 PIN is set."))
        if fido.has_note("must be changed"):
            out.append(Finding("warn", "FIDO2", "FIDO2 PIN must be changed before use."))
    if oath is not None:
        prot = oath.get("Password protection").lower()
        if prot == "disabled":
            out.append(
                Finding("info", "OATH", "OATH codes are not password protected.",
                        "oath_password")
            )
        elif prot:
            out.append(Finding("good", "OATH", "OATH is password protected."))
    if piv is not None:
        fixes = {"PIN": "piv_pin", "PUK": "piv_puk", "Management key": "piv_mgmt"}
        for what, fix in fixes.items():
            if piv.has_note(f"default {what}"):
                out.append(Finding("warn", "PIV", f"PIV is using the default {what}.", fix))
        puk_left, _ = parse_tries(piv.get("PUK tries remaining"))
        puk_blocked = puk_left == 0 or piv.has_note("PUK is blocked")
        for what in ("PIN", "PUK"):
            left, total = parse_tries(piv.get(f"{what} tries remaining"))
            if left == 0 or piv.has_note(f"{what} is blocked"):
                fix = "piv_unblock" if what == "PIN" and not puk_blocked else ""
                out.append(Finding("bad", "PIV", f"PIV {what} is blocked.", fix))
            elif left is not None and total and left < total:
                out.append(Finding("warn", "PIV", f"PIV {what}: {left} of {total} tries left."))
        for slot in piv_slots(piv):
            days = slot.days_left()
            if days is not None and days < 0:
                out.append(Finding("bad", "PIV", f"Certificate in slot {slot.slot} has expired."))
            elif days is not None and days < 30:
                out.append(
                    Finding("warn", "PIV", f"Certificate in slot {slot.slot} expires in {days} days.")
                )
    if pgp is not None:
        for key, label in (("PIN tries remaining", "PIN"), ("Admin PIN tries remaining", "Admin PIN")):
            left, _ = parse_tries(pgp.get(key))
            if left == 0:
                out.append(Finding("bad", "OpenPGP", f"OpenPGP {label} is blocked."))
    order = {"bad": 0, "warn": 1, "info": 2, "good": 3}
    out.sort(key=lambda f: order.get(f.level, 9))
    return out


# ---- firmware advisories -----------------------------------------------------------
ADVISORIES_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "advisories.json")


def parse_version(text: str) -> tuple[int, ...] | None:
    """'5.7.1' -> (5, 7, 1). None when the text is not a dotted version."""
    m = re.match(r"^\s*(\d+(?:\.\d+)*)", text or "")
    if not m:
        return None
    parts = [int(x) for x in m.group(1).split(".")]
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts)


def model_name(name: str) -> str:
    """The model without the suffix ykman 5.9 adds for keys with PIN complexity on."""
    return name.removesuffix(" - Enhanced PIN")


def device_family(name: str, firmware: str) -> str:
    """Which advisory family a key belongs to, from ykman's device name and firmware."""
    ver = parse_version(firmware)
    major = ver[0] if ver else 0
    if "NEO" in name:
        return "neo"
    # ykman 5.9 names a Bio key by its edition ("YubiKey C Bio - FIDO Edition").
    if "Bio" in name or name.endswith(("- FIDO Edition", "- Multi-protocol Edition")):
        return "bio"
    if name.startswith("Security Key") or "Security Key" in name and "YubiKey" not in name:
        return "security_key"
    if "FIPS" in name:
        return "fips4" if major == 4 else "yk5_fips"
    if "CSPN" in name:
        return "yk5_cspn"
    if "Edge" in name:
        # 4.x firmware but OTP and U2F only: no PIV or OpenPGP, so the YubiKey 4
        # key generation advisories do not apply.
        return "edge"
    if major == 5 or name.startswith("YubiKey 5"):
        return "yk5"
    if major == 4 or name.startswith("YubiKey 4"):
        return "yk4"
    return "other"


@dataclass
class Advisory:
    id: str
    cves: list[str]
    published: str
    title: str
    severity: str
    cvss: str
    url: str
    apps: list[str]
    affected: list[dict]
    fixed_in: str
    when: str
    action: str
    auto: bool = False  # parsed from Yubico's page by -u, not reviewed by hand
    # CVSS base scores from NVD's record of each CVE, each {"cve", "source",
    # "version", "score", "severity", "vector"}. source is who NVD lists as the
    # scorer: NIST itself, or the CVE's assigner or CISA when NIST has not scored it.
    scores: list[dict] = field(default_factory=list)
    scores_checked: str = ""  # last day -u read the scores from NVD

    def score_texts(self) -> list[str]:
        """Every score, best first, as in "CVSS 3.1: 5.3 MEDIUM (NVD, scored by NIST)"."""
        return [score_text(sc) for sc in sorted(self.scores, key=_score_rank)
                if sc.get("version")]

    def headline_score(self) -> str:
        """The most useful single score: NIST's newest CVSS version, else the newest
        from another scorer on NVD. '' when NVD has none."""
        texts = self.score_texts()
        return texts[0] if texts else ""

    @property
    def label(self) -> str:
        """Yubico's own severity text, or 'Not rated'. CVSS scores are shown next to
        it, from NVD (the number on Yubico's page is not a CVSS base score in every
        case, and its version is only in the link)."""
        return self.severity or "Not rated"

    @property
    def rank(self) -> int:
        """For picking the most serious advisory; does not change any label."""
        if self.severity:
            return SEVERITY_RANK.get(self.severity.lower(), 0)
        # Not rated by Yubico: NIST's (or another source's) CVSS severity decides how
        # prominent it is. The label itself stays Yubico's.
        for sc in sorted(self.scores, key=_score_rank):
            if sc.get("severity"):
                return SEVERITY_RANK.get(sc["severity"].lower(), 0)
        return 0

    @property
    def tone(self) -> str:
        """Display color for the label (a theme color name), nothing more."""
        return {4: "error", 3: "error", 2: "warning", 1: "primary"}.get(self.rank, "warning")

    def matches(self, name: str, firmware: str) -> bool:
        family = device_family(name, firmware)
        ver = parse_version(firmware)
        for rule in self.affected:
            # ykman names a CSPN key like any YubiKey 5 ("CSPN" is not in the name),
            # so CSPN rules also apply to YubiKey 5 keys: a warning that may not
            # apply beats one that can never show.
            fam = rule.get("family")
            if fam != family and not (fam == "yk5_cspn" and family == "yk5"):
                continue
            if "names" in rule and model_name(name) not in rule["names"]:
                continue
            if ver is None:
                continue
            if "versions" in rule:
                listed = rule["versions"] if isinstance(rule["versions"], list) else []
                if any(_same_version(ver, v) for v in listed):
                    return True
                continue
            lo = parse_version(rule.get("from", "0"))
            if lo and ver < lo:
                continue
            if "through" in rule and ver > _top_of(rule["through"]):
                continue
            if "before" in rule and ver >= parse_version(rule["before"]):
                continue
            return True
        return False


def _same_version(ver: tuple[int, ...], text: str) -> bool:
    """'5.7' names every 5.7.x release; '5.7.2' only that one."""
    want = parse_version(text) or ()
    parts = len(text.strip().split("."))
    return ver[:parts] == want[:parts] if parts < 3 else ver == want


def _top_of(text: str) -> tuple[int, ...]:
    """Highest version a 'through' value covers: '5.7' means 5.7.x, all of it."""
    want = parse_version(text) or (0,)
    if len(text.strip().split(".")) == 2:
        return (want[0], want[1], 10**9)
    return want


FAMILY_LABELS = {
    "yk5": "YubiKey 5",
    "yk5_fips": "YubiKey 5 FIPS",
    "yk5_cspn": "YubiKey 5 CSPN",
    "bio": "YubiKey Bio",
    "security_key": "Security Key",
    "yk4": "YubiKey 4",
    "fips4": "YubiKey FIPS (4 Series)",
    "neo": "YubiKey NEO",
}


def describe_rule(rule: dict) -> str:
    """One affected-versions rule in words, such as "YubiKey 5 5.4.0 to 5.7.3"."""
    who = FAMILY_LABELS.get(rule.get("family", ""), str(rule.get("family", "?")))
    if rule.get("names"):
        who = ", ".join(rule["names"])  # only these models of the family
    if rule.get("versions"):
        return f"{who} {', '.join(rule['versions'])}"
    lo, hi, before = rule.get("from"), rule.get("through"), rule.get("before")
    if lo and hi:
        return f"{who} {lo} to {hi}"
    if lo and before:
        return f"{who} {lo} up to (not including) {before}"
    if hi:
        return f"{who} up to {hi}"
    if before:
        return f"{who} before {before}"
    if lo:
        return f"{who} {lo} and later"
    return f"{who}, all versions"


CVSS_VERSIONS = ("4.0", "3.1", "3.0", "2.0")
_SOURCE_ORDER = {"NIST": 0}  # then anyone else NVD lists


def _score_rank(sc: dict) -> tuple[int, int]:
    """NIST before other sources, then the newest CVSS version first."""
    version = sc.get("version", "")
    vrank = CVSS_VERSIONS.index(version) if version in CVSS_VERSIONS else len(CVSS_VERSIONS)
    return (_SOURCE_ORDER.get(sc.get("source", ""), 2), vrank)


def score_text(sc: dict) -> str:
    """"CVSS 3.1: 5.3 MEDIUM (NVD, scored by NIST)"."""
    text = f"CVSS {sc.get('version', '?')}: {sc.get('score', '?')}"
    if sc.get("severity"):
        text += f" {sc['severity'].upper()}"
    return f"{text} (NVD, scored by {sc.get('source') or 'unknown'})"


NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve}"
# NVD names scorers by e-mail address or id; these are the ones on Yubico's CVEs.
_NVD_SOURCES = {"nvd@nist.gov": "NIST", "134c704f-9b21-4f2e-91b3-4a467353bcc0": "CISA-ADP",
                "cve@mitre.org": "MITRE"}
SCORES_MAX_AGE_DAYS = 30  # NVD revises scores; -u reads them again after this


def parse_nvd_scores(cve: str, text: str) -> list[dict]:
    """CVSS base scores for one CVE from NVD's CVE API (JSON 2.0). Raises ValueError."""
    import json

    data = json.loads(text)
    found = data.get("vulnerabilities") or []
    if not found:
        raise ValueError(f"NVD has no record of {cve}")
    metrics = found[0].get("cve", {}).get("metrics", {})
    scores = []
    for key, entries in metrics.items():
        if not key.startswith("cvssMetric") or not isinstance(entries, list):
            continue
        for m in entries:
            cd = m.get("cvssData") or {}
            if cd.get("baseScore") is None or not cd.get("version"):
                continue
            src = str(m.get("source", ""))
            scores.append({
                "cve": cve,
                "source": _NVD_SOURCES.get(src, src),
                "version": str(cd["version"]),
                "score": f"{float(cd['baseScore']):.1f}",
                "severity": clean_text(str(cd.get("baseSeverity")
                                           or m.get("baseSeverity") or "")).upper(),
                "vector": clean_text(str(cd.get("vectorString", ""))),
            })
    return scores


def fill_scores(raw: dict, user_agent: str, fetch=None, nvd_url: str = NVD_URL,
                pause: float = 6.5, today: str = "") -> list[tuple[str, str]]:
    """Read NVD's CVSS scores for every advisory with CVEs whose scores are missing
    or were last read more than SCORES_MAX_AGE_DAYS ago. NVD is the only source.

    Edits raw. Returns (advisory id, what happened) for each one looked up. A failed
    lookup keeps the scores it had. NVD allows about 5 requests in 30 seconds
    without an API key, hence the pause.
    """
    fetch = fetch or (lambda url: fetch_url(url, user_agent))
    today = today or datetime.now().strftime("%Y-%m-%d")
    results = []
    first = True
    for adv in raw.get("advisories", []):
        cves = adv.get("cves") or []
        if not cves:
            continue
        try:
            age = (datetime.strptime(today, "%Y-%m-%d")
                   - datetime.strptime(adv.get("scores_checked", ""), "%Y-%m-%d")).days
        except ValueError:
            age = None
        if adv.get("scores") and age is not None and age <= SCORES_MAX_AGE_DAYS:
            continue
        added, problems = [], []
        for cve in cves:
            if not first and pause and not nvd_url.startswith("file://"):
                time.sleep(pause)
            first = False
            try:
                added += parse_nvd_scores(cve, fetch(nvd_url.format(cve=cve)))
            except (OSError, ValueError) as e:
                problems.append(f"{cve}: {e}")
        if not problems:
            adv["scores"], adv["scores_checked"] = added, today
        found = ", ".join(score_text(sc) for sc in sorted(added, key=_score_rank))
        if problems:
            text = "could not read " + "; ".join(problems)
            results.append((adv["id"], f"{text} (found: {found})" if found else text))
        elif added:
            results.append((adv["id"], found))
        else:
            results.append((adv["id"], "no CVSS score published on NVD yet"))
    return results


SEVERITY_RANK = {"critical": 4, "high": 3, "moderate": 2, "medium": 2, "low": 1}


def most_serious(advisories: list) -> Advisory | None:
    return max(advisories, key=lambda a: a.rank, default=None)


FAMILIES = {"yk5", "yk5_fips", "yk5_cspn", "bio", "security_key", "yk4", "fips4", "neo"}
DEFAULT_INDEX_URL = "https://www.yubico.com/support/security-advisories/"
STALE_DAYS = 180
_YSA_RE = re.compile(r"ysa-(\d{4})-(\d{1,2})", re.IGNORECASE)


def ysa_key(ysa_id: str) -> tuple[int, int] | None:
    """'YSA-2020-03', 'YSA-2020-3' and 'ysa-2020-03' all -> (2020, 3)."""
    m = _YSA_RE.fullmatch(ysa_id.strip())
    return (int(m.group(1)), int(m.group(2))) if m else None


@dataclass
class AdvisoryData:
    reviewed: str = ""
    source: str = ""
    index_url: str = DEFAULT_INDEX_URL
    advisories: list[Advisory] = field(default_factory=list)
    not_firmware: dict[str, str] = field(default_factory=dict)
    not_firmware_urls: dict[str, str] = field(default_factory=dict)  # id -> its page
    needs_review: list[dict] = field(default_factory=list)
    checked: str = ""  # last day -u compared the data with Yubico's index
    error: str = ""
    path: str = ""
    origin: str = ""  # "bundled" or "local"

    def for_device(self, name: str, firmware: str) -> list[Advisory]:
        return [a for a in self.advisories if a.matches(name, firmware)]

    def known_keys(self) -> set[tuple[int, int]]:
        ids = [a.id for a in self.advisories] + list(self.not_firmware)
        return {k for k in (ysa_key(i) for i in ids) if k}

    def age_days(self, today: datetime | None = None) -> int | None:
        """Days since the data was last reviewed or checked against Yubico's index."""
        try:
            latest = datetime.strptime(max(self.reviewed, self.checked), "%Y-%m-%d")
        except ValueError:
            return None
        return ((today or datetime.now()) - latest).days

    def is_stale(self) -> bool:
        age = self.age_days()
        return age is not None and age > STALE_DAYS


def validate_advisory_json(raw: object) -> list[str]:
    """Problems that make advisory data unusable. An empty list means it is fine."""
    if not isinstance(raw, dict):
        return ["the file is not a JSON object"]
    problems = []
    try:
        datetime.strptime(str(raw.get("reviewed", "")), "%Y-%m-%d")
    except ValueError:
        problems.append("'reviewed' is not a yyyy-mm-dd date")
    items = raw.get("advisories")
    if not isinstance(items, list) or not items:
        return problems + ["'advisories' is missing or empty"]
    for n, a in enumerate(items, start=1):
        where = f"advisory {n}"
        if not isinstance(a, dict):
            problems.append(f"{where} is not an object")
            continue
        where = str(a.get("id") or where)
        for k in ("id", "title", "severity", "cvss", "published", "url", "fixed_in",
                  "when", "action"):
            if k in a and not isinstance(a[k], str):
                problems.append(f"{where}: '{k}' must be text")
        for k in ("cves", "apps"):
            if k in a and (not isinstance(a[k], list)
                           or not all(isinstance(x, str) for x in a[k])):
                problems.append(f"{where}: '{k}' must be a list of text")
        for sc in a.get("scores", []) if isinstance(a.get("scores", []), list) else [None]:
            if (not isinstance(sc, dict) or not all(isinstance(v, str) for v in sc.values())
                    or not re.fullmatch(r"\d{1,2}(\.\d)?", sc.get("score", ""))
                    or sc.get("version") not in CVSS_VERSIONS
                    or not sc.get("source")):
                problems.append(f"{where}: bad CVSS score {sc!r} (needs source, score such "
                                "as \"5.3\", and version 2.0, 3.0, 3.1 or 4.0)")
        if not ysa_key(str(a.get("id", ""))):
            problems.append(f"{where}: id is not a YSA-yyyy-nn id")
        if not str(a.get("url", "")).startswith(("https://", "file://")):  # as fetch_url
            problems.append(f"{where}: url is not https")
        rules = a.get("affected")
        if not isinstance(rules, list) or not rules:
            problems.append(f"{where}: 'affected' is missing or empty")
            continue
        for rule in rules:
            if not isinstance(rule, dict) or rule.get("family") not in FAMILIES:
                problems.append(f"{where}: unknown family in {rule!r}")
                continue
            versions = [rule.get(k) for k in ("from", "through", "before") if k in rule]
            listed = rule.get("versions", [])
            if not isinstance(listed, list):
                problems.append(f"{where}: 'versions' must be a list in {rule!r}")
                listed = []
            versions += list(listed)
            if any(not isinstance(v, str) or parse_version(v) is None for v in versions):
                problems.append(f"{where}: bad version in {rule!r} (versions are strings "
                                "such as \"5.4.3\")")
            names = rule.get("names", [])
            if not isinstance(names, list) or not all(isinstance(x, str) for x in names):
                problems.append(f"{where}: 'names' must be a list of strings")
    for k in ("checked", "source"):
        if k in raw and not isinstance(raw[k], str):
            problems.append(f"'{k}' must be text")
    if "checked" in raw and raw["checked"]:
        try:
            datetime.strptime(str(raw["checked"]), "%Y-%m-%d")
        except ValueError:
            problems.append("'checked' is not a yyyy-mm-dd date")
    if "index_url" in raw and not (isinstance(raw["index_url"], str)
                                   and raw["index_url"].startswith("https://")):
        problems.append("'index_url' must be an https URL")
    review = raw.get("needs_review", [])
    if not isinstance(review, list):
        problems.append("'needs_review' must be a list")
    elif not all(isinstance(x, dict) and all(isinstance(v, str) for v in x.values())
                 for x in review):
        problems.append("each 'needs_review' entry must be an object of text values")
    urls = raw.get("not_firmware_urls", {})
    if not isinstance(urls, dict) or any(
            not ysa_key(str(k)) or not str(v).startswith("https://") for k, v in urls.items()):
        problems.append("'not_firmware_urls' must map YSA ids to https URLs")
    nf = raw.get("reviewed_not_firmware", {})
    if not isinstance(nf, dict) or any(not ysa_key(str(k)) or not isinstance(v, str)
                                       for k, v in nf.items()):
        problems.append("'reviewed_not_firmware' must map YSA ids to reasons")
    return problems


def advisories_from_json(raw: dict, path: str = "", origin: str = "") -> AdvisoryData:
    # Downloaded text is shown in the terminal: no control characters.
    c = clean_text
    items = [
        Advisory(
            id=c(a["id"]),
            cves=[c(x) for x in a.get("cves", [])],
            published=c(a.get("published", "")),
            title=c(a.get("title", "")),
            severity=c(a.get("severity", "")),
            cvss=c(a.get("cvss", "")),
            url=c(a.get("url", "")),
            apps=[c(x) for x in a.get("apps", [])],
            affected=list(a.get("affected", [])),
            fixed_in=c(a.get("fixed_in", "")),
            when=c(a.get("when", "")),
            action=c(a.get("action", "")),
            auto=bool(a.get("auto", False)),
            scores=[{k: c(str(v)) for k, v in sc.items()} for sc in a.get("scores", [])],
            scores_checked=c(a.get("scores_checked", "")),
        )
        for a in raw.get("advisories", [])
    ]
    return AdvisoryData(
        reviewed=raw.get("reviewed", ""),
        source=raw.get("source", ""),
        index_url=raw.get("index_url", DEFAULT_INDEX_URL),
        advisories=items,
        not_firmware={c(k): c(v) for k, v in raw.get("reviewed_not_firmware", {}).items()},
        not_firmware_urls={c(k): c(v) for k, v in raw.get("not_firmware_urls", {}).items()},
        needs_review=[{c(k): c(v) for k, v in x.items()} for x in raw.get("needs_review", [])],
        checked=raw.get("checked", ""),
        path=path,
        origin=origin,
    )


def load_advisories(path: str = ADVISORIES_FILE, origin: str = "bundled") -> AdvisoryData:
    import json

    try:
        with open(path) as f:
            raw = json.load(f)
    except (OSError, ValueError) as e:
        return AdvisoryData(error=f"could not read {path}: {e}", path=path, origin=origin)
    problems = validate_advisory_json(raw)
    if problems:
        return AdvisoryData(error=f"{path} is not valid: {problems[0]}", path=path,
                            origin=origin)
    return advisories_from_json(raw, path, origin)


def local_advisories_path() -> str:
    base = os.environ.get("XDG_DATA_HOME") or os.path.expanduser("~/.local/share")
    return os.path.join(base, "keydash", "advisories.json")


def load_best_advisories() -> AdvisoryData:
    """The newer of the bundled data and the local copy written by --update-advisories."""
    bundled = load_advisories(ADVISORIES_FILE, "bundled")
    path = local_advisories_path()
    if not os.path.exists(path):
        return bundled
    downloaded = load_advisories(path, "local")
    if downloaded.error:
        return bundled if not bundled.error else downloaded
    if bundled.error or downloaded.reviewed >= bundled.reviewed:
        return downloaded
    return bundled


def fetch_url(url: str, user_agent: str, timeout: float = 20.0,
              limit: int = 4 * 1024 * 1024) -> str:
    """GET a URL (https, or file:// for tests) and return its text. Raises OSError."""
    return fetch_bytes(url, user_agent, timeout, limit).decode("utf-8", "replace")


def fetch_bytes(url: str, user_agent: str, timeout: float = 20.0,
                limit: int = 4 * 1024 * 1024) -> bytes:
    """GET a URL (https, or file:// for tests) and return its bytes. Raises OSError."""
    import http.client
    import urllib.error
    import urllib.request

    if not url.startswith(("https://", "file://")):
        raise OSError(f"refusing to fetch a non-https URL: {url}")

    class HttpsOnly(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            if not newurl.startswith("https://"):
                raise urllib.error.URLError(f"refused a redirect to {newurl}")
            return super().redirect_request(req, fp, code, msg, headers, newurl)

    opener = urllib.request.build_opener(HttpsOnly)
    try:
        req = urllib.request.Request(url, headers={"User-Agent": user_agent})
        with opener.open(req, timeout=timeout) as resp:
            body = resp.read(limit + 1)
    except urllib.error.HTTPError as e:
        raise OSError(f"HTTP {e.code} from {url}") from e
    except urllib.error.URLError as e:
        raise OSError(f"could not reach {url}: {e.reason}") from e
    except (http.client.HTTPException, ValueError) as e:
        # IncompleteRead, a bad status line, InvalidURL, a host name that cannot be
        # encoded (UnicodeError is a ValueError) and the like.
        raise OSError(f"could not read {url}: {type(e).__name__}: {e}") from e
    if len(body) > limit:
        raise OSError(f"{url} is larger than {limit // (1024 * 1024)} MiB")
    return body


@dataclass
class UpdateResult:
    status: str  # "updated", "current", "older", "error"
    message: str
    data: AdvisoryData | None = None


def update_advisories(url: str, current: AdvisoryData, user_agent: str,
                      dest: str | None = None) -> UpdateResult:
    """Download advisory data, validate it, and save it if it is newer than `current`."""
    import json

    try:
        text = fetch_url(url, user_agent)
    except OSError as e:
        return UpdateResult("error", str(e))
    try:
        raw = json.loads(text)
    except ValueError as e:
        return UpdateResult("error", f"the download is not JSON ({e})")
    problems = validate_advisory_json(raw)
    if problems:
        more = f" (and {len(problems) - 1} more)" if len(problems) > 1 else ""
        return UpdateResult("error", f"the download is not valid advisory data: "
                                     f"{problems[0]}{more}")
    dest = dest or local_advisories_path()
    fresh = advisories_from_json(raw, dest, "local")
    if current.reviewed and fresh.reviewed < current.reviewed:
        return UpdateResult("older", f"the download was reviewed {fresh.reviewed}, older "
                                     f"than the data in use ({current.reviewed}); kept "
                                     "the current data", fresh)
    if current.reviewed == fresh.reviewed and current.origin == "local":
        return UpdateResult("current", f"already up to date (reviewed {fresh.reviewed})",
                            current)
    try:
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        tmp = dest + ".tmp"
        with open(tmp, "w") as f:
            f.write(text)
        os.replace(tmp, dest)
    except OSError as e:
        return UpdateResult("error", f"could not save {dest}: {e}")
    return UpdateResult("updated", f"{len(fresh.advisories)} advisories, reviewed "
                                   f"{fresh.reviewed}, saved to {dest}", fresh)


def listed_advisory_ids(index_html: str) -> set[tuple[int, int]]:
    """Every distinct YSA id mentioned on Yubico's index page."""
    return {(int(m.group(1)), int(m.group(2))) for m in _YSA_RE.finditer(index_html)}


def unreviewed_advisories(index_html: str, data: AdvisoryData,
                          base_url: str = DEFAULT_INDEX_URL) -> list[tuple[str, str]]:
    """(YSA id, link) for ids on Yubico's index page that the data has not reviewed.

    Newest first. The link comes from the index page when it has one for that id.
    """
    known = data.known_keys()
    links = index_links(index_html, base_url)
    found: dict[tuple[int, int], tuple[str, str]] = {}
    for m in _YSA_RE.finditer(index_html):
        key = (int(m.group(1)), int(m.group(2)))
        found.setdefault(key, (f"YSA-{key[0]}-{key[1]:02d}", links.get(key, base_url)))
    return [found[k] for k in sorted(set(found) - known, reverse=True)]


def index_links(index_html: str, base_url: str = DEFAULT_INDEX_URL) -> dict:
    """{(year, number): page URL} from the links on Yubico's index. An id counts when
    it is in the link or in its text: one page can cover two advisories, as in
    "Security advisory: YSA-2020-02, YSA-2020-3"."""
    from urllib.parse import urljoin

    # Pages on yubico.com are https. A local index (the tests) may link local pages;
    # a real one must never point keydash at local files.
    allowed = ("https://", "file://") if base_url.startswith("file://") else ("https://",)
    links: dict[tuple[int, int], str] = {}
    for m in re.finditer(r'<a\b[^>]*?href="([^"]+)"[^>]*>(.*?)</a>', index_html,
                         re.IGNORECASE | re.DOTALL):
        url = urljoin(base_url, m.group(1))
        if not url.startswith(allowed):
            continue
        for found in _YSA_RE.finditer(m.group(1) + " " + m.group(2)):
            links.setdefault((int(found.group(1)), int(found.group(2))), url)
    return links


# ---- reading a Yubico advisory page ------------------------------------------------
# Yubico writes affected versions as prose ("YubiKey 5 Series versions prior to
# 5.7"). parse_advisory_page() reads the common phrasings. Anything it cannot read
# confidently is reported as needing review instead of being guessed.

_V = r"(\d+\.\d+(?:\.\d+)?)"
# Product lines, most specific first. (pattern, family, exact model name or None)
_PRODUCTS = [
    (r"YubiHSM(?: 2)?(?: FIPS)?", None, None),  # ends a key's sentence; not a key family
    (r"YubiKey 5 NFC FIPS", "yk5_fips", None),
    (r"YubiKey 5(?:C)?(?: NFC| Nano| Ci)? FIPS(?: Series)?", "yk5_fips", None),
    (r"YubiKey (?:5(?: NFC| Nano| C| Ci)? )?CSPN(?: Series)?", "yk5_cspn", None),
    (r"YubiKey (?:C )?Bio(?: Series)?(?: - [A-Za-z -]+Edition)?", "bio", None),
    (r"YubiKey FIPS(?: \(4 Series\)| Series)", "fips", None),  # 4 or 5 by version
    # Short forms inside a list that began with "YubiKey": "..., FIPS Series: 5.4.2".
    (r"\bFIPS Series", "fips", None),
    (r"\bCSPN Series", "yk5_cspn", None),
    (r"\bBio Series", "bio", None),
    (r"(?:FIDO U2F )?Security Key(?: NFC)?(?: Series| by Yubico)?", "security_key", None),
    (r"YubiKey 5 NFC(?![ A-Za-z]*(?:FIPS|CSPN))", "yk5", "YubiKey 5 NFC"),
    (r"YubiKey 5(?: Series)?", "yk5", None),
    (r"YubiKey 4(?: Series)?", "yk4", None),
    (r"YubiKey NEO", "neo", None),
]
_SOFTWARE_HINTS = re.compile(
    r"\b(SDK|library|libykpiv|libfido2|python-fido2|pam-u2f|yubihsm-shell|yubihsm-connector|"
    r"YubiKey Manager|Yubico Authenticator|Validation Server|PIV Tool|Minidriver|"
    r"webauthn-server|NEO Manager|WebUSB|Chrome|plugin|software)\b", re.IGNORECASE)
_SECTION_END = re.compile(
    r"\b(Not Affected|Unaffected|How to tell|Customer Actions|Mitigation|Issue Details|"
    r"Timeline|Severity|Recommendations?|Acknowledg|References)\b", re.IGNORECASE)
_DASHES = str.maketrans({"\u2013": "-", "\u2014": "-", "\u2019": "'", "\u2018": "'",
                         "\u201c": '"', "\u201d": '"', "\u00a0": " "})


def page_text(html: str) -> str:
    """Visible text of an HTML page, whitespace collapsed, punctuation made ASCII."""
    import html as htmllib

    text = re.sub(r"<script.*?</script>|<style.*?</style>|<[^>]+>", " ", html, flags=re.S)
    text = clean_text(htmllib.unescape(text).translate(_DASHES))
    text = text.encode("ascii", "replace").decode("ascii").replace("?", " ")
    return " ".join(text.split())


def _ranges(segment: str) -> list[dict]:
    """Version rules found in one product's sentence."""
    # Drop what is not about affected versions: fixes, "and newer", side notes.
    seg = re.sub(r"Fixed in(?: firmware)? versions?\s+" + _V + r"(?:\s+and\s+newer)?", " ",
                 segment, flags=re.IGNORECASE)
    seg = re.sub(_V + r"\s+and\s+(?:newer|later|above)", " ", seg)
    seg = re.sub(r"there is no (?:released )?(?:firmware )?version\s+" + _V, " ", seg)
    rules = []
    for a, b in re.findall(_V + r"\s*(?:through|to|-)\s*" + _V, seg):
        rules.append({"from": a, "through": b})
    seg = re.sub(_V + r"\s*(?:through|to|-)\s*" + _V, " ", seg)
    for v in re.findall(r"(?:prior to|before|below|older than|earlier than)\s+(?:version\s+)?"
                        + _V, seg):
        rules.append({"before": v})
    for v in re.findall(r"up to and including\s+(?:version\s+)?" + _V, seg):
        rules.append({"through": v})
    for v in re.findall(_V + r"\s+and\s+(?:older|earlier|prior|below)", seg):
        rules.append({"through": v})
    if not rules:
        found = re.findall(_V, seg)
        if found and (re.search(r"\b(?:versions?|firmware)\b", seg)
                      or re.match(r"\s*:?\s*(?:Series\s*:?\s+)?" + _V, seg)):
            rules.append({"versions": found})
    return rules


@dataclass
class ParsedAdvisory:
    id: str
    url: str
    title: str = ""
    published: str = ""
    cves: list[str] = field(default_factory=list)
    severity: str = ""
    cvss: str = ""
    affected: list[dict] = field(default_factory=list)
    kind: str = ""  # "firmware", "software", or "unknown"
    reason: str = ""  # for software: what it affects; for unknown: why
    summary: str = ""
    mitigation: str = ""


def _sentence(text: str, limit: int = 300) -> str:
    text = text.strip()
    if len(text) <= limit:
        return text
    cut = text[:limit]
    end = max(cut.rfind(". "), cut.rfind("; "))
    return cut[: end + 1] if end > 80 else cut.rstrip() + "..."


def parse_advisory_page(ysa_id: str, url: str, html: str) -> ParsedAdvisory:
    text = page_text(html)
    adv = ParsedAdvisory(id=ysa_id, url=url)
    key = ysa_key(ysa_id)
    id_re = rf"YSA-{key[0]}-0?{key[1]}" if key else re.escape(ysa_id)
    # The heading repeats ("Security Advisory YSA-x Security Advisory YSA-x - Title");
    # the title is the text after the last repeat, before "Published Date".
    m = re.search(rf"Security [Aa]dvisory {id_re}(?:,\s*YSA-\d{{4}}-\d+)*\s*(?:-\s*)?"
                  r"((?:(?!Security [Aa]dvisory).)+?)\s+(?:Published|Tracking IDs)", text)
    adv.title = m.group(1).strip(" -") if m else ""
    m = re.search(r"Published(?: [Dd]ate)?:?\s*(\d{4}-\d{2}-\d{2})", text)
    adv.published = m.group(1) if m else ""
    head = text[: text.find("Affected")] if "Affected" in text else text[:3000]
    adv.cves = sorted(set(re.findall(r"CVE-\d{4}-\d{4,}", head)))
    m = re.search(r"CVSS(?: score)?:?\s*(\d+(?:\.\d)?)", text)
    adv.cvss = m.group(1) if m else ""
    m = re.search(r"\b(critical|high|moderate|medium|low)\b(?: severity| rated|"
                  r" vulnerability)", text, re.IGNORECASE) or \
        re.search(r"Severity(?: rating)?:?\s*(Critical|High|Moderate|Medium|Low)", text,
                  re.IGNORECASE)
    # Keep Yubico's word as written (only the case is normalized). With no word on
    # the page the severity stays empty and the CVSS score is shown instead.
    adv.severity = m.group(1).capitalize() if m else ""
    m = re.search(r"Summary\s+(.+?)(?=\s+Affected)", text)
    adv.summary = _sentence(m.group(1)) if m else ""
    m = re.search(r"Mitigation\s+(.+?)(?=\s+(?:Issue Details|Timeline|Acknowledg|Severity|"
                  r"How to)\b)", text)
    adv.mitigation = _sentence(m.group(1)) if m else ""

    if re.search(r"No Yubico hardware is affected|Affected Software\b", text):
        m = re.search(r"Affected Software\s+(.+?)(?=\s+(?:See |How to|Customer|Not Affected))",
                      text, re.IGNORECASE)
        adv.kind = "software"
        adv.reason = _sentence(m.group(1), 120) if m else "no Yubico hardware is affected"
        return adv
    # The affected list: "Affected", optionally "Devices"/"Products", then a key model.
    m = re.search(r"(?<!Not )\bAffected(?: [Dd]evices| [Pp]roducts)?\s+"
                  r"(?=(?:All )?(?:YubiKey|Security Key|FIDO U2F))(.+)", text)
    if not m:
        m2 = re.search(r"(?<!Not )\bAffected (?:[Pp]roducts?|[Ss]oftware|[Dd]evices)\s+(.+)",
                       text)
        if m2 and _SOFTWARE_HINTS.search(m2.group(1)[:400]):
            adv.kind, adv.reason = "software", _sentence(m2.group(1), 120)
        else:
            adv.kind, adv.reason = "unknown", "no list of affected keys found on the page"
        return adv
    section = m.group(1)
    end = _SECTION_END.search(section)
    section = section[: end.start()] if end else section[:1500]
    # Sentences that say what is NOT affected must not count.
    section = re.sub(r"[^.]*\b(?:not (?:affected|impacted)|unaffected|does not affect)[^.]*\.?",
                     " ", section, flags=re.IGNORECASE)

    hits = []
    for pattern, family, model in _PRODUCTS:
        for pm in re.finditer(pattern, section):
            if any(s <= pm.start() < e for s, e, *_ in hits):
                continue
            hits.append((pm.start(), pm.end(), family, model))
    hits.sort()
    unread = []
    for n, (start, end_, family, model) in enumerate(hits):
        stop = hits[n + 1][0] if n + 1 < len(hits) else len(section)
        if family is None:
            continue
        rules = _ranges(section[end_:stop])
        if not rules and re.search(_V, section[end_:stop]):
            # Versions are given but could not be read: an entry without this line
            # would never warn its owners, so a person must look at it.
            unread.append(section[start:end_])
        for rule in rules:
            versions = [rule[k] for k in ("from", "through", "before") if k in rule]
            versions += rule.get("versions", [])
            majors = {v.split(".")[0] for v in versions}
            fam = family
            if fam == "fips":
                fam = "fips4" if majors == {"4"} else "yk5_fips"
            if fam in ("yk5", "yk5_fips", "yk5_cspn", "bio") and majors - {"5"}:
                continue  # a version that cannot belong to this product line
            if fam == "security_key" and "from" not in rule and "versions" not in rule:
                # "Security Key Series" is the 5-generation line; the older FIDO U2F
                # Security Key (firmware 1.x to 4.x) is a different product.
                rule["from"] = "5.0.0"
            rule["family"] = fam
            if model:
                rule["names"] = [model]
            if rule not in adv.affected:
                adv.affected.append(rule)

    if adv.affected and unread:
        adv.kind = "unknown"
        adv.reason = ("firmware versions for " + ", ".join(dict.fromkeys(unread))
                      + " could not be read")
    elif adv.affected:
        adv.kind = "firmware"
    elif _SOFTWARE_HINTS.search(section) or not hits:
        adv.kind, adv.reason = "software", _sentence(section, 120)
    else:
        adv.kind = "unknown"
        adv.reason = "key models are named, but no firmware versions could be read"
    return adv


_APP_WORDS = [("FIDO2", r"\bFIDO2?\b|\bCTAP|passkey"), ("FIDO U2F", r"\bU2F\b"),
              ("PIV", r"\bPIV\b|smart card"), ("OpenPGP", r"OpenPGP"), ("OATH", r"\bOATH\b"),
              ("OTP", r"\bOTP\b"), ("YubiHSM Auth", r"YubiHSM Auth")]


def advisory_entry(p: ParsedAdvisory) -> dict:
    """advisories.json entry for an advisory parsed from Yubico's page."""
    key = ysa_key(p.id)
    apps = [name for name, pat in _APP_WORDS if re.search(pat, p.summary)]
    return {
        "id": f"YSA-{key[0]}-{key[1]:02d}" if key else p.id,
        "cves": p.cves,
        "published": p.published,
        "title": p.title or p.id,
        "severity": p.severity,
        "cvss": p.cvss,
        "url": p.url,
        "apps": apps or ["see the advisory"],
        "affected": p.affected,
        "fixed_in": "",
        "when": p.summary or "See Yubico's advisory page.",
        "action": p.mitigation or "See Yubico's advisory page.",
        "auto": True,
    }


@dataclass
class RefreshItem:
    id: str
    url: str
    outcome: str  # "firmware", "software", "review"
    text: str


def refresh_from_index(raw: dict, index_html: str, index_url: str, user_agent: str,
                       fetch=None, limit: int = 25) -> list[RefreshItem]:
    """Add advisories from Yubico's index that `raw` does not cover yet. Edits `raw`.

    Firmware advisories whose affected versions can be read become entries marked
    "auto"; software advisories go to reviewed_not_firmware; anything else goes to
    needs_review (and is tried again on the next run).
    """
    fetch = fetch or (lambda url: fetch_url(url, user_agent))
    data = advisories_from_json(raw)
    data.needs_review = []  # retry these
    raw["needs_review"] = []
    items = []
    for ysa_id, url in unreviewed_advisories(index_html, data, index_url)[:limit]:
        try:
            parsed = parse_advisory_page(ysa_id, url, fetch(url))
        except OSError as e:
            parsed = ParsedAdvisory(ysa_id, url, kind="unknown", reason=f"could not load: {e}")
        if parsed.kind == "firmware":
            entry = advisory_entry(parsed)
            raw.setdefault("advisories", []).append(entry)
            items.append(RefreshItem(ysa_id, url, "firmware", entry["title"]))
        elif parsed.kind == "software":
            raw.setdefault("reviewed_not_firmware", {})[ysa_id] = \
                f"{parsed.reason} (read automatically)"
            if url.startswith("https://") and url != index_url:
                raw.setdefault("not_firmware_urls", {})[ysa_id] = url
            items.append(RefreshItem(ysa_id, url, "software", parsed.reason))
        else:
            raw["needs_review"].append({"id": ysa_id, "url": url, "title": parsed.title,
                                        "published": parsed.published,
                                        "reason": parsed.reason})
            items.append(RefreshItem(ysa_id, url, "review", parsed.reason))
    # Fill in the page of not-firmware entries that have none yet (data from before
    # keydash kept them).
    links = index_links(index_html, index_url)
    for ysa_id in raw.get("reviewed_not_firmware", {}):
        key = ysa_key(ysa_id)
        if (key in links and links[key].startswith("https://")
                and ysa_id not in raw.get("not_firmware_urls", {})):
            raw.setdefault("not_firmware_urls", {})[ysa_id] = links[key]
    return items


def empty_advisory_data() -> dict:
    """A starting point for rebuilding the data from Yubico's index alone, used when
    the data in use does not load and no download is available. Every advisory it
    gets is read from Yubico's pages (marked "auto"); none is hand-reviewed, so
    'reviewed' is a date that any curated file beats."""
    return {
        "reviewed": "2000-01-01",
        "source": DEFAULT_INDEX_URL,
        "index_url": DEFAULT_INDEX_URL,
        "notes": ["Rebuilt by keydash -u from Yubico's advisory pages only, because the "
                  "data in use did not load and no download was available. Older pages "
                  "that could not be read are listed under needs_review."],
        "advisories": [],
        "reviewed_not_firmware": {},
        "needs_review": [],
    }


def save_advisories(raw: dict, dest: str | None = None) -> str:
    """Validate and write advisory data atomically. Returns the path. Raises OSError."""
    import json

    problems = validate_advisory_json(raw)
    if problems:
        raise OSError(f"refusing to save invalid advisory data: {problems[0]}")
    dest = dest or local_advisories_path()
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    tmp = dest + ".tmp"
    with open(tmp, "w") as f:
        json.dump(raw, f, indent=2)
        f.write("\n")
    os.replace(tmp, dest)
    return dest


def read_raw(path: str) -> dict:
    import json

    with open(path) as f:
        return json.load(f)


# ---- write actions -------------------------------------------------------------------
# Each builder returns the ykman arguments plus the lines to write to stdin, in the
# exact order ykman prompts for them. With piped stdin ykman reads one line per
# prompt and skips its own "repeat for confirmation" prompt, so callers must make
# the user confirm new values before building the action.

PIV_DEFAULT_PIN = "123456"
PIV_DEFAULT_PUK = "12345678"
PIV_DEFAULT_MGMT_KEY = "010203040506070801020304050607080102030405060708"


@dataclass
class Action:
    args: list[str]
    lines: list[str]
    label: str


def fido_pin_action(new_pin: str, current_pin: str | None) -> Action:
    """Set (no current PIN) or change the FIDO2 PIN."""
    lines = ([current_pin] if current_pin is not None else []) + [new_pin]
    label = "Change FIDO2 PIN" if current_pin is not None else "Set FIDO2 PIN"
    return Action(["fido", "access", "change-pin"], lines, label)


def piv_pin_action(current_pin: str, new_pin: str) -> Action:
    return Action(["piv", "access", "change-pin"], [current_pin, new_pin], "Change PIV PIN")


def piv_puk_action(current_puk: str, new_puk: str) -> Action:
    return Action(["piv", "access", "change-puk"], [current_puk, new_puk], "Change PIV PUK")


def piv_protect_mgmt_action(pin: str, already_protected: bool,
                            current_key: str | None, algorithm: str = "") -> Action:
    """Replace the PIV management key with a random one stored on the key behind the PIN.

    already_protected: the key is stored or derived from the PIN today, so ykman only
        asks for the PIN.
    current_key: hex of a custom current key, or None for the default key. The
        default key is public, so it goes on the command line; a custom key is a
        secret and goes on stdin before the PIN.
    """
    args = ["piv", "access", "change-management-key", "--protect"]
    if algorithm:
        # Keep the key's type: ykman before 5.5 would otherwise switch it to TDES.
        args += ["--algorithm", algorithm]
    if already_protected:
        lines = [pin]
    elif current_key is None:
        args += ["--management-key", PIV_DEFAULT_MGMT_KEY]
        lines = [pin]
    else:
        lines = [current_key, pin]
    return Action(args, lines, "Protect PIV management key")


def oath_password_action(new_password: str, current_password: str | None) -> Action:
    """Set or change the OATH password.

    current_password must be given only when ykman will prompt for it: the OATH
    application is locked and ykman has no remembered key for it. Sending it when
    ykman does not ask would make it the new password.
    """
    lines = ([current_password] if current_password is not None else []) + [new_password]
    label = "Change OATH password" if current_password is not None else "Set OATH password"
    return Action(["oath", "access", "change"], lines, label)


def validate_fido_pin(pin: str, min_len: int = 4, what: str = "FIDO2 PIN") -> str:
    n = len(pin.encode("utf-8"))
    if len(pin) < min_len:
        return f"The {what} must be at least {min_len} characters."
    if n > 63:
        return f"The {what} must be at most 63 bytes."
    return ""


def validate_piv_code(code: str, what: str = "PIN") -> str:
    if not code.isascii():
        return f"The PIV {what} must use plain ASCII characters."
    if not 6 <= len(code) <= 8:
        return f"The PIV {what} must be 6 to 8 characters."
    return ""


def validate_oath_password(password: str) -> str:
    return "" if password else "The password cannot be empty."


# ---- OATH accounts -----------------------------------------------------------------
# These mirror ykman's own rules (yubikit.oath.parse_b32_key, CredentialData.parse_uri
# and _format_cred_id) so an account added here gets the id ykman would give it.

OATH_ALGORITHMS = ("SHA1", "SHA256", "SHA512")
OATH_DIGITS = (6, 7, 8)


@dataclass
class NewOathAccount:
    name: str
    secret: str  # base32, normalized: upper case, no spaces, padded
    issuer: str = ""
    oath_type: str = "TOTP"
    algorithm: str = "SHA1"
    digits: int = 6
    period: int = 30
    counter: int = 0
    touch: bool = False

    @property
    def cred_id(self) -> str:
        return format_cred_id(self.issuer, self.name, self.oath_type, self.period)


def normalize_b32(secret: str) -> str:
    """Normalize a base32 secret the way ykman does. Raises ValueError if invalid."""
    import base64
    import binascii

    key = secret.upper().replace(" ", "").replace("-", "")
    key += "=" * (-len(key) % 8)
    try:
        raw = base64.b32decode(key)
    except (binascii.Error, ValueError) as e:
        raise ValueError("The secret is not valid base32 (letters A-Z and digits 2-7).") \
            from e
    if len(raw) < 2:
        raise ValueError("The secret is too short.")
    return key


def format_cred_id(issuer: str, name: str, oath_type: str = "TOTP", period: int = 30) -> str:
    cred_id = f"{issuer}:{name}" if issuer else name
    if oath_type.upper() == "TOTP" and period != 30:
        cred_id = f"{period}/{cred_id}"
    return cred_id


def parse_otpauth(uri: str) -> NewOathAccount:
    """Parse an otpauth:// URI like ykman's CredentialData.parse_uri. Raises ValueError."""
    from urllib.parse import parse_qs, unquote, urlparse

    parsed = urlparse(uri.strip())
    if parsed.scheme != "otpauth":
        raise ValueError("Not an otpauth:// URI.")
    oath_type = (parsed.hostname or "").upper()
    if oath_type not in ("TOTP", "HOTP"):
        raise ValueError("The URI must be otpauth://totp/... or otpauth://hotp/...")
    params = {k: v[0] for k, v in parse_qs(parsed.query).items()}
    name = unquote(parsed.path)[1:]
    issuer = ""
    if ":" in name:
        issuer, name = name.split(":", 1)
    if "secret" not in params:
        raise ValueError("The URI has no secret.")
    algorithm = params.get("algorithm", "SHA1").upper()
    if algorithm not in OATH_ALGORITHMS:
        raise ValueError(f"Unsupported algorithm {algorithm}.")
    try:
        digits = int(params.get("digits", 6))
        period = int(params.get("period", 30))
        counter = int(params.get("counter", 0))
    except ValueError as e:
        raise ValueError("digits, period and counter must be numbers.") from e
    issuer = params.get("issuer", issuer)
    if oath_type == "TOTP" and issuer == "Steam" and digits == 5:
        # Steam links say 5 digits; the key stores 6 and ykman shows Steam's own
        # 5-character codes for it (as ykman's own add-uri does).
        digits = 6
    acct = NewOathAccount(
        name=name,
        secret=normalize_b32(params["secret"]),
        issuer=issuer,
        oath_type=oath_type,
        algorithm=algorithm,
        digits=digits,
        period=period,
        counter=counter,
    )
    # Refuse here what the key cannot store, so the form never shows an
    # impossible value (and never fails while holding the secret).
    problem = validate_new_oath(acct)
    if problem:
        raise ValueError(problem)
    return acct


_PERIOD_PREFIX = re.compile(r"^\d+/")


def oath_name_problem(issuer: str, name: str) -> str:
    """Why an issuer and account name cannot be stored safely, or ''."""
    if not name:
        return "The account name is empty."
    if any(ord(c) < 32 for c in issuer + name) or has_unsafe_chars(issuer + name):
        return "The name and issuer cannot contain line breaks or control characters."
    if len(name.encode()) > 64:
        return "The account name must be at most 64 bytes."
    if ":" in issuer:
        return "The issuer cannot contain ':'."
    # The key stores "period/issuer:name"; a leading "123/" would be read back as
    # the period, and the codes would be calculated with it.
    if _PERIOD_PREFIX.match(issuer or name):
        return ("The " + ("issuer" if issuer else "account name")
                + " cannot start with digits and '/' (read as the time period).")
    return ""


def validate_new_oath(acct: NewOathAccount) -> str:
    """Problems ykman would refuse, caught before anything is sent. '' when fine."""
    problem = oath_name_problem(acct.issuer, acct.name)
    if problem:
        return problem
    if acct.digits not in OATH_DIGITS:
        return "Digits must be 6, 7 or 8."
    if acct.algorithm not in OATH_ALGORITHMS:
        return "Unsupported algorithm."
    if acct.oath_type == "TOTP" and not 1 <= acct.period <= 3600:
        return "The period must be 1 to 3600 seconds."
    if acct.oath_type == "HOTP" and not 0 <= acct.counter <= 0xFFFFFFFF:
        return "The counter must be 0 to 4294967295."
    try:
        normalize_b32(acct.secret)
    except ValueError as e:
        return str(e)
    return ""


def oath_add_action(acct: NewOathAccount, password: str | None) -> Action:
    """Add (or, after the caller confirmed it, replace) an OATH account.

    ykman asks for the secret first and the OATH password second (only when it
    needs one). The secret is validated beforehand, because ykman re-prompts on an
    invalid secret and would read the password line as a second secret.
    --force skips ykman's own overwrite question; the caller asks the user instead.
    """
    args = ["oath", "accounts", "add", "--force", "--oath-type", acct.oath_type,
            "--digits", str(acct.digits), "--algorithm", acct.algorithm]
    if acct.oath_type == "TOTP":
        args += ["--period", str(acct.period)]
    elif acct.counter:
        args += ["--counter", str(acct.counter)]
    if acct.issuer:
        args += ["--issuer", acct.issuer]
    if acct.touch:
        args.append("--touch")
    args += ["--", acct.name]
    lines = [normalize_b32(acct.secret)] + ([password] if password is not None else [])
    return Action(args, lines, "Add OATH account")


def oath_rename_action(cred_id: str, issuer: str, name: str, password: str | None) -> Action:
    new = f"{issuer}:{name}" if issuer else name
    return Action(["oath", "accounts", "rename", "--force", "--", cred_id, new],
                  [password] if password is not None else [], "Rename OATH account")


def oath_delete_action(cred_id: str, password: str | None) -> Action:
    return Action(["oath", "accounts", "delete", "--force", "--", cred_id],
                  [password] if password is not None else [], "Delete OATH account")


def piv_unblock_action(puk: str, new_pin: str) -> Action:
    """Set a new PIV PIN with the PUK (works whether or not the PIN is blocked).

    ykman prompts for the PUK, then the new PIN (no repeat with piped stdin).
    """
    return Action(["piv", "access", "unblock-pin"], [puk, new_pin], "Reset PIV PIN with PUK")


def fido_delete_action(credential_id: str, pin: str) -> Action:
    """Delete one FIDO2 discoverable credential (passkey).

    ykman matches the start of the credential id; the full hex id from
    `fido credentials list --csv` makes the match exact. --force skips ykman's own
    question, since the caller has the user confirm first. The PIN goes on stdin.
    """
    return Action(["fido", "credentials", "delete", "--force", "--", credential_id.lower()],
                  [pin], "Delete passkey")


# ---- turning applications on and off (ykman config usb / nfc) -------------------------
# Application names as `ykman info` prints them -> ykman's --enable/--disable names.
APP_CLI_NAMES = {
    APP_OTP: "OTP",
    APP_U2F: "U2F",
    APP_FIDO2: "FIDO2",
    APP_OATH: "OATH",
    APP_PIV: "PIV",
    APP_OPENPGP: "OPENPGP",
    APP_HSMAUTH: "HSMAUTH",
}
# Which USB interface each application needs (as yubikit's usb_interfaces does).
APP_INTERFACE = {
    APP_OTP: "OTP",
    APP_U2F: "FIDO",
    APP_FIDO2: "FIDO",
    APP_OATH: "CCID",
    APP_PIV: "CCID",
    APP_OPENPGP: "CCID",
    APP_HSMAUTH: "CCID",
}
CONFIG_LOCK_NOTE = "protected by a lock code"


def config_is_locked(info: DeviceInfo) -> bool:
    return any(CONFIG_LOCK_NOTE in n for n in info.notes)


def app_states(info: DeviceInfo, transport: str) -> dict[str, bool | None]:
    """{app: True (on) / False (off) / None (not on this key)} for one transport."""
    out: dict[str, bool | None] = {}
    for app in APP_CLI_NAMES:
        state = info.app_state(app, transport).lower()
        out[app] = None if state in ("", "not available") else state == "enabled"
    return out


def usb_interfaces(states: dict[str, bool | None]) -> set[str]:
    return {APP_INTERFACE[a] for a, on in states.items() if on}


@dataclass
class AppPlan:
    """What a change to the application switches will do, before it is sent."""

    enable: dict[str, list[str]] = field(default_factory=lambda: {"USB": [], "NFC": []})
    disable: dict[str, list[str]] = field(default_factory=lambda: {"USB": [], "NFC": []})
    changes: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    error: str = ""
    reboot: bool = False

    @property
    def empty(self) -> bool:
        return not self.changes


def plan_app_changes(info: DeviceInfo, wanted: dict[str, dict[str, bool]]) -> AppPlan:
    """Compare wanted switch states with the key's and describe the effect."""
    plan = AppPlan()
    for transport in ("USB", "NFC"):
        current = app_states(info, transport)
        for app, on in wanted.get(transport, {}).items():
            if current.get(app) is None or current[app] == on:
                continue
            (plan.enable if on else plan.disable)[transport].append(APP_CLI_NAMES[app])
            plan.changes.append(f"{'Turn on' if on else 'Turn off'} {app} over {transport}")

    usb_now = app_states(info, "USB")
    usb_new = {a: (wanted.get("USB", {}).get(a, on) if on is not None else None)
               for a, on in usb_now.items()}
    if plan.changes and not any(usb_new.values()):
        plan.error = "At least one application has to stay on over USB."
        return plan
    before, after = usb_interfaces(usb_now), usb_interfaces(usb_new)
    plan.reboot = before != after
    lost = before - after
    if "FIDO" in lost:
        plan.warnings.append("FIDO2 and U2F stop over USB: passkeys and security-key "
                             "sign-in will not work while this key is plugged in.")
    if "CCID" in lost:
        plan.warnings.append("The smart card interface turns off over USB: OATH codes, "
                             "PIV and OpenPGP (including gpg signing) stop working, and "
                             "keydash can no longer read those tabs over USB.")
    if "OTP" in lost:
        plan.warnings.append("Yubico OTP stops over USB: touching the key no longer types "
                             "a one-time password or static password.")
    nfc_now = app_states(info, "NFC")
    nfc_new = {a: (wanted.get("NFC", {}).get(a, on) if on is not None else None)
               for a, on in nfc_now.items()}
    if any(nfc_now.values()) and not any(nfc_new.values()):
        plan.warnings.append("Every application is off over NFC, so the key will not "
                             "answer NFC readers or phones.")
    if "FIDO2" in plan.disable["USB"] and "FIDO" not in lost:
        plan.warnings.append("FIDO2 turns off over USB but FIDO U2F stays on: passkeys "
                             "stop, older security-key sign-in keeps working.")
    if plan.reboot:
        plan.warnings.append("The key restarts to apply the USB change. It disappears for "
                             "a few seconds; keydash waits for it and reloads it.")
    return plan


def validate_lock_code(code: str) -> str:
    try:
        raw = bytes.fromhex(code.strip())
    except ValueError:
        return "The lock code must be 32 hexadecimal digits."
    return "" if len(raw) == 16 else "The lock code must be 32 hexadecimal digits."


def config_apps_action(transport: str, enable: list[str], disable: list[str],
                       lock_code: str | None) -> Action:
    """ykman config usb|nfc. Without a lock code: --force, nothing on stdin.

    With a lock code, --force would require it on the command line, so ykman's
    "Proceed?" question is answered with "y" on stdin and the lock code follows.
    """
    args = ["config", transport.lower()]
    for name in enable:
        args += ["--enable", name]
    for name in disable:
        args += ["--disable", name]
    if lock_code is None:
        return Action(args[:2] + ["--force"] + args[2:], [],
                      f"Change applications over {transport}")
    return Action(args, ["y", lock_code.strip()], f"Change applications over {transport}")


# ---- application resets -------------------------------------------------------------------
@dataclass
class ResetInfo:
    tab: str  # dashboard tab
    command: str  # ykman group
    app: str  # name as `ykman info` prints it
    title: str
    erases: str
    afterward: str


RESETS = {
    "oath": ResetInfo(
        "oath", "oath", APP_OATH, "Reset OATH",
        "every OATH account (all authenticator codes) and the OATH password.",
        "Codes for those sites can no longer be made here. Make sure you can still sign "
        "in to each one (another authenticator, or recovery codes) before resetting."),
    "fido": ResetInfo(
        "fido", "fido", APP_FIDO2, "Reset FIDO2",
        "every passkey and every FIDO U2F security-key registration, and the FIDO2 PIN.",
        "You will have to register this key again on every site that uses it as a passkey "
        "or security key. Sites where it is your only second factor may lock you out."),
    "piv": ResetInfo(
        "piv", "piv", APP_PIV, "Reset PIV",
        "every PIV key and certificate. The PIN, PUK and management key go back to the "
        "defaults (123456, 12345678, and the default management key).",
        "Smart card logins, SSH or signing that use PIV keys on this key stop working."),
    "openpgp": ResetInfo(
        "openpgp", "openpgp", APP_OPENPGP, "Reset OpenPGP",
        "every OpenPGP key (signing, encryption, authentication). The PINs go back to the "
        "defaults (PIN 123456, Admin PIN 12345678).",
        "gpg can no longer sign (for example git commits), decrypt or authenticate with "
        "this key. Files encrypted only to a key that lived on it cannot be decrypted."),
    "hsm": ResetInfo(
        "hsm", "hsmauth", APP_HSMAUTH, "Reset YubiHSM Auth",
        "every YubiHSM Auth credential, and the management key goes back to the default.",
        "Sessions with YubiHSM 2 devices that use these credentials stop working."),
}


def reset_action(tab: str) -> Action:
    """ykman <app> reset. FIDO2 is special: see fido_reset_action."""
    r = RESETS[tab]
    if tab == "fido":
        return fido_reset_action()
    return Action([r.command, "reset", "--force"], [], r.title)


def fido_reset_action() -> Action:
    """ykman fido reset without --force.

    With --force ykman skips its "remove and re-insert your YubiKey" step, and the
    reset then only works within 5 seconds of plugging the key in. Without it,
    ykman asks to proceed (answered "y" on stdin), waits for the key to be
    unplugged and plugged back in, then waits for a touch.
    """
    return Action(["fido", "reset"], ["y"], "Reset FIDO2")


# ---- OTP slots (ykman otp) -------------------------------------------------------------
# Secrets go to ykman on stdin. With an access code, `ykman otp --access-code -` asks
# for it first, before the subcommand's own prompts.
OTP_KINDS = {
    "static": "Static password",
    "chalresp": "Challenge-response (HMAC-SHA1)",
    "hotp": "HOTP (types a one-time code)",
    "yubiotp": "Yubico OTP",
}
OTP_LAYOUTS = ("US", "MODHEX", "UK", "DE", "FR", "IT", "BEPO", "NORMAN")
MODHEX = "cbdefghijklnrtuv"


@dataclass
class OtpRequest:
    slot: int
    kind: str
    access_code: str = ""  # 12 hex digits, only for a protected slot
    enter: bool = True  # send Enter after typing (static, HOTP, Yubico OTP)
    # static
    password: str = ""
    generate: bool = False
    length: int = 38
    layout: str = "US"
    # challenge-response and HOTP
    key: str = ""
    touch: bool = False
    digits: int = 6
    counter: int = 0
    # Yubico OTP: "" means use the key's serial as the public ID
    public_id: str = ""


def _hex_bytes(text: str) -> bytes | None:
    try:
        return bytes.fromhex(text.replace(" ", ""))
    except ValueError:
        return None


def validate_otp_request(req: OtpRequest) -> str:
    if req.slot not in (1, 2):
        return "The slot must be 1 or 2."
    if req.access_code and validate_access_code(req.access_code):
        return validate_access_code(req.access_code)
    if req.kind == "static":
        if req.generate:
            return "" if 1 <= req.length <= 38 else "The length must be 1 to 38."
        if not req.password:
            return "The password is empty."
        if len(req.password) > 38:
            return "A static password can be at most 38 characters."
        if req.layout == "MODHEX" and set(req.password.lower()) - set(MODHEX):
            return f"With the MODHEX layout only these letters work: {MODHEX}."
        if req.layout == "US" and not all(" " <= c <= "~" for c in req.password):
            return "With the US layout use plain ASCII letters, digits and symbols."
        return ""
    if req.kind == "chalresp":
        if req.generate:
            return ""
        raw = _hex_bytes(req.key)
        if raw is None:
            try:
                raw = b32_key_bytes(req.key)
            except ValueError:
                return "The key must be hex (or base32)."
        return "" if 1 <= len(raw) <= 20 else "The key can be at most 20 bytes (40 hex digits)."
    if req.kind == "hotp":
        try:
            raw = b32_key_bytes(req.key)
        except ValueError as e:
            return str(e)
        # The key stores at most 20 bytes; ykman hashes keys over 64 bytes (as HMAC
        # does) and refuses the lengths in between.
        if 20 < len(raw) <= 64:
            return ("The key can be at most 20 bytes (32 base32 characters), or more "
                    "than 64 bytes.")
        if req.digits not in (6, 8):
            return "Digits must be 6 or 8."
        if req.counter < 0:
            return "The counter cannot be negative."
        if req.counter % 16 or req.counter > 1048560:
            return "The counter must be a multiple of 16, up to 1048560."
        return ""
    if req.kind == "yubiotp":
        pid = req.public_id.strip().lower()
        if pid and (set(pid) - set(MODHEX) or not 2 <= len(pid) <= 32 or len(pid) % 2):
            return ("A public ID is 2 to 32 modhex characters "
                    f"({MODHEX}), an even number of them.")
        return ""
    return "Unknown slot type."


def validate_access_code(code: str) -> str:
    raw = _hex_bytes(code)
    return "" if raw is not None and len(raw) == 6 else "An access code is 12 hexadecimal digits."


def b32_key_bytes(text: str) -> bytes:
    import base64

    return base64.b32decode(normalize_b32(text))


def chalresp_key_text(key: str) -> str:
    """The key as ykman reads it: hex as is, else base32 without spaces or dashes."""
    if _hex_bytes(key) is not None:
        return key.replace(" ", "").lower()
    return normalize_b32(key)


def _otp_prefix(req_access_code: str) -> tuple[list[str], list[str]]:
    if req_access_code:
        return ["otp", "--access-code", "-"], [req_access_code.replace(" ", "").lower()]
    return ["otp"], []


def otp_program_action(req: OtpRequest) -> Action:
    args, lines = _otp_prefix(req.access_code)
    slot = str(req.slot)
    label = f"Program OTP slot {slot}"
    if req.kind == "static":
        args += ["static", "--force", "--keyboard-layout", req.layout]
        if not req.enter:
            args.append("--no-enter")
        if req.generate:
            args += ["--generate", "--length", str(req.length), slot]
        else:
            args.append(slot)
            lines.append(req.password)
    elif req.kind == "chalresp":
        args.append("chalresp")
        if req.touch:
            args.append("--touch")
        if req.generate:
            args += ["--generate", "--force", slot]
        else:
            # With a typed key ykman refuses --force, so it asks for the key and then
            # "Program a challenge-response credential in slot N?", both on stdin.
            args.append(slot)
            lines += [chalresp_key_text(req.key), "y"]
    elif req.kind == "hotp":
        args += ["hotp", "--force", "--digits", str(req.digits)]
        if req.counter:
            args += ["--counter", str(req.counter)]
        if not req.enter:
            args.append("--no-enter")
        args.append(slot)
        lines.append(normalize_b32(req.key))
    elif req.kind == "yubiotp":
        args += ["yubiotp", "--force", "--generate-private-id", "--generate-key"]
        if req.public_id.strip():
            args += ["--public-id", req.public_id.strip().lower()]
        else:
            args.append("--serial-public-id")
        if not req.enter:
            args.append("--no-enter")
        args.append(slot)
    else:
        raise ValueError(req.kind)
    return Action(args, lines, label)


def otp_delete_action(slot: int, access_code: str = "") -> Action:
    args, lines = _otp_prefix(access_code)
    return Action(args + ["delete", "--force", str(slot)], lines, f"Delete OTP slot {slot}")


def otp_swap_action() -> Action:
    # ykman's swap sends no access code to the key, so offering one would not help.
    return Action(["otp", "swap", "--force"], [], "Swap OTP slots")


_GENERATED = [
    (re.compile(r"Using a randomly generated key \((hex|base32)\): (\S+)"), "Secret key"),
    (re.compile(r"Using YubiKey serial as public ID: (\S+)"), "Public ID"),
    (re.compile(r"Using a randomly generated private ID: (\S+)"), "Private ID"),
    (re.compile(r"Using a randomly generated secret key: (\S+)"), "Secret key"),
]


def otp_generated_values(output: str) -> list[tuple[str, str]]:
    """Values ykman generated and printed while programming a slot."""
    found = []
    for line in output.splitlines():
        for pattern, label in _GENERATED:
            m = pattern.search(line)
            if m:
                found.append((label, m.group(m.lastindex)))
    return found


def otp_write_hint(message: str) -> str:
    if "restricted access" in message or "Failed to write" in message:
        return ("The slot may be protected with an access code (enter it in the dialog), "
                "or the OTP application may be turned off over USB.")
    return ""


# ---- PIV keys and certificates ---------------------------------------------------------
# What each standard slot is for (NIST SP 800-73), in the order offered.
PIV_SLOTS = {
    "9A": ("Authentication", "Logins: smart card sign-in, SSH, VPN. PIN once per session."),
    "9C": ("Digital signature", "Signing documents, email and code. PIN for every signature."),
    "9D": ("Key management", "Encryption: email and files. PIN once per session."),
    "9E": ("Card authentication", "Physical access such as door readers. No PIN."),
}
PIV_RETIRED = [f"{n:02X}" for n in range(0x82, 0x96)]  # 82 to 95: old key management keys

PIV_ALGORITHMS = {
    "RSA2048": "RSA 2048 (works with the most systems)",
    "ECCP256": "ECC P-256 (fast, widely supported)",
    "ECCP384": "ECC P-384",
    "RSA3072": "RSA 3072",
    "RSA4096": "RSA 4096 (slow to generate)",
    "ED25519": "Ed25519 (signing only)",
    "X25519": "X25519 (key agreement only, no certificate)",
    "RSA1024": "RSA 1024 (weak, avoid)",
}
PIV_PIN_POLICIES = {
    "DEFAULT": "Slot default",
    "ONCE": "Once per session",
    "ALWAYS": "Every use",
    "NEVER": "Never",
}
PIV_TOUCH_POLICIES = {
    "DEFAULT": "Slot default (no touch)",
    "ALWAYS": "Every use",
    "CACHED": "Cached for 15 seconds",
    "NEVER": "Never",
}
PIV_CERT_CHOICES = {
    "self": "Self-signed certificate (ready to use)",
    "csr": "Certificate request (CSR) for a CA to sign",
    "none": "No certificate",
}


def piv_slot_id(slot_name: str) -> str:
    """'9A (AUTHENTICATION)' -> '9A'."""
    return slot_name.split(" ", 1)[0].upper()


def piv_slot_label(slot_id: str) -> str:
    if slot_id in PIV_SLOTS:
        return f"{slot_id}  {PIV_SLOTS[slot_id][0]}"
    return f"{slot_id}  Retired key management"


def piv_algorithms(firmware: str, fips: bool = False,
                   ykman: tuple[int, ...] | None = None) -> list[str]:
    """Key types this firmware can generate (the rules yubikit applies), and that the
    installed ykman knows (`ykman`: its version; before 5.3 it has only four)."""
    fw = parse_version(firmware) or (0, 0, 0)
    newer = ("RSA3072", "RSA4096", "ED25519", "X25519")
    out = []
    for alg in PIV_ALGORITHMS:
        if fw < (5, 7, 0) and alg in newer:
            continue
        if ykman is not None and ykman < (5, 3) and alg in newer:
            continue
        if fw < (4, 0, 0) and alg == "ECCP384":
            continue
        if (4, 2, 0) <= fw < (4, 3, 5) and alg.startswith("RSA"):
            continue  # ROCA-affected firmware: no on-key RSA generation
        if (fips or (4, 4, 0) <= fw < (4, 5, 0)) and alg in ("RSA1024", "X25519"):
            continue
        out.append(alg)
    return out


@dataclass
class PivAuth:
    """How ykman will authenticate for a PIV write.

    protected: the management key is stored on the key behind the PIN, so ykman asks
        for the PIN instead of the management key.
    mgmt_key: hex of the management key; "" for the default key (ykman takes a blank
        answer as the default, so the key never goes on the command line).
    """

    protected: bool
    mgmt_key: str = ""
    pin: str = ""

    def lines(self, need_pin: bool = False) -> list[str]:
        if self.protected:
            return [self.pin]
        return [self.mgmt_key] + ([self.pin] if need_pin else [])


@dataclass
class PivKeyRequest:
    slot: str  # "9A"
    algorithm: str = "RSA2048"
    pin_policy: str = "DEFAULT"
    touch_policy: str = "DEFAULT"
    cert: str = "self"  # self, csr or none
    subject: str = ""
    days: int = 365
    csr_path: str = ""
    new_key: bool = True  # False: a certificate for the key already in the slot
    remove_old_cert: bool = False  # the slot holds a certificate the new key won't match


def piv_subject(subject: str) -> str:
    """ykman's rule: text without '=' is a common name."""
    s = subject.strip()
    return s if "=" in s else f"CN={s}"


def validate_piv_subject(subject: str) -> str:
    s = subject.strip()
    if not s:
        return "The subject is empty (for example CN=Alice Smith)."
    if any(c in s for c in "\r\n\t"):
        return "The subject must be on one line."
    for part in re.split(r"(?<!\\),", piv_subject(s)):
        if "=" not in part or not part.split("=", 1)[0].strip() or not part.split("=", 1)[1]:
            return "Write the subject as NAME=value pairs, for example CN=Alice,O=Example."
    return ""


def validate_csr_path(path: str) -> str:
    p = os.path.expanduser(path.strip())
    if not p:
        return "Choose a file to save the certificate request to."
    if os.path.isdir(p):
        return "The CSR file name points to a folder."
    if os.path.exists(p):
        return f"{p} already exists. Pick another name."
    parent = os.path.dirname(os.path.abspath(p))
    if not os.path.isdir(parent) or not os.access(parent, os.W_OK):
        return f"Cannot write to {parent}."
    return ""


def validate_piv_request(req: PivKeyRequest, firmware: str = "") -> str:
    if req.new_key and firmware and req.algorithm not in piv_algorithms(firmware):
        return f"This key cannot generate {req.algorithm} keys."
    if req.cert == "none":
        return ""
    if req.algorithm == "X25519":
        return "X25519 keys cannot sign, so they cannot have a certificate. Choose No certificate."
    problem = validate_piv_subject(req.subject)
    if problem:
        return problem
    if req.cert == "self" and not 1 <= req.days <= 36500:
        return "The certificate must be valid for 1 to 36500 days."
    if req.cert == "csr":
        return validate_csr_path(req.csr_path)
    return ""


def piv_key_steps(req: PivKeyRequest, auth: PivAuth, pub_path: str) -> list[Action]:
    """The ykman commands for a new key and/or certificate, in order.

    The public key goes through a file (`pub_path`, in a private temporary folder):
    stdin is taken by the management key and PIN answers.
    """
    slot = req.slot.lower()
    steps = []
    if req.new_key:
        args = ["piv", "keys", "generate", "--algorithm", req.algorithm]
        if req.pin_policy != "DEFAULT":
            args += ["--pin-policy", req.pin_policy]
        if req.touch_policy != "DEFAULT":
            args += ["--touch-policy", req.touch_policy]
        steps.append(Action(args + [slot, pub_path], auth.lines(),
                            f"Generate PIV key in slot {req.slot}"))
        if req.remove_old_cert:
            # Removed even when a new certificate follows: if that step fails (a
            # wrong PIN), the old certificate must not stay next to a key it does
            # not match.
            steps.append(Action(["piv", "certificates", "delete", slot], auth.lines(),
                                f"Remove old certificate in slot {req.slot}"))
    else:
        steps.append(Action(["piv", "keys", "export", slot, pub_path], [],
                            f"Read public key in slot {req.slot}"))
    subject = piv_subject(req.subject)
    if req.cert == "self":
        steps.append(Action(
            ["piv", "certificates", "generate", "--subject", subject,
             "--valid-days", str(req.days), slot, pub_path],
            auth.lines(need_pin=True), f"Create certificate in slot {req.slot}"))
    elif req.cert == "csr":
        steps.append(Action(
            ["piv", "certificates", "request", "--subject", subject, slot, pub_path,
             os.path.abspath(os.path.expanduser(req.csr_path.strip()))],
            [auth.pin], f"Create certificate request for slot {req.slot}"))
    return steps


def piv_import_action(slot: str, path: str, auth: PivAuth) -> Action:
    """Import a certificate, checking it matches the private key in the slot.

    --verify may ask for the PIN after authenticating (for a slot whose key needs the
    PIN), so the PIN follows the authentication lines; ykman leaves it unread if it
    does not ask.
    """
    lines = auth.lines(need_pin=True) + ([auth.pin] if auth.protected else [])
    return Action(["piv", "certificates", "import", "--verify", slot.lower(),
                   os.path.abspath(os.path.expanduser(path.strip()))],
                  lines, f"Import certificate into slot {slot}")


def piv_delete_cert_action(slot: str, auth: PivAuth) -> Action:
    return Action(["piv", "certificates", "delete", slot.lower()], auth.lines(),
                  f"Delete certificate in slot {slot}")


def piv_delete_key_action(slot: str, auth: PivAuth) -> Action:
    return Action(["piv", "keys", "delete", slot.lower()], auth.lines(),
                  f"Delete key in slot {slot}")


def cert_file_problem(path: str) -> str:
    """Why `path` cannot be imported as a certificate, or ''.

    Only plain PEM or DER certificates: a password-protected PKCS#12 file would make
    ykman ask for its password first, which would take the management key's line.
    """
    p = os.path.expanduser(path.strip())
    if not p:
        return "Choose the certificate file to import."
    if not os.path.isfile(p):
        return f"{p} is not a file."
    try:
        with open(p, "rb") as f:
            data = f.read(1 << 20)
    except OSError as e:
        return f"Cannot read {p}: {e.strerror or e}."
    if b"-----BEGIN" in data:
        if b"-----BEGIN CERTIFICATE-----" not in data:
            return "That PEM file holds no certificate (-----BEGIN CERTIFICATE-----)."
        if b"PRIVATE KEY-----" in data:
            return "That file also holds a private key. Import only the certificate."
        return ""
    if _der_is_certificate(data):
        return ""
    return ("That does not look like a PEM or DER certificate. PKCS#12 (.p12, .pfx) "
            "files are not supported here; extract the certificate first.")


def _der_is_certificate(data: bytes) -> bool:
    """A DER certificate is SEQUENCE { SEQUENCE tbsCertificate, ... }; PKCS#12 starts
    SEQUENCE { INTEGER version, ... }."""
    if len(data) < 4 or data[0] != 0x30:
        return False
    n = data[1]
    i = 2 + (n & 0x7F if n & 0x80 else 0)
    return i < len(data) and data[i] == 0x30


# ---- OpenPGP touch policies ---------------------------------------------------------------
# ykman's KEY argument -> the key's name in keydash.
PGP_KEYS = {
    "sig": "Signature key",
    "dec": "Encryption key",
    "aut": "Authentication key",
    "att": "Attestation key",
}
# Name in `ykman openpgp info` -> ykman's KEY argument. ykman 5.6 and later says
# "Decryption key" for the encryption key.
PGP_LABELS = {v: k for k, v in PGP_KEYS.items()} | {"Decryption key": "dec"}
# ykman's POLICY argument -> how `openpgp info` shows it.
PGP_POLICIES = {
    "off": "Off",
    "on": "On",
    "cached": "Cached",
    "fixed": "On (fixed)",
    "cached-fixed": "Cached (fixed)",
}
PGP_POLICY_NOTES = {
    "off": "no touch needed",
    "on": "touch for every use",
    "cached": "touch, then 15 seconds without",
    "fixed": "touch for every use; locked until the key is replaced",
    "cached-fixed": "touch, cached 15 seconds; locked until the key is replaced",
}
PGP_DEFAULT_ADMIN_PIN = "12345678"


def pgp_touch_policies(tree: Tree) -> dict[str, str]:
    """{'sig': 'on', ...} for the keys `openpgp info` reports.

    ykman up to 5.5 prints a "Touch policies" block with every key. ykman 5.6 and later
    prints a section per stored key, each with a "Touch policy" line, and leaves out
    empty slots and (on firmware 5.2 and later) the attestation key.
    """
    found: dict[str, str] = {}
    block = tree.values.get("Touch policies")
    if isinstance(block, dict):
        found = {label: v for label, v in block.items() if isinstance(v, str)}
    else:
        for label, sec in tree.values.items():
            if isinstance(sec, dict) and isinstance(sec.get("Touch policy"), str):
                found[label] = sec["Touch policy"]
    by_label = {v: k for k, v in PGP_POLICIES.items()}
    out = {}
    for label, value in found.items():
        value = value.strip()
        if label in PGP_LABELS and value and value != "None":  # None: no touch support
            out[PGP_LABELS[label]] = by_label.get(value, value.lower())
    return dict(sorted(out.items(), key=lambda kv: list(PGP_KEYS).index(kv[0])))


def pgp_touch_per_key(tree: Tree, ykman: tuple[int, ...] | None = None) -> bool:
    """ykman 5.6 or later: touch policies are shown only for keys that are stored.

    Older ykman prints no "Touch policies" block at all on keys without touch support
    (firmware before 4.2.6), so its absence alone does not mean the newer layout.
    """
    if "Touch policies" in tree.values:
        return False
    if any(isinstance(v, dict) and "Touch policy" in v for v in tree.values.values()):
        return True
    return ykman is None or ykman >= (5, 6)


def pgp_policy_fixed(policy: str) -> bool:
    return policy in ("fixed", "cached-fixed")


def validate_pgp_admin_pin(pin: str) -> str:
    if len(pin) < 8:
        return "The OpenPGP Admin PIN is at least 8 characters."
    if len(pin.encode("utf-8")) > 127:
        return "The OpenPGP Admin PIN is at most 127 bytes."
    return ""


def pgp_touch_action(key: str, policy: str, admin_pin: str) -> Action:
    """--force skips ykman's yes/no question (the user confirms in the dashboard)."""
    name = PGP_KEYS.get(key, key)
    return Action(["openpgp", "keys", "set-touch", "--force", key, policy], [admin_pin],
                  f"Set {name.lower()} touch policy to {PGP_POLICIES[policy]}")
