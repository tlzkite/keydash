# SPDX-License-Identifier: GPL-3.0-or-later
"""Textual dashboard for keydash. Started by the keydash launcher.

It shows what is on each YubiKey, generates OATH codes, checks firmware against
Yubico's security advisories, and changes only what the user asks for (OATH
accounts, passkeys, PINs, PIV keys and certificates, OTP slots, OpenPGP touch
policies, applications, resets; see ykactions.py). All key access goes through
ykcore.Ykman.
"""

import os
import signal
import time

from rich.text import Text
from textual import on, work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.color import Color, ColorParseError
from textual.containers import Center, Horizontal, Vertical, VerticalScroll
from textual.css.query import NoMatches
from textual.widgets import (
    Button,
    ContentSwitcher,
    DataTable,
    Digits,
    Footer,
    Header,
    Input,
    ListItem,
    ListView,
    ProgressBar,
    Static,
    TabbedContent,
    TabPane,
)
from textual.worker import get_current_worker

import ykcore
from ykactions import ActionsMixin
from ykcore import Device, DeviceInfo, OathAccount, Tree
from ykdialogs import ConfirmDialog, InfoScreen, LogScreen
from ykfido import FidoTab
from ykoath import OathTab
from ykothers import OtherTabs
from ykoverview import OverviewTab
from ykpiv import PivTab
from ykui import (
    KEY_ART,
    PANE_FOCUS,
    TAB_TITLES,
    TABS,
    KeyState,
    TouchMemory,
    load_settings,
    m,
    save_settings,
)

HELP_TEXT = """\
[b $accent]Navigation[/]
  [b]1[/]-[b]7[/]        Switch tab: Overview, OATH, FIDO2, PIV, OpenPGP, OTP, HSM Auth
  [b]tab[/]        Move focus between the key list, tabs and tables
  [b]r[/]          Reload everything from the selected key
  [b]l[/]          Show the ykman commands run so far
  [b]ctrl+p[/]     Command palette (change theme, quit, ...)
  [b]q[/]          Quit (asks first while a change is being written to the key)

[b $accent]OATH (authenticator codes)[/]
  [b]/[/]          Filter accounts, [b]esc[/] to leave the filter
  [b]enter[/], [b]c[/]   Copy the selected code. Touch and HOTP codes are generated
             on demand; touch the key when it blinks. On a HOTP account
             [b]enter[/] makes a new code and [b]c[/] copies the one shown.
  [b]u[/]          Unlock OATH when it is password protected
  [b]n[/]          Add an account: paste the site's otpauth:// link to fill in
             every field, or type the issuer, name and secret
  [b]delete[/]     Delete the selected account (type its name to confirm)
             The OATH tab's buttons also rename the selected account
             (firmware 5.3 or later) and set the OATH password.

[b $accent]FIDO2[/]
  [b]p[/]          Show passkeys stored on the key (asks for the FIDO2 PIN).
             A wrong PIN uses up one attempt. Select one and use
             [b]Delete selected passkey[/] (type the site name to confirm).

[b $accent]PIV[/]
  A blocked PIV PIN can be reset with the PUK ([b]Reset PIV PIN with PUK[/]);
  the same button sets a new PIN if you forgot it.
  [b]Generate key[/] makes a private key on the YubiKey in a slot (9A logins,
  9C signing, 9D encryption, 9E door readers, 82-95 old encryption keys),
  with a self-signed certificate, a certificate request (CSR) saved to a
  file for your CA, or no certificate. [b]Import certificate[/] stores the
  certificate the CA sends back; ykman checks it matches the slot's key.
  Select a slot in the list for [b]New certificate[/] (renew an expired one
  without changing the key), [b]Delete certificate[/] and [b]Delete key[/]
  (firmware 5.7 or later). Replacing or deleting asks you to type the slot,
  such as 9A.

[b $accent]OpenPGP[/]
  [b]Set touch policies[/] makes signing, decryption, SSH logins or attestation
  wait for a touch of the key. Fixed policies cannot be turned off again
  until that key is replaced. Needs the OpenPGP Admin PIN.

[b $accent]Changing a key[/]
  Buttons on each tab run each action directly; the
  highlighted ones fix something the checkup found.
  [b]a[/]          Actions for this tab. On Overview: every action except
             resets and those for a selected row (rename, delete, new
             certificate), with the checkup's recommendations first.
  Every dialog names the key it will change. PINs and passwords go to ykman
  on stdin, never on its command line. Nothing changes until you confirm.

[b $accent]Is it genuine?[/]
  [b]Check authenticity[/] (Overview) checks the key's FIDO2
  attestation against Yubico's root certificates (touch the key; nothing is
  saved on it), or a PIV key made on the key when FIDO2 cannot be used. For
  PIV it asks for the PIV PIN, so the attested key can sign a random
  challenge; without the PIN it only shows Yubico's certificates check out.

[b $accent]Applications on or off[/]
  [b]Turn applications on or off[/] (Overview) switches each application over
  USB and NFC. Data is kept. The dialog lists what changes and what stops
  working (for example gpg signing when the smart card interface goes off);
  a USB change restarts the key, and keydash reloads it when it is back.
  At least one application always stays on over USB.

[b $accent]OTP slots[/]
  The OTP tab programs slot 1 (short touch) or slot 2 (long touch) with a
  static password, a challenge-response key, a HOTP secret or a Yubico OTP
  credential, and deletes or swaps slots. Replacing or deleting a programmed
  slot asks you to type "Slot 1" or "Slot 2". Generated keys are shown once.
  If a slot is protected with an access code, you are asked for it.

[b $accent]Resets[/]
  The OATH, FIDO2, PIV, OpenPGP and HSM Auth tabs each have a red [b]Reset ...[/]
  button that restores that application to
  factory settings. It erases everything stored in it; you type the key's
  serial to confirm, and the dialog says what stops working. A FIDO2 reset
  needs this to be the only key plugged in: after confirming, unplug the key,
  plug it back in and touch it.

[b $accent]Firmware advisories[/]
  The Overview lists published Yubico security advisories that match the
  key's model and firmware, labeled with Yubico's own severity. Each one shows
  two lines; [b]enter[/], [b]space[/] or a click shows the details (when it matters,
  what to do) and the same again collapses it. YubiKey firmware cannot be
  updated, so the details are a mitigation or a replacement.

[b $accent]Keys[/]
  Plugging or unplugging a key is picked up automatically. With several keys,
  pick one in the list on the left and press [b]enter[/]. Generating a HOTP
  code advances that account's counter, the same as using it anywhere else.
"""


# ---- the app ---------------------------------------------------------------------------
class KeyDash(ActionsMixin, OverviewTab, OathTab, FidoTab, PivTab, OtherTabs, App):
    TITLE = "keydash"
    CSS = """
    Screen { background: $background; }

    #body { height: 1fr; }

    /* sidebar */
    #sidebar {
        width: 34;
        background: $surface;
        border-right: vkey $panel;
        padding: 0 0 0 0;
    }
    .side-title {
        color: $text-muted;
        text-style: bold;
        padding: 1 2 0 2;
    }
    #devices {
        height: auto;
        max-height: 70%;
        background: transparent;
        padding: 0 1;
        margin-top: 1;
    }
    #devices > ListItem {
        padding: 0 1;
        margin-bottom: 1;
        background: $boost;
        border-left: outer $panel;
    }
    #devices > ListItem.-highlight {
        background: $primary 15%;
        border-left: outer $accent;
    }
    #devices:focus > ListItem.-highlight { background: $primary 30%; }
    #devices > ListItem.-current { border-left: outer $success; }
    #side-status { padding: 0 2; color: $text-muted; height: auto; }
    #side-spacer { height: 1fr; }
    #side-footer { padding: 0 2 1 2; color: $text-muted; height: auto; }

    /* main area */
    #main { width: 1fr; }
    #nokey { align: center middle; height: 1fr; }
    #nokey-box {
        width: 64;
        height: auto;
        border: round $accent;
        padding: 1 2;
        background: $surface;
    }
    #nokey-art { color: $accent; content-align: center middle; width: 100%; }
    #nokey-art.-dim { color: $panel; }
    #nokey-text { text-align: center; width: 100%; }

    TabbedContent { height: 1fr; }
    TabPane { padding: 1 1 0 2; }
    TabPane > VerticalScroll { height: 1fr; }

    .card {
        height: auto;
        border: round $primary 40%;
        border-title-color: $accent;
        border-title-style: bold;
        border-subtitle-color: $text-muted;
        background: transparent;
        padding: 0 1;
        margin: 0 1 1 0;
    }
    .row { height: auto; }
    .row > .card { width: 1fr; }
    .msg {
        height: auto;
        padding: 0 1;
        margin: 0 1 1 0;
        border: round $warning 60%;
        background: $warning 10%;
        display: none;
    }
    .msg.-error { border: round $error 70%; background: $error 10%; }
    .msg.-info { border: round $primary 50%; background: $primary 8%; }
    .msg.-shown { display: block; }

    #ov-banner {
        height: auto;
        padding: 1 2;
        margin: 0 1 1 0;
        background: $primary 15%;
    }

    /* OATH */
    #oath-hero {
        height: auto;
        border: round $accent 70%;
        border-title-color: $accent;
        border-title-style: bold;
        background: transparent;
        padding: 0 2;
        margin: 0 1 1 0;
    }
    #oath-hero-top { height: auto; }
    #oath-hero-title { width: 1fr; height: auto; }
    #oath-hero-hint { width: auto; color: $text-muted; }
    #oath-digits { color: $accent; width: auto; margin: 1 0 0 0; }
    #oath-bigtext { text-style: bold; color: $accent; margin: 1 0; display: none; }
    #oath-bar { margin: 1 0 0 0; width: 100%; }
    #oath-bar Bar { width: 1fr; }
    #oath-bar Bar > .bar--bar { color: $success; background: $panel; }
    #oath-bar.-low Bar > .bar--bar { color: $warning; }
    #oath-bar.-crit Bar > .bar--bar { color: $error; }
    #oath-filter { margin: 0 1 1 0; }
    #oath-unlock { display: none; }
    #oath-unlock.-shown { display: block; }
    .hint { color: $text-muted; padding: 0 1; margin: 0 1 1 0; height: auto; }

    DataTable {
        height: auto;
        max-height: 100%;
        border: round $primary 40%;
        border-title-color: $accent;
        border-title-style: bold;
        margin: 0 1 1 0;
        background: transparent;
    }
    DataTable:focus { border: round $accent; }
    #oath-table { height: 1fr; min-height: 6; }
    .buttons { height: auto; margin: 0 1 1 0; }
    .buttons Button { margin-right: 2; }
    #ov-advisories, #adv-items { height: auto; }
    #ov-fix { margin: 0 1 1 0; display: none; }
    #ov-fix.-shown { display: block; }
    .hidden { display: none; }

    /* dialogs */
    SecretPrompt, InfoScreen, LogScreen { align: center middle; }
    #dialog {
        width: 60;
        height: auto;
        max-height: 90%;
        border: round $accent;
        background: $surface;
        padding: 1 2;
    }
    #dialog.wide { width: 92; }
    #dialog.form { width: 72; }
    #dialog.form-wide { width: 84; max-height: 95%; }
    #dialog Input.-textual-compact { background: $panel; }
    #dialog Input.-textual-compact:focus { background: $primary 35%; }
    #dialog.-danger { border: round $error; }
    #dialog.-danger #dialog-title { color: $text-error; }
    #dialog-title { color: $accent; margin-bottom: 1; }
    #dialog-detail { color: $text-muted; margin-bottom: 1; }
    #dialog-scroll { height: auto; max-height: 30; }
    #dialog-buttons { height: auto; align-horizontal: right; margin-top: 1; }
    #dialog-buttons Button { margin-left: 2; }
    #log-table { height: auto; max-height: 24; }
    """

    BINDINGS = [
        Binding("q", "quit", "Quit"),
        Binding("r", "reload", "Reload"),
        Binding("c", "copy_code", "Copy code"),
        Binding("slash", "focus_filter", "Filter"),
        Binding("u", "unlock_oath", "Unlock"),
        Binding("p", "passkeys", "Passkeys"),
        Binding("a", "actions", "Actions"),
        Binding("n", "oath_new", "Add account"),
        Binding("delete", "oath_remove", "Delete account"),
        Binding("l", "show_log", "Log"),
        Binding("question_mark", "help", "Help"),
        Binding("escape", "leave_filter", "Back", show=False),
    ] + [
        Binding(str(i + 1), f"show_tab('{tab}')", TAB_TITLES[tab], show=False)
        for i, tab in enumerate(TABS)
    ]

    def __init__(
        self,
        ykman_exe: str,
        device: str | None,
        theme_name: str,
        version: str,
    ) -> None:
        super().__init__()
        self.yk = ykcore.Ykman(ykman_exe)
        self.preferred_serial = device
        self.start_theme = theme_name
        self.version = version
        self.devices: list[Device] = []
        self.state: KeyState | None = None
        self.load_gen = 0
        self.usb_sig: tuple[str, ...] = ()
        self.rescan_timer = None
        self.oath_busy = False
        # (key, account) pairs waiting for a code after enter
        self.oath_generating: set[tuple[str, str]] = set()
        # (key, account) pairs known to need a touch, found when ykman asked for one
        self.oath_touch = TouchMemory()
        self.oath_selected: str | None = None
        self.oath_pending_select: str | None = None  # select once it is listed
        self.fido_selected: str | None = None  # credential id of the selected passkey
        self.piv_selected: str | None = None  # slot id ("9A") highlighted in the PIV table
        self.expect_reboot_until = 0.0  # a USB change is restarting the key until then
        self.oath_filter = ""
        self.scanning = False
        self._colors: dict[str, str] = {}
        self.advisories = ykcore.load_best_advisories()
        self.adv_open: set[str] = set()  # advisory ids the user expanded
        self._adv_key: tuple = ()

    # ---- layout ------------------------------------------------------------------
    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        with Horizontal(id="body"):
            with Vertical(id="sidebar"):
                yield Static("YUBIKEYS", classes="side-title")
                yield ListView(id="devices")
                yield Static("", id="side-status")
                yield Static("", id="side-spacer")
                yield Static("", id="side-footer")
            with ContentSwitcher(initial="nokey", id="main"):
                with Vertical(id="nokey"):
                    with Center():
                        with Vertical(id="nokey-box"):
                            yield Static(KEY_ART, id="nokey-art")
                            yield Static("", id="nokey-text")
                with TabbedContent(id="tabs"):
                    with TabPane(TAB_TITLES["overview"], id="overview"):
                        with VerticalScroll():
                            yield Static("", id="ov-banner")
                            yield Static("", id="ov-msg", classes="msg")
                            with Horizontal(classes="row"):
                                yield Static("", id="ov-device", classes="card")
                                yield Static("", id="ov-apps", classes="card")
                            with Horizontal(classes="buttons"):
                                yield Button("", name="config_apps", classes="action-btn")
                                yield Button("", name="genuine", classes="action-btn")
                            yield Static("", id="ov-checkup", classes="card")
                            yield Button("Fix these  (a)", id="ov-fix", variant="warning")
                            with Vertical(id="ov-advisories", classes="card"):
                                yield Vertical(id="adv-items")
                                yield Static("", id="adv-foot")
                    with TabPane(TAB_TITLES["oath"], id="oath"):
                        with Vertical():
                            yield Static("", id="oath-msg", classes="msg")
                            with Horizontal(classes="buttons", id="oath-buttons"):
                                yield Button("Unlock OATH  (u)", id="oath-unlock",
                                             variant="primary")
                                yield Button("", name="oath_add", classes="action-btn")
                                yield Button("", name="oath_rename", classes="action-btn")
                                yield Button("", name="oath_delete", classes="action-btn")
                                yield Button("", name="oath_password", classes="action-btn")
                                yield Button("", name="reset_oath", classes="action-btn")
                            with Vertical(id="oath-hero"):
                                with Horizontal(id="oath-hero-top"):
                                    yield Static("", id="oath-hero-title")
                                    yield Static("enter / c to copy", id="oath-hero-hint")
                                yield Digits("--- ---", id="oath-digits")
                                yield Static("", id="oath-bigtext")
                                yield ProgressBar(
                                    total=30, show_eta=False, show_percentage=False, id="oath-bar"
                                )
                            yield Input(placeholder="Filter accounts  ( / )", id="oath-filter")
                            yield DataTable(id="oath-table", zebra_stripes=True, cursor_type="row")
                    with TabPane(TAB_TITLES["fido"], id="fido"):
                        with VerticalScroll():
                            yield Static("", id="fido-msg", classes="msg")
                            yield Static("", id="fido-info", classes="card")
                            with Horizontal(classes="buttons"):
                                yield Button("Show passkeys  (p)", id="fido-load",
                                             variant="primary")
                                yield Button("", name="fido_pin", classes="action-btn")
                                yield Button("", name="fido_delete", classes="action-btn")
                                yield Button("", name="reset_fido", classes="action-btn")
                            yield Static("", id="fido-hint", classes="hint")
                            yield Static("", id="fido-pk-msg", classes="msg")
                            yield DataTable(id="fido-table", zebra_stripes=True,
                                            cursor_type="row", classes="hidden")
                    with TabPane(TAB_TITLES["piv"], id="piv"):
                        with VerticalScroll():
                            yield Static("", id="piv-msg", classes="msg")
                            yield Static("", id="piv-info", classes="card")
                            with Horizontal(classes="buttons"):
                                yield Button("", name="piv_pin", classes="action-btn")
                                yield Button("", name="piv_puk", classes="action-btn")
                                yield Button("", name="piv_unblock", classes="action-btn")
                                yield Button("", name="piv_mgmt", classes="action-btn")
                                yield Button("", name="reset_piv", classes="action-btn")
                            with Horizontal(classes="buttons"):
                                for name in ("piv_generate", "piv_cert", "piv_import",
                                             "piv_delete_cert", "piv_delete_key"):
                                    yield Button("", name=name, classes="action-btn")
                            yield DataTable(id="piv-table", zebra_stripes=True, cursor_type="row")
                    with TabPane(TAB_TITLES["openpgp"], id="openpgp"):
                        with VerticalScroll():
                            yield Static("", id="openpgp-msg", classes="msg")
                            with Horizontal(classes="row"):
                                yield Static("", id="pgp-info", classes="card")
                                yield Static("", id="pgp-touch", classes="card")
                            with Horizontal(classes="buttons"):
                                yield Button("", name="pgp_touch", classes="action-btn")
                                yield Button("", name="reset_openpgp", classes="action-btn")
                    with TabPane(TAB_TITLES["otp"], id="otp"):
                        with VerticalScroll():
                            yield Static("", id="otp-msg", classes="msg")
                            with Horizontal(classes="row"):
                                yield Static("", id="otp-1", classes="card")
                                yield Static("", id="otp-2", classes="card")
                            with Horizontal(classes="buttons"):
                                for name in ("otp_program_1", "otp_program_2", "otp_delete_1",
                                             "otp_delete_2", "otp_swap"):
                                    yield Button("", name=name, classes="action-btn")
                            yield Static("", id="otp-about", classes="card")
                    with TabPane(TAB_TITLES["hsm"], id="hsm"):
                        with VerticalScroll():
                            yield Static("", id="hsm-msg", classes="msg")
                            yield Static("", id="hsm-info", classes="card")
                            with Horizontal(classes="buttons"):
                                yield Button("", name="reset_hsm", classes="action-btn")
                            yield DataTable(id="hsm-table", zebra_stripes=True, cursor_type="row")
        yield Footer()

    def on_mount(self) -> None:
        self.theme = self.start_theme
        self.theme_changed_hook()
        self.watch(self, "theme", self.on_theme_changed, init=False)
        self.sub_title = "looking for keys"
        self.query_one("#side-footer", Static).update(
            f"[$foreground-muted]v{m(self.version)}  |  ? help[/]"
        )
        self.setup_tables()
        self.set_card_titles()
        self.show_nokey("Looking for YubiKeys...")
        self.usb_sig = ykcore.usb_signature()
        self.set_interval(1.0, self.safe(self.tick))
        self.set_interval(1.0, self.safe(self.poll_usb))
        self.set_interval(1.0, self.safe(self.pulse_nokey))
        self.scan_devices()

    @staticmethod
    def safe(fn):
        """Wrap a timer callback so it does nothing once the widgets are gone (shutdown)."""

        def run() -> None:
            try:
                fn()
            except NoMatches:
                pass

        return run

    def setup_tables(self) -> None:
        t = self.query_one("#oath-table", DataTable)
        t.add_column("Issuer", key="issuer")
        t.add_column("Account", key="name")
        t.add_column("Type", key="type")
        t.add_column("Code", key="code", width=12)
        t.add_column("Time left", key="time", width=18)
        t.border_title = "Accounts"
        f = self.query_one("#fido-table", DataTable)
        f.add_columns("Site (RP ID)", "User name", "Display name", "Credential ID")
        f.border_title = "Passkeys"
        p = self.query_one("#piv-table", DataTable)
        p.add_columns("Slot", "Private key", "Subject", "Issuer", "Expires")
        p.border_title = "Slots"
        h = self.query_one("#hsm-table", DataTable)
        h.add_columns("Label", "Type", "Touch", "Retries")
        h.border_title = "Credentials"

    def set_card_titles(self) -> None:
        titles = {
            "#ov-device": "Device",
            "#ov-apps": "Applications",
            "#ov-checkup": "Security checkup",
            "#oath-hero": "Code",
            "#fido-info": "FIDO2",
            "#piv-info": "PIV",
            "#pgp-info": "OpenPGP",
            "#pgp-touch": "Touch policies",
            "#otp-1": "Slot 1  (short touch)",
            "#otp-2": "Slot 2  (long touch)",
            "#otp-about": "About OTP slots",
            "#hsm-info": "YubiHSM Auth",
            "#ov-advisories": "Firmware advisories",
        }
        for sel, title in titles.items():
            self.query_one(sel).border_title = title

    # ---- theme -------------------------------------------------------------------
    def on_theme_changed(self) -> None:
        self.theme_changed_hook()
        settings = load_settings()
        settings["theme"] = self.theme
        save_settings(settings)
        self.render_all()

    def theme_changed_hook(self) -> None:
        self._colors = {}

    def color(self, name: str) -> str:
        """A theme color as #rrggbb, usable in Rich styles (alpha blended)."""
        if name in self._colors:
            return self._colors[name]
        vars_ = self.get_css_variables()
        try:
            bg = Color.parse(vars_.get("background", "#000000"))
            c = Color.parse(vars_.get(name, "#888888"))
            if c.a < 1:
                c = bg + c
            value = c.hex[:7]
        except ColorParseError:
            value = "#888888"
        self._colors[name] = value
        return value

    # ---- device discovery ----------------------------------------------------------
    def poll_usb(self) -> None:
        sig = ykcore.usb_signature()
        if sig == self.usb_sig:
            return
        if time.time() < self.expect_reboot_until:
            self.usb_sig = sig  # our own restart; run_config reloads when it is back
            return
        self.usb_sig = sig
        if self.rescan_timer is not None:
            self.rescan_timer.stop()
        # Give the key a moment to enumerate before asking ykman about it.
        self.rescan_timer = self.set_timer(1.2, self.scan_devices)

    @work(thread=True, exclusive=True, group="scan")
    def scan_devices(self) -> None:
        res = self.yk.run("list", timeout=20)
        devices = ykcore.parse_list(res.out) if res.ok else []
        error = "" if res.ok else res.message()
        if get_current_worker().is_cancelled:
            return
        self.call_from_thread(self.apply_devices, devices, error)

    async def apply_devices(self, devices: list[Device], error: str) -> None:
        self.devices = devices
        self.device_scans += 1
        lv = self.query_one("#devices", ListView)
        await lv.clear()
        items = []
        for dev in devices:
            sn = dev.serial or "hidden"
            denied = "\n[$text-error]access denied[/]" if dev.access_denied else ""
            hits = self.advisories.for_device(dev.name, dev.firmware)
            adv = ""
            if hits:
                word = "advisory" if len(hits) == 1 else "advisories"
                kind = ykcore.most_serious(hits).tone
                adv = f"\n[$text-{kind}]{len(hits)} firmware {word}[/]"
            body = (
                f"[b]{m(dev.name)}[/]\n"
                f"[$foreground-muted]SN[/] {m(sn)}  [$foreground-muted]fw[/] {m(dev.firmware or '?')}\n"
                f"[$foreground-muted]{m(dev.mode)}[/]{denied}{adv}"
            )
            items.append(ListItem(Static(body)))
        if items:
            await lv.extend(items)
        if error:
            self.set_status(f"[$text-error]ykman list failed:[/] {m(error)}")
        if not devices:
            self.state = None
            self.load_gen += 1
            hint = ykcore.hint_for(error) if error else ""
            text = "Insert a YubiKey" if not error else f"ykman: {error}"
            self.show_nokey(text, hint)
            self.sub_title = "no key"
            self.refresh_bindings()
            return

        current = self.state.device.key if self.state else None
        keys = [d.key for d in devices]
        if current in keys:
            target = keys.index(current)
        elif self.preferred_serial and self.preferred_serial in keys:
            target = keys.index(self.preferred_serial)
        else:
            target = 0
            if self.preferred_serial and self.state is None:
                self.notify(
                    f"Key {self.preferred_serial} not found, showing the first key.",
                    severity="warning",
                )
        lv.index = target
        if current != devices[target].key:
            self.select_device(devices[target])
        elif not devices[target].serial and self.state and not self.writing:
            # A key without a serial may have been swapped for an identical one:
            # never keep the old key's data (or OATH password) for it.
            self.select_device(devices[target])
        else:
            # Same key still present; refresh its object (mode may have changed).
            if self.state:
                self.state.device = devices[target]
            self.mark_current_item()

    def mark_current_item(self) -> None:
        lv = self.query_one("#devices", ListView)
        for i, item in enumerate(lv.children):
            is_cur = bool(
                self.state and i < len(self.devices) and self.devices[i].key == self.state.device.key
            )
            item.set_class(is_cur, "-current")

    @on(ListView.Selected, "#devices")
    def device_chosen(self, event: ListView.Selected) -> None:
        idx = event.list_view.index
        if idx is None or idx >= len(self.devices):
            return
        dev = self.devices[idx]
        if self.state is None or dev.key != self.state.device.key:
            if self.busy_writing():
                self.mark_current_item()
                if self.state and self.state.device.key in [d.key for d in self.devices]:
                    event.list_view.index = [d.key for d in self.devices].index(
                        self.state.device.key)
                return
            self.select_device(dev)

    def select_device(self, dev: Device) -> None:
        self.state = KeyState(device=dev)
        self.oath_selected = None
        self.fido_selected = None
        self.query_one("#main", ContentSwitcher).current = "tabs"
        self.sub_title = f"{dev.name}  {dev.serial or ''}".strip()
        self.mark_current_item()
        self.render_all()
        self.reload()
        self.refresh_bindings()

    def reload(self) -> None:
        if not self.state:
            return
        self.load_gen += 1
        keep_pw = self.state.oath_password
        dev = self.state.device
        self.state = KeyState(device=dev, oath_password=keep_pw, gen=self.load_gen)
        self.render_all()
        self.load_key(dev, self.load_gen)

    # ---- loading -----------------------------------------------------------------------
    def set_status(self, text: str) -> None:
        self.query_one("#side-status", Static).update(text)

    def _post(self, gen: int, fn, *args, **kwargs) -> bool:
        """Run fn on the UI thread if this load is still current."""
        if get_current_worker().is_cancelled:
            return False

        def apply() -> None:
            if gen == self.load_gen and self.state is not None:
                try:
                    fn(*args, **kwargs)
                except NoMatches:
                    pass  # the app is shutting down and its widgets are gone

        try:
            self.call_from_thread(apply)
        except RuntimeError:
            return False
        return gen == self.load_gen

    def _deliver(self, fn, *args, **kwargs) -> None:
        """Run fn on the UI thread even if the selection changed meanwhile.

        For the results of a write: the change has happened on the key, so its
        outcome (and any generated secret) must be shown whatever was reloaded.
        """

        def apply() -> None:
            try:
                fn(*args, **kwargs)
            except NoMatches:
                pass  # the app is shutting down and its widgets are gone

        try:
            self.call_from_thread(apply)
        except RuntimeError:
            pass

    def busy_writing(self) -> bool:
        """True (with a notice) while a change runs; reloading would lose its result."""
        if self.writing:
            self.notify("A change is still running on the key. Wait for it to finish.",
                        title="Busy", severity="warning", timeout=5)
        return self.writing

    @work(thread=True, exclusive=True, group="load")
    def load_key(self, dev: Device, gen: int) -> None:
        serial = dev.serial

        def status(text: str) -> bool:
            return self._post(gen, self.set_status, f"[$accent]>[/] {m(text)}")

        if not status("Reading device info..."):
            return
        self.yk.version()  # read once here, off the screen's thread, for the menus
        res = self.yk.run("info", serial=serial)
        info = ykcore.parse_info(res.out) if res.ok else None
        if not self._post(gen, self.apply_info, info, "" if res.ok else res.message()):
            return

        def usable(app: str) -> bool:
            return info is None or info.usable(app)

        def read(tab: str, app: str, label: str, *args: str) -> Tree | None:
            if not usable(app):
                state = info.app_state(app, "USB").lower() if info else ""
                why = ("is not available on this key" if state == "not available"
                       else "is turned off over USB on this key")
                self._post(gen, self.apply_section, tab, None, f"{app} {why}.")
                return None
            if not status(f"Reading {label}..."):
                return None
            r = self.yk.run(*args, serial=serial)
            tree = ykcore.parse_tree(r.out) if r.ok else None
            self._post(gen, self.apply_section, tab, tree, "" if r.ok else r.message())
            return tree

        # OATH first: it is what people open the app for most often.
        oath = read("oath", ykcore.APP_OATH, "OATH", "oath", "info")
        if oath is not None:
            self.load_oath_accounts(dev, gen, oath)
        read("fido", ykcore.APP_FIDO2, "FIDO2", "fido", "info")
        read("piv", ykcore.APP_PIV, "PIV", "piv", "info")
        read("openpgp", ykcore.APP_OPENPGP, "OpenPGP", "openpgp", "info")
        otp = read("otp", ykcore.APP_OTP, "OTP slots", "otp", "info")
        if otp is not None:
            self._post(gen, self.apply_otp, {k: v for k, v in otp.values.items()
                                             if isinstance(v, str)})
        hsm = read("hsm", ykcore.APP_HSMAUTH, "HSM Auth", "hsmauth", "info")
        if hsm is not None:
            r = self.yk.run("hsmauth", "credentials", "list", serial=serial)
            if r.ok:
                self._post(gen, self.apply_hsm_creds, ykcore.parse_hsm_credentials(r.out))
        self._post(gen, self.finish_load)

    def load_oath_accounts(self, dev: Device, gen: int, oath: Tree) -> None:
        """List accounts and codes. Runs on a worker thread."""
        st = self.state
        # Only this load's key: a newer selection's password must never go to dev.
        if st is None or st.device.key != dev.key or gen != self.load_gen:
            return
        password = st.oath_password
        protected = oath.get("Password protection").lower() == "enabled"
        remembered = oath.has_note("remembered")
        if protected and not remembered and not password:
            self._post(gen, self.apply_oath_locked)
            return
        r = self.yk.run("oath", "accounts", "list", "-o", "-P", serial=dev.serial, secret=password)
        if not r.ok:
            msg = r.message()
            if protected:
                self._post(gen, self.apply_oath_locked, msg)
            else:
                self._post(gen, self.apply_section, "oath", oath, msg)
            return
        accounts = ykcore.parse_oath_list(r.raw_out)
        codes: dict[str, str] = {}
        started, error = time.time(), ""
        if accounts:
            ok, codes, started, error = self.read_codes(dev, accounts, password)
            if not ok:
                # Keep what the list tells: HOTP accounts still wait for enter.
                codes = {a.cred_id: ykcore.CODE_HOTP for a in accounts if a.is_hotp}
        for a in accounts:
            a.set_code(codes.get(a.cred_id, ""), started)
        self._post(gen, self.apply_oath_accounts, accounts, error)

    def apply_info(self, info: DeviceInfo | None, error: str) -> None:
        assert self.state
        self.state.info = info
        self.state.info_error = error
        self.render_overview()

    def apply_section(self, tab: str, tree: Tree | None, error: str) -> None:
        assert self.state
        sec = self.state.sections[tab]
        sec.loading = False
        sec.tree = tree
        sec.error = error
        self.render_tab(tab)
        self.render_overview()

    def apply_otp(self, slots: dict[str, str]) -> None:
        assert self.state
        self.state.otp_slots = slots
        self.render_otp()

    def apply_hsm_creds(self, creds: list[ykcore.HsmCredential]) -> None:
        assert self.state
        self.state.hsm_creds = creds
        self.render_hsm()

    def apply_oath_locked(self, error: str = "") -> None:
        assert self.state
        self.state.oath_locked = True
        self.state.oath_password = None
        self.state.oath_accounts = []
        self.state.oath_listed = False
        if error:
            self.notify(f"OATH: {error}", severity="error", markup=False)
        self.render_oath()
        self.refresh_bindings()

    def apply_oath_accounts(self, accounts: list[OathAccount], error: str = "") -> None:
        assert self.state
        self.state.oath_locked = False
        self.state.oath_listed = True
        self.state.oath_accounts = accounts
        self.state.oath_codes_failed = bool(error)
        if any(a.ambiguous for a in accounts):
            self.notify("Two OATH accounts show the same name. One may be a crafted name "
                        "posing as the other, so keydash shows no code for them and will "
                        "not rename or delete them. See the README (OATH names that "
                        "clash).", title="OATH names clash", severity="warning",
                        timeout=20)
        if error:
            self.state.oath_retry_at = time.time() + 30
            self.notify(f"OATH codes could not be read: {error} Trying again in 30 "
                        "seconds.", severity="error", markup=False)
        self.render_oath()
        self.refresh_bindings()

    def finish_load(self) -> None:
        assert self.state
        self.state.loaded_at = time.time()
        failed = []
        for tab, sec in self.state.sections.items():
            sec.loading = False
            if sec.error and not self.is_skip_message(sec.error):
                failed.append(TAB_TITLES[tab])
        if self.state.info_error:
            failed.insert(0, "device info")
        stamp = f"[$foreground-muted]{time.strftime('%H:%M:%S')}[/]"
        if failed:
            self.set_status(f"[$text-warning]Could not read:[/] {m(', '.join(failed))}\n{stamp}")
        else:
            self.set_status(f"[$text-success]Up to date[/] {stamp}")
        self.render_overview()
        self.refresh_bindings()

    # ---- rendering -----------------------------------------------------------------------
    def show_nokey(self, text: str, hint: str = "") -> None:
        self.query_one("#main", ContentSwitcher).current = "nokey"
        body = f"[b]{m(text)}[/]"
        if hint:
            body += f"\n[$text-warning]{m(hint)}[/]"
        else:
            body += "\n[$foreground-muted]Plug in a key and it will show up here.[/]"
        self.query_one("#nokey-text", Static).update(body)
        self.set_status("")

    def pulse_nokey(self) -> None:
        if self.query_one("#main", ContentSwitcher).current == "nokey":
            self.query_one("#nokey-art").toggle_class("-dim")

    def set_msg(self, sel: str, text: str, kind: str = "warning") -> None:
        w = self.query_one(sel, Static)
        w.set_class(bool(text), "-shown")
        w.set_class(kind == "error", "-error")
        w.set_class(kind == "info", "-info")
        w.update(text)

    def section_msg(self, tab: str) -> tuple[str, str]:
        """(markup, kind) describing a failed or skipped section, or ('', '')."""
        assert self.state
        sec = self.state.sections[tab]
        if not sec.error:
            return "", ""
        hint = ykcore.hint_for(sec.error)
        text = f"[b]{m(sec.error)}[/]"
        if hint:
            text += f"\n[$foreground-muted]{m(hint)}[/]"
        kind = "info" if self.is_skip_message(sec.error) else "error"
        return text, kind

    @staticmethod
    def is_skip_message(error: str) -> bool:
        """True for 'app is off / not on this key' notes, which are not failures."""
        return "turned off over USB" in error or "is not available on this key" in error

    def tab_title(self, tab: str) -> str:
        return TAB_TITLES.get(tab, tab)

    def current_findings(self) -> list[ykcore.Finding]:
        st = self.state
        if not st:
            return []
        secs = st.sections
        return ykcore.security_findings(
            secs["fido"].tree, secs["oath"].tree, secs["piv"].tree, secs["openpgp"].tree
        )


    def render_all(self) -> None:
        self.render_overview()
        for tab in TABS[1:]:
            self.render_tab(tab)

    def render_tab(self, tab: str) -> None:
        self.call_after_refresh(self.sync_action_buttons)
        {
            "oath": self.render_oath,
            "fido": self.render_fido,
            "piv": self.render_piv,
            "openpgp": self.render_openpgp,
            "otp": self.render_otp,
            "hsm": self.render_hsm,
        }.get(tab, lambda: None)()

    def loading_text(self) -> str:
        return "[$foreground-muted]Reading from the key...[/]"


    # ---- OATH rendering ------------------------------------------------------------------


    # ---- FIDO2 ------------------------------------------------------------------------


    # ---- PIV ---------------------------------------------------------------------------

    # ---- OpenPGP -----------------------------------------------------------------------

    # ---- OTP ---------------------------------------------------------------------------

    # ---- HSM Auth ----------------------------------------------------------------------

    # ---- actions -----------------------------------------------------------------------
    def action_show_tab(self, tab: str) -> None:
        if self.query_one("#main", ContentSwitcher).current != "tabs":
            return
        self.switch_tab(tab)

    def switch_tab(self, tab: str, focus: str | None = None) -> None:
        """Switch tabs without the old pane's focused widget pulling the tab back.

        Hiding the focused widget makes Textual focus the next one, which can be
        in the old pane, and TabbedContent then re-activates that pane.
        """
        tabs = self.query_one("#tabs", TabbedContent)
        if tabs.active != tab:
            self.set_focus(None)
            tabs.active = tab
        target = focus or PANE_FOCUS.get(tab)

        def focus_target() -> None:
            w = self.query_one(target) if target else None
            if w is not None and w.display and not w.has_class("hidden") and w.focusable:
                w.focus()
            else:
                self.query_one("#tabs Tabs").focus()

        self.call_after_refresh(focus_target)

    @on(TabbedContent.TabActivated, "#tabs")
    def tab_activated(self, event: TabbedContent.TabActivated) -> None:
        self.refresh_bindings()
        if event.pane.id == "oath":
            self.tick()

    @on(Button.Pressed, "#ov-fix")
    def actions_pressed(self) -> None:
        self.action_actions()

    @on(Button.Pressed, ".action-btn")
    def action_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.name:
            self.start_action(event.button.name)

    # Shorter labels on buttons inside a tab, where the app is already clear.
    BUTTON_LABELS = {
        "Protect PIV management key with the PIN": "Protect PIV management key",
        "Add OATH account": "Add account",
        "Rename OATH account": "Rename selected",
        "Delete OATH account": "Delete selected",
        "Delete passkey": "Delete selected passkey",
        "Program OTP slot 1": "Program slot 1",
        "Program OTP slot 2": "Program slot 2",
        "Delete OTP slot 1": "Delete slot 1",
        "Delete OTP slot 2": "Delete slot 2",
        "Swap OTP slots 1 and 2": "Swap slots",
        "Generate PIV key": "Generate key",
        "New certificate for selected slot": "New certificate",
        "Delete certificate in selected slot": "Delete certificate",
        "Delete key in selected slot": "Delete key",
        "Set OpenPGP touch policies": "Set touch policies",
        "Check that this key is genuine": "Check authenticity",
    }

    def sync_action_buttons(self) -> None:
        """Label, enable and highlight each action button from the action's state."""
        st = self.state
        items = {i.id: i for i in self.menu_items(None)} if st else {}
        for button in self.query(".action-btn").results(Button):
            item = items.get(button.name or "")
            if item is None:
                button.display = False
                continue
            already_done = button.name == "piv_mgmt" and not item.enabled
            not_listed = button.name == "fido_delete" and not (st and st.passkeys)
            empty_slot = (button.name or "").startswith("otp_delete") and not item.enabled
            button.display = not (already_done or not_listed or empty_slot)
            button.label = self.BUTTON_LABELS.get(item.label, item.label)
            button.disabled = not item.enabled
            if item.recommended:
                button.variant = "warning"
            elif (button.name or "").startswith("reset_"):
                button.variant = "error"
            else:
                button.variant = "default"
            # Plain text: notes name passkeys and accounts, which may hold "[".
            button.tooltip = Text(item.note) if item.note else None

    async def action_quit(self) -> None:
        if not self.writing:
            self.exit()
            return

        def confirmed(ok: bool | None) -> None:
            if ok:
                self.exit()

        # Stopping ykman midway can leave a change half done, for example a new PIV
        # key next to the old key's certificate.
        self.push_screen(ConfirmDialog(
            "Quit now?", self.target_text(),
            "A change is still being written to the key. Quitting stops it midway and "
            "can leave it half done. Wait for it to finish unless the key is stuck.",
            "Quit anyway", danger=True), confirmed)

    def on_unmount(self) -> None:
        # Every way out (q, a crash, a closed terminal) unmounts the app before the
        # event loop waits for the worker threads; a worker stuck in a ykman touch
        # wait would otherwise hold keydash open until ykman times out.
        self.yk.kill()

    def exit(self, *args, **kwargs) -> None:
        # Stop a ykman call that waits for a touch, or the terminal stays held
        # (and the key keeps blinking) until it times out.
        self.yk.kill()
        super().exit(*args, **kwargs)

    def action_reload(self) -> None:
        if self.state and not self.busy_writing():
            self.notify("Reloading from the key...", timeout=2)
            self.reload()
        else:
            self.scan_devices()


    def action_show_log(self) -> None:
        self.push_screen(LogScreen(self.yk))

    def action_help(self) -> None:
        self.push_screen(InfoScreen("keydash help", HELP_TEXT))

    def check_action(self, action: str, parameters: tuple[object, ...]) -> bool | None:
        """Show context keys in the footer only where they do something."""
        st = self.state
        tab = ""
        try:
            tab = self.query_one("#tabs", TabbedContent).active
        except Exception:
            pass
        if action in ("copy_code", "focus_filter"):
            return bool(st and st.oath_accounts and tab == "oath")
        if action == "unlock_oath":
            return bool(st and st.oath_locked)
        if action == "passkeys":
            return bool(st and tab == "fido")
        if action == "actions":
            return bool(st)
        if action in ("oath_new", "oath_remove"):
            return bool(st and tab == "oath" and st.sections["oath"].tree is not None)
        return True


def run(ykman_exe: str, device: str | None, theme: str | None, default_theme: str,
        version: str) -> int:
    settings = load_settings()
    app = KeyDash(ykman_exe, device, default_theme, version)
    chosen = theme or settings.get("theme") or default_theme
    if chosen not in app.available_themes:
        if theme:
            names = ", ".join(sorted(app.available_themes))
            raise ValueError(f"unknown theme '{theme}' (choose one of: {names})")
        chosen = default_theme
    app.start_theme = chosen

    def stop_ykman_then_die(signum, _frame) -> None:
        # ykman runs in its own session, so a closed terminal (SIGHUP) or a kill
        # (SIGTERM) does not reach it; a touch wait would keep the key blinking.
        app.yk.kill()
        signal.signal(signum, signal.SIG_DFL)
        os.kill(os.getpid(), signum)

    for sig in (signal.SIGHUP, signal.SIGTERM):
        signal.signal(sig, stop_ykman_then_die)
    try:
        app.run()
    finally:
        app.yk.kill()  # in case the app never mounted
    return 0
