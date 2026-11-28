# SPDX-License-Identifier: GPL-3.0-or-later
"""Write actions for keydash: everything that changes a key (accounts, PINs, keys,
certificates, slots, touch policies, applications and resets).

Mixed into the KeyDash app (yktui.py). Every action:
  1. checks the key can be targeted safely (by serial when several keys are present),
  2. asks for values in a dialog that names the key,
  3. sends secrets to ykman on stdin in ykman's prompt order (ykcore builds that),
  4. re-reads the affected application so the screen matches the key.
"""

import functools
import os
import tempfile
import time
from typing import TYPE_CHECKING, Any

from textual import work

import ykcore
import ykgenuine
from ykcore import Tree
from ykcore import escape_markup as escape
from ykdialogs import (
    ActionMenu,
    AddAccountDialog,
    AppsDialog,
    ConfirmDialog,
    Field,
    InfoScreen,
    MenuItem,
    OtpProgramDialog,
    PgpTouchDialog,
    PivImportDialog,
    PivKeyDialog,
    RenameDialog,
    SecretForm,
    SecretFormDialog,
)

# Slot 1 of a new YubiKey holds the Yubico OTP credential Yubico programs at the factory
# (registered with Yubico's servers). Once replaced or deleted it cannot be restored.
FACTORY_OTP_NOTE = ("On a key that came this way from Yubico, slot 1 holds the factory "
                    "Yubico OTP credential; once it is replaced or deleted it cannot be "
                    "restored.")

# action id -> tab it belongs to
ACTION_TABS = {
    "fido_pin": "fido",
    "piv_pin": "piv",
    "piv_puk": "piv",
    "piv_mgmt": "piv",
    "piv_unblock": "piv",
    "fido_delete": "fido",
    "oath_password": "oath",
    "config_apps": "overview",
    "genuine": "overview",
    "oath_add": "oath",
    "oath_rename": "oath",
    "oath_delete": "oath",
    "piv_generate": "piv",
    "piv_cert": "piv",
    "piv_import": "piv",
    "piv_delete_cert": "piv",
    "piv_delete_key": "piv",
    "pgp_touch": "openpgp",
}
for _name in ("otp_program_1", "otp_program_2", "otp_delete_1", "otp_delete_2", "otp_swap"):
    ACTION_TABS[_name] = "otp"
for _tab in ykcore.RESETS:
    ACTION_TABS[f"reset_{_tab}"] = _tab
# Offered on their own tab only, never in the Overview's list of everything: actions on
# the selected row, and the resets.
ROW_ACTIONS = {"oath_rename", "oath_delete", "fido_delete", "piv_cert", "piv_delete_cert",
               "piv_delete_key"} | {
    f"reset_{t}" for t in ykcore.RESETS}

# How to re-read an application after a change.
SECTION_COMMANDS = {
    "fido": ("fido", "info"),
    "piv": ("piv", "info"),
    "oath": ("oath", "info"),
    "openpgp": ("openpgp", "info"),
}


if TYPE_CHECKING:
    from textual.app import App as _Base
else:
    _Base = object


def write_worker(fn):
    """Make fn the one write worker that may run at a time.

    Calling it first checks (on the UI thread) that no other write is running and
    that the selected key is still the one the action started on; a dialog can stay
    open while keys are plugged in or out. The worker then targets that key through
    self.write_state and self.write_gen, never whatever is selected later.
    """

    @functools.wraps(fn)
    def body(self, *args, **kwargs):
        try:
            fn(self, *args, **kwargs)
        finally:
            self.writing = False

    worker = work(thread=True, group="write")(body)

    @functools.wraps(fn)
    def start(self, *args, **kwargs):
        if self.begin_write():
            worker(self, *args, **kwargs)

    return start


class ActionsMixin(_Base):
    """Mixed into KeyDash, which provides everything declared below."""

    state: Any
    devices: list
    yk: ykcore.Ykman
    load_gen: int
    _post: Any
    _deliver: Any
    set_status: Any
    apply_section: Any
    render_overview: Any
    load_oath_accounts: Any
    apply_otp: Any
    current_findings: Any
    tab_title: Any
    selected_account: Any
    selected_passkey: Any
    selected_piv_slot: Any
    oath_selected: Any
    reload: Any
    scan_devices: Any
    expect_reboot_until: float
    usb_sig: Any
    refresh_bindings: Any
    # The key an action was started on, and the write that is running.
    action_key: str | None = None
    action_scans: int = 0
    device_scans: int = 0  # how many times the device list was read
    writing: bool = False
    write_state: Any = None
    write_gen: int = 0

    # ---- where and what ------------------------------------------------------------
    def target_text(self) -> str:
        st = self.state
        if not st:
            return ""
        d = st.device
        return f"{d.name}, serial {d.serial}" if d.serial else f"{d.name} (no serial shown)"

    def write_problem(self) -> str:
        """Why a write cannot be sent to the selected key safely, or ''."""
        st = self.state
        if not st:
            return "No key selected."
        if st.device.key not in [d.key for d in self.devices]:
            return "The selected key is no longer connected."
        if not st.device.serial and len(self.devices) > 1:
            return ("This key does not show a serial number, so it cannot be told apart "
                    "from the other connected keys. Unplug the others first.")
        return ""

    def still_on_key(self) -> bool:
        """True when the selected key is still the one the open action started on."""
        st = self.state
        if (st is not None and not st.device.serial and st.device.key == self.action_key
                and self.device_scans != self.action_scans):
            # Without a serial, an identical key swapped in looks the same.
            self.notify("Keys were plugged in or out while the dialog was open, and this "
                        "key shows no serial number to tell it apart, so nothing was sent. "
                        "Start again.", title="Not changed", severity="error", timeout=10)
            return False
        if st is not None and st.device.key == self.action_key:
            return True
        self.notify("The selected key changed while the dialog was open, so nothing was "
                    "sent. Select the key and start again.", title="Not changed",
                    severity="error", timeout=10)
        return False

    def begin_write(self) -> bool:
        """Claim the write worker for the key the action started on (UI thread)."""
        if self.writing:
            self.notify("Another change is still running on the key. Try again when it "
                        "has finished.", title="Not changed", severity="warning", timeout=8)
            return False
        if not self.still_on_key():
            return False
        problem = self.write_problem()
        if problem:
            self.notify(problem, title="Not changed", severity="error", timeout=8, markup=False)
            return False
        self.writing = True
        self.write_state = self.state
        self.write_gen = self.load_gen
        return True

    def _tree(self, tab: str) -> Tree | None:
        return self.state.sections[tab].tree if self.state else None

    def menu_items(self, tab: str | None) -> list[MenuItem]:
        """Actions for one tab, or all of them (tab None), with availability."""
        st = self.state
        if not st:
            return []
        # Only warnings and problems make an action "recommended"; notes (such as
        # an OATH password) stay available without the nudge.
        fixes = {f.fix for f in self.current_findings()
                 if f.fix and f.level in ("bad", "warn")}
        items: list[MenuItem] = []

        if tab in (None, "overview") and st.info is not None:
            apps = MenuItem("config_apps", "Turn applications on or off",
                            note="Over USB and NFC; data is kept.")
            if ykcore.config_is_locked(st.info):
                apps.note = "Needs this key's configuration lock code."
            items.append(apps)
            items.append(MenuItem("genuine", "Check that this key is genuine",
                                  note="Checks its attestation against Yubico's roots "
                                       "(touch the key; nothing is saved on it)."))

        fido = self._tree("fido")
        if tab in (None, "fido") and fido is not None:
            pin_set = ykcore.fido_pin_set(fido)
            retries = ykcore.fido_pin_retries(fido)
            fips4 = ykcore.device_family(st.device.name, st.device.firmware) == "fips4"
            item = MenuItem("fido_pin", "Change FIDO2 PIN" if pin_set else "Set FIDO2 PIN")
            if not ykcore.fido2_supported(fido):
                item.enabled, item.note = False, "This key has U2F only, without FIDO2 PINs."
            elif fips4:
                item.enabled, item.note = False, "Not supported for YubiKey FIPS (4 Series) yet."
            elif pin_set and retries == 0:
                item.enabled, item.note = False, "The PIN is blocked. Only a FIDO reset helps."
            elif not pin_set:
                item.note = "Protects passkeys; needed to manage them."
            items.append(item)
            pk = self.selected_passkey()
            delete = MenuItem("fido_delete", "Delete passkey")
            if not pin_set:
                delete.enabled, delete.note = False, "Needs a FIDO2 PIN."
            elif retries == 0:
                delete.enabled, delete.note = False, "The PIN is blocked. Only a FIDO reset helps."
            elif st.passkeys is None:
                delete.enabled, delete.note = False, "Show passkeys first (p)."
            elif pk is None:
                delete.enabled, delete.note = False, "Select a passkey in the list first."
            else:
                delete.note = f"Selected: {pk.rp_id} ({pk.user_name})"
            items.append(delete)

        piv = self._tree("piv")
        if tab in (None, "piv") and piv is not None:
            for kind, label in (("pin", "PIN"), ("puk", "PUK")):
                left, _ = ykcore.parse_tries(piv.get(f"{label} tries remaining"))
                item = MenuItem(f"piv_{kind}", f"Change PIV {label}")
                if left == 0:
                    item.enabled = False
                    item.note = (f"The {label} is blocked."
                                 + (" Reset it with the PUK." if kind == "pin"
                                    else " Only a PIV reset helps now."))
                elif piv.has_note(f"default {label}"):
                    item.note = f"Still the default {label}."
                items.append(item)
            pin_left, _ = ykcore.parse_tries(piv.get("PIN tries remaining"))
            puk_left, _ = ykcore.parse_tries(piv.get("PUK tries remaining"))
            unblock = MenuItem("piv_unblock", "Reset PIV PIN with PUK")
            # Before firmware 5.3, ykman shows only a "PUK is blocked" note.
            if puk_left == 0 or piv.has_note("PUK is blocked"):
                unblock.enabled = False
                unblock.note = "The PUK is blocked too. Only a PIV reset helps now."
            elif pin_left == 0:
                unblock.note = "The PIN is blocked; the PUK sets a new one."
            else:
                unblock.note = "Forgot the PIN? The PUK sets a new one."
            items.append(unblock)
            item = MenuItem("piv_mgmt", "Protect PIV management key with the PIN")
            if piv.has_note("protected by PIN") or piv.has_note("derived from PIN"):
                item.enabled, item.note = False, "Already protected by the PIN."
            elif piv.get("FIPS approved") == "False":
                # ykman 5.6 and later refuses --protect until PIV is FIPS approved.
                item.note = ("This FIPS key is not in FIPS approved mode; newer ykman "
                             "versions refuse this until it is.")
            elif piv.has_note("default Management key"):
                item.note = "Replaces the default key with a random one kept on the key."
            items.append(item)
            items.extend(self.piv_key_items(piv, pin_left))

        pgp = self._tree("openpgp")
        if tab in (None, "openpgp") and pgp is not None:
            item = MenuItem("pgp_touch", "Set OpenPGP touch policies",
                            note="Require a touch to sign, decrypt or log in.")
            admin_left, _ = ykcore.parse_tries(pgp.get("Admin PIN tries remaining"))
            policies = ykcore.pgp_touch_policies(pgp)
            if not policies and ykcore.pgp_touch_per_key(pgp, self.yk.version()):
                item.enabled, item.note = False, "No OpenPGP keys are stored yet."
            elif not policies:
                item.enabled, item.note = False, "This key does not report touch policies."
            elif admin_left == 0:
                item.enabled, item.note = False, "The Admin PIN is blocked. Only an OpenPGP reset helps."
            elif all(ykcore.pgp_policy_fixed(p) for p in policies.values()):
                item.enabled, item.note = False, "Every policy is fixed."
            items.append(item)

        oath = self._tree("oath")
        if tab in (None, "oath") and oath is not None:
            protected = oath.get("Password protection").lower() == "enabled"
            item = MenuItem("oath_password",
                            "Change OATH password" if protected else "Set OATH password")
            if protected and st.oath_locked:
                item.enabled, item.note = False, "Unlock OATH first (u)."
            items.append(item)
            locked = protected and st.oath_locked
            add = MenuItem("oath_add", "Add OATH account",
                           note="Paste an otpauth:// link or type the details.")
            if locked:
                add.enabled, add.note = False, "Unlock OATH first (u)."
            elif not st.oath_listed:
                # Without the list, an existing account could be replaced unasked.
                add.enabled = False
                add.note = ("The account list could not be read. Reload with r."
                            if st.sections["oath"].error else
                            "Wait for the account list to load.")
            items.append(add)
            sel = self.selected_account()
            fw = ykcore.parse_version(st.device.firmware) or (0, 0, 0)
            for action_id, label in (("oath_rename", "Rename OATH account"),
                                     ("oath_delete", "Delete OATH account")):
                it = MenuItem(action_id, label)
                if locked:
                    it.enabled, it.note = False, "Unlock OATH first (u)."
                elif sel is None:
                    it.enabled, it.note = False, "Select an account in the list first."
                elif sel.ambiguous:
                    it.enabled, it.note = False, ("Another account has the same name, so "
                                                  "ykman could change the wrong one.")
                elif action_id == "oath_rename" and fw < (5, 3, 0):
                    it.enabled, it.note = False, "Renaming needs firmware 5.3 or later."
                else:
                    it.note = f"Selected: {sel.cred_id}"
                items.append(it)

        if tab in (None, "otp") and self._tree("otp") is not None:
            slots = st.otp_slots
            for n in (1, 2):
                programmed = slots.get(f"Slot {n}") == "programmed"
                items.append(MenuItem(
                    f"otp_program_{n}", f"Program OTP slot {n}",
                    note=("The factory Yubico OTP credential lives here on a new key; "
                          "replacing it cannot be undone." if programmed and n == 1 else
                          "Replaces what is stored there." if programmed else
                          "The slot is empty.")))
                delete = MenuItem(f"otp_delete_{n}", f"Delete OTP slot {n}")
                if not programmed:
                    delete.enabled, delete.note = False, "The slot is empty."
                items.append(delete)
            swap = MenuItem("otp_swap", "Swap OTP slots 1 and 2",
                            note="Short touch and long touch trade places.")
            if not any(v == "programmed" for v in slots.values()):
                swap.enabled, swap.note = False, "Both slots are empty."
            items.append(swap)

        for reset_tab, info in ykcore.RESETS.items():
            if tab not in (None, reset_tab) or self._tree(reset_tab) is None:
                continue
            item = MenuItem(f"reset_{reset_tab}", info.title, note=f"Erases {info.erases}")
            fips4 = ykcore.device_family(st.device.name, st.device.firmware) == "fips4"
            if not st.device.serial:
                item.enabled = False
                item.note = "This key shows no serial number, which a reset asks you to type."
            elif reset_tab == "fido" and len(self.devices) > 1:
                item.enabled = False
                item.note = "A FIDO2 reset needs this to be the only YubiKey plugged in."
            elif reset_tab == "fido" and fips4:
                item.enabled = False
                item.note = "Not supported for YubiKey FIPS (4 Series) here."
            items.append(item)

        for it in items:
            it.recommended = it.id in fixes
        items.sort(key=lambda it: (not it.recommended, not it.enabled))
        return items

    def piv_key_items(self, piv: Tree, pin_left: int | None) -> list[MenuItem]:
        st = self.state
        sel = self.selected_piv_slot()
        sel_id = ykcore.piv_slot_id(sel.slot) if sel else ""
        has_key = sel is not None and sel.key_type not in ("", "EMPTY")
        protected = piv.has_note("protected by PIN") or piv.has_note("derived from PIN")
        pin_blocked = pin_left == 0
        out = []
        gen = MenuItem("piv_generate", "Generate PIV key",
                       note="Make a key on the YubiKey, with a certificate or request.")
        if pin_blocked:
            gen.enabled, gen.note = False, "The PIN is blocked. Reset it with the PUK first."
        out.append(gen)
        cert = MenuItem("piv_cert", "New certificate for selected slot")
        if pin_blocked:
            cert.enabled, cert.note = False, "The PIN is blocked. Reset it with the PUK first."
        elif sel is None:
            cert.enabled, cert.note = False, "Select a slot in the list first."
        elif not has_key:
            cert.enabled, cert.note = False, f"Slot {sel_id} has no private key."
        else:
            days = sel.days_left()
            state = ("expired" if days is not None and days < 0
                     else "has none" if not sel.subject else "replaces the current one")
            cert.note = f"Slot {sel_id}: self-signed or a request (certificate {state})."
        out.append(cert)
        imp = MenuItem("piv_import", "Import certificate",
                       note="Store a certificate your CA signed.")
        if pin_blocked:
            imp.enabled, imp.note = False, "The PIN is blocked. Reset it with the PUK first."
        out.append(imp)
        dcert = MenuItem("piv_delete_cert", "Delete certificate in selected slot")
        dkey = MenuItem("piv_delete_key", "Delete key in selected slot")
        fw = ykcore.parse_version(st.device.firmware) or (0, 0, 0)
        for it in (dcert, dkey):
            if sel is None:
                it.enabled, it.note = False, "Select a slot in the list first."
            elif protected and pin_blocked:
                it.enabled, it.note = False, "The PIN is blocked. Reset it with the PUK first."
            else:
                it.note = f"Selected: slot {sel_id}"
        if sel is not None and not sel.subject:
            dcert.enabled, dcert.note = False, f"Slot {sel_id} has no certificate."
        if fw < (5, 7, 0):
            dkey.enabled, dkey.note = False, "Deleting a key needs firmware 5.7 or later."
        elif self.yk.older_than(5, 3):
            dkey.enabled, dkey.note = False, "Deleting a key needs ykman 5.3 or later."
        elif sel is not None and not has_key:
            dkey.enabled, dkey.note = False, f"Slot {sel_id} has no private key."
        out += [dcert, dkey]
        return out

    # ---- entry points -------------------------------------------------------------
    def action_actions(self) -> None:
        st = self.state
        if not st:
            return
        tab = self.query_one("#tabs").active
        scope = tab if tab in ACTION_TABS.values() and tab != "overview" else None
        items = self.menu_items(scope)
        if scope is None:
            items = [i for i in items if i.id not in ROW_ACTIONS]
        title = "Actions" if scope is None else f"{self.tab_title(scope)} actions"

        def chosen(action_id: str | None) -> None:
            if action_id:
                self.start_action(action_id)

        self.push_screen(ActionMenu(title, self.target_text(), items), chosen)

    def start_action(self, action_id: str) -> None:
        if self.writing:
            self.notify("Another change is still running on the key. Try again when it "
                        "has finished.", severity="warning", timeout=8)
            return
        problem = self.write_problem()
        if problem:
            self.notify(problem, severity="error", timeout=8)
            return
        self.action_key = self.state.device.key
        self.action_scans = self.device_scans
        item = next((i for i in self.menu_items(None) if i.id == action_id), None)
        if item is None or not item.enabled:
            note = item.note if item else "Not available for this key."
            self.notify(note or "Not available right now.", severity="warning")
            return
        opener = {
            "fido_pin": self.form_fido_pin,
            "piv_pin": lambda: self.form_piv_code("pin"),
            "piv_puk": lambda: self.form_piv_code("puk"),
            "piv_mgmt": self.form_piv_mgmt,
            "oath_password": self.form_oath_password,
            "piv_unblock": self.form_piv_unblock,
            "config_apps": self.form_config_apps,
            "genuine": self.form_genuine,
            "otp_program_1": lambda: self.form_otp_program(1),
            "otp_program_2": lambda: self.form_otp_program(2),
            "otp_delete_1": lambda: self.form_otp_delete(1),
            "otp_delete_2": lambda: self.form_otp_delete(2),
            "otp_swap": self.form_otp_swap,
            **{f"reset_{t}": (lambda t=t: self.form_reset(t)) for t in ykcore.RESETS},
            "fido_delete": self.form_fido_delete,
            "oath_add": self.form_oath_add,
            "oath_rename": self.form_oath_rename,
            "oath_delete": self.form_oath_delete,
            "piv_generate": lambda: self.form_piv_key("generate"),
            "piv_cert": lambda: self.form_piv_key("cert"),
            "piv_import": self.form_piv_import,
            "piv_delete_cert": lambda: self.form_piv_delete("cert"),
            "piv_delete_key": lambda: self.form_piv_delete("key"),
            "pgp_touch": self.form_pgp_touch,
        }[action_id]
        opener()

    # ---- forms ------------------------------------------------------------------------
    def form_fido_pin(self) -> None:
        tree = self._tree("fido")
        assert tree is not None
        pin_set = ykcore.fido_pin_set(tree)
        try:
            min_len = int(tree.get("Minimum PIN length") or 4)
        except ValueError:
            min_len = 4
        retries = ykcore.fido_pin_retries(tree)
        detail = (
            "The FIDO2 PIN protects your passkeys and is needed to list or delete them. "
            f"At least {min_len} characters; letters and symbols are allowed. "
            "Too many wrong tries block it, and only a FIDO reset (which erases every "
            "passkey on the key) recovers from that."
        )
        if pin_set and retries is not None:
            detail += f"\n[$text-warning]{retries} tries left for the current PIN.[/]"
        fields = []
        if pin_set:
            fields.append(Field("current", "Current PIN"))
        fields.append(Field("new", "New PIN", confirm=True))
        form = SecretForm(
            title="Change FIDO2 PIN" if pin_set else "Set FIDO2 PIN",
            target=self.target_text(),
            detail=detail,
            fields=fields,
            submit_label="Change PIN" if pin_set else "Set PIN",
            validate=lambda v: (
                # A current PIN of the wrong length would only use up a try.
                (ykcore.validate_fido_pin(v["current"], 4, "current FIDO2 PIN")
                 if "current" in v else "")
                or ykcore.validate_fido_pin(v["new"], min_len)
            ),
        )

        def done(vals: dict[str, str] | None) -> None:
            if not vals:
                return
            new, current = vals["new"], vals.get("current")

            def rebuild(dev) -> ykcore.Action | str:
                # Re-read the key: if a PIN was set or removed elsewhere meanwhile,
                # ykman asks different questions and would read the lines wrongly.
                r = self.yk.run("fido", "info", serial=dev.serial)
                if not r.ok:
                    return f"Could not read FIDO2: {r.message()}"
                pin_now = ykcore.fido_pin_set(ykcore.parse_tree(r.out))
                if pin_now and current is None:
                    return ("The key has a FIDO2 PIN now (set elsewhere?), so nothing was "
                            "changed. Reload with r and try again.")
                return ykcore.fido_pin_action(new, current if pin_now else None)

            self.run_write(ykcore.fido_pin_action(new, current), "fido", "FIDO2 PIN saved.",
                           rebuild=rebuild)

        self.push_screen(SecretFormDialog(form), done)

    def form_piv_code(self, kind: str) -> None:
        tree = self._tree("piv")
        assert tree is not None
        label = "PIN" if kind == "pin" else "PUK"
        default = ykcore.PIV_DEFAULT_PIN if kind == "pin" else ykcore.PIV_DEFAULT_PUK
        is_default = tree.has_note(f"default {label}")
        left, total = ykcore.parse_tries(tree.get(f"{label} tries remaining"))
        if kind == "pin":
            detail = ("The PIV PIN unlocks smart card logins, signing and the PIV keys. "
                      "6 to 8 characters; digits work best across systems. "
                      "Too many wrong tries block it; the PUK can then unblock it.")
        else:
            detail = ("The PUK unblocks a blocked PIV PIN. "
                      "6 to 8 characters. If the PUK is blocked too, only a PIV reset "
                      "(which erases the PIV keys and certificates) helps.")
        if left is not None:
            detail += f"\n[$text-warning]{left}{'/' + str(total) if total else ''} tries left.[/]"
        current = Field("current", f"Current {label}")
        if is_default:
            current.value = default
            current.note = f"The default {label} ({default}) is filled in."
        form = SecretForm(
            title=f"Change PIV {label}",
            target=self.target_text(),
            detail=detail,
            fields=[current, Field("new", f"New {label}", confirm=True)],
            submit_label=f"Change {label}",
            validate=lambda v: (
                ykcore.validate_piv_code(v["new"], label)
                or (f"Pick a {label} other than the default." if v["new"] == default else "")
                or (f"The new {label} is the same as the current one."
                    if v["new"] == v["current"] else "")
            ),
        )
        action_fn = ykcore.piv_pin_action if kind == "pin" else ykcore.piv_puk_action

        def done(vals: dict[str, str] | None) -> None:
            if vals:
                self.run_write(action_fn(vals["current"], vals["new"]), "piv",
                               f"PIV {label} changed.")

        self.push_screen(SecretFormDialog(form), done)

    def form_piv_unblock(self) -> None:
        tree = self._tree("piv")
        assert tree is not None
        puk_left, puk_total = ykcore.parse_tries(tree.get("PUK tries remaining"))
        pin_left, _ = ykcore.parse_tries(tree.get("PIN tries remaining"))
        detail = ("Sets a new PIV PIN using the PUK. The PIN's retry counter starts over. "
                  "6 to 8 characters; digits work best across systems.")
        if pin_left == 0:
            detail = "[b]The PIV PIN is blocked.[/] " + detail
        if puk_left is not None:
            total = f"/{puk_total}" if puk_total else ""
            detail += (f"\n[$text-warning]{puk_left}{total} PUK tries left. If the PUK is "
                       "blocked too, only a PIV reset helps.[/]")
        if tree.has_note("derived from PIN"):
            # ykman's unblock-pin sets the PIN only; it does not derive the management
            # key again, as changing the PIN does.
            detail += ("\n[$text-error]This key's management key is derived from the old "
                       "PIN (an old PIV Manager setup). After a reset with the PUK it no "
                       "longer works, so slots cannot be changed until a PIV reset. Keys "
                       "already in the slots keep working with the new PIN.[/]")
        puk = Field("puk", "PUK")
        if tree.has_note("default PUK"):
            puk.value = ykcore.PIV_DEFAULT_PUK
            puk.note = f"The default PUK ({ykcore.PIV_DEFAULT_PUK}) is filled in."
        form = SecretForm(
            title="Reset PIV PIN with PUK",
            target=self.target_text(),
            detail=detail,
            fields=[puk, Field("new", "New PIN", confirm=True)],
            submit_label="Set new PIN",
            validate=lambda v: (
                ykcore.validate_piv_code(v["puk"], "PUK")
                or ykcore.validate_piv_code(v["new"], "PIN")
                or ("Pick a PIN other than the default."
                    if v["new"] == ykcore.PIV_DEFAULT_PIN else "")
            ),
        )

        def done(vals: dict[str, str] | None) -> None:
            if vals:
                self.run_write(ykcore.piv_unblock_action(vals["puk"], vals["new"]), "piv",
                               "New PIV PIN set.")

        self.push_screen(SecretFormDialog(form), done)

    def form_fido_delete(self) -> None:
        st = self.state
        pk = self.selected_passkey()
        tree = self._tree("fido")
        if pk is None or tree is None:
            return
        who = pk.user_name or pk.display_name or "this account"
        retries = ykcore.fido_pin_retries(tree)

        def ask_pin(ok: bool) -> None:
            if not ok:
                return
            detail = "Needed to delete the passkey. A wrong PIN uses up one attempt."
            if retries is not None:
                detail += f"\n[b]{retries}[/] attempts remaining."
            self.push_screen(SecretFormDialog(SecretForm(
                title="FIDO2 PIN", target=self.target_text(), detail=detail,
                fields=[Field("pin", "FIDO2 PIN")], submit_label="Delete passkey",
                # A PIN of the wrong length would only use up a try.
                validate=lambda v: ykcore.validate_fido_pin(v["pin"], 4))), go)

        def go(vals: dict[str, str] | None) -> None:
            if not vals:
                return

            def forget() -> None:
                if st.passkeys is not None:
                    st.passkeys = [p for p in st.passkeys if p.cred_id != pk.cred_id]

            self.run_write(ykcore.fido_delete_action(pk.cred_id, vals["pin"]), "fido",
                           f"Deleted the {pk.rp_id} passkey for {who}.", on_success=forget)

        self.push_screen(ConfirmDialog(
            "Delete passkey", self.target_text(),
            f"Deletes the passkey for [b]{escape(who)}[/] on [b]{escape(pk.rp_id)}[/] from "
            "this key. You will no longer be able to sign in to that site with this key, so "
            "make sure you have another way in (another passkey, a password, recovery "
            "codes). This cannot be undone.",
            "Continue", typed=pk.rp_id, danger=True), ask_pin)

    def form_piv_mgmt(self) -> None:
        tree = self._tree("piv")
        assert tree is not None
        is_default_key = tree.has_note("default Management key")
        pin_is_default = tree.has_note("default PIN")
        detail = (
            "Replaces the PIV management key with a new random one that is stored on "
            "the key and unlocked with your PIV PIN. Tools such as ykman then ask for "
            "the PIN instead of the management key. The algorithm stays "
            f"{escape(tree.get('Management key algorithm') or 'the same')}."
        )
        if pin_is_default:
            detail += ("\n[$text-warning]Your PIV PIN is still the default. Change it first, "
                       "or the protected key is only as safe as 123456.[/]")
        fields = []
        if not is_default_key:
            fields.append(Field("key", "Current management key (hex)"))
        pin = Field("pin", "PIV PIN")
        if pin_is_default:
            pin.value = ykcore.PIV_DEFAULT_PIN
            pin.note = "The default PIN is filled in."
        fields.append(pin)

        def validate(v: dict[str, str]) -> str:
            key = v.get("key")
            if key is not None:
                try:
                    if len(bytes.fromhex(key)) not in (16, 24, 32):
                        return "The management key must be 32, 48 or 64 hex digits."
                except ValueError:
                    return "The management key must be hex digits."
            # Checked here so a typo does not use up one of the PIN tries.
            return ykcore.validate_piv_code(v["pin"], "PIN")

        form = SecretForm(
            title="Protect PIV management key",
            target=self.target_text(),
            detail=detail,
            fields=fields,
            submit_label="Protect key",
            validate=validate,
        )

        def done(vals: dict[str, str] | None) -> None:
            if vals:
                action = ykcore.piv_protect_mgmt_action(
                    vals["pin"], already_protected=False,
                    current_key=None if is_default_key else vals["key"].lower(),
                    algorithm=tree.get("Management key algorithm"))
                self.run_write(action, "piv", "PIV management key is now protected by the PIN.")

        self.push_screen(SecretFormDialog(form), done)

    def form_oath_password(self) -> None:
        st = self.state
        tree = self._tree("oath")
        assert st and tree is not None
        protected = tree.get("Password protection").lower() == "enabled"
        remembered = tree.has_note("remembered")
        need_current = protected and not remembered
        detail = (
            "With a password set, OATH codes stay hidden until the password is entered "
            "(here, in ykman, and in Yubico Authenticator). If the password is lost, the "
            "only way back is an OATH reset, which erases every account."
        )
        fields = []
        if need_current:
            fields.append(Field("current", "Current password", value=st.oath_password or ""))
        fields.append(Field("new", "New password", confirm=True))
        form = SecretForm(
            title="Change OATH password" if protected else "Set OATH password",
            target=self.target_text(),
            detail=detail,
            fields=fields,
            submit_label="Save password",
            validate=lambda v: ykcore.validate_oath_password(v["new"]),
        )

        def done(vals: dict[str, str] | None) -> None:
            if not vals:
                return
            new = vals["new"]
            current = vals["current"] if need_current else None

            def rebuild(dev) -> ykcore.Action | str:
                # Re-read the key: if the password was removed elsewhere, ykman does
                # not ask for the current one and would store it as the new password.
                r = self.yk.run("oath", "info", serial=dev.serial)
                if not r.ok:
                    return f"Could not read OATH: {r.message()}"
                t = ykcore.parse_tree(r.out)
                needs = (t.get("Password protection").lower() == "enabled"
                         and not t.has_note("remembered"))
                if needs and current is None:
                    return ("OATH has a password now (set elsewhere?), so nothing was "
                            "changed. Reload with r and try again.")
                return ykcore.oath_password_action(new, current if needs else None)

            self.run_write(ykcore.oath_password_action(new, current), "oath",
                           "OATH password saved.", oath_password=new, rebuild=rebuild)

        self.push_screen(SecretFormDialog(form), done)

    # ---- PIV keys and certificates ---------------------------------------------------------
    def piv_slot_map(self) -> dict[str, ykcore.PivSlot]:
        tree = self._tree("piv")
        if tree is None:
            return {}
        return {ykcore.piv_slot_id(s.slot): s for s in ykcore.piv_slots(tree)}

    def ask_piv_auth(self, need_pin: bool, title: str, submit: str, then,
                     need_key: bool = True) -> None:
        """Ask for what ykman will prompt for (management key and/or PIN), then call
        then(PivAuth). Skips the dialog when nothing secret is needed. need_key False:
        the command only asks for the PIN (a certificate request)."""
        tree = self._tree("piv")
        if tree is None or not self.still_on_key():
            return
        protected = tree.has_note("protected by PIN") or tree.has_note("derived from PIN")
        default_key = tree.has_note("default Management key")
        fw = ykcore.parse_version(self.state.device.firmware) or (0, 0, 0)
        fields = []
        if need_key and not protected and not default_key:
            key = Field("key", "Management key (hex)")
            if fw < (5, 3, 0):
                # This firmware cannot say whether the default key is still set. A
                # wrong management key costs no tries, so offering the default is safe.
                key.value = ykcore.PIV_DEFAULT_MGMT_KEY
                key.note = ("This firmware cannot report whether the default management "
                            "key is still set, so the default is filled in. Replace it if "
                            "you changed it.")
            fields.append(key)
        if (protected and need_key) or need_pin:
            pin = Field("pin", "PIV PIN")
            if tree.has_note("default PIN"):
                pin.value = ykcore.PIV_DEFAULT_PIN
                pin.note = "The default PIN is filled in."
            fields.append(pin)
        if not fields:
            then(ykcore.PivAuth(protected=False))
            return
        left, total = ykcore.parse_tries(tree.get("PIN tries remaining"))
        detail = ("The management key is stored on the key behind the PIN, so only the "
                  "PIN is needed." if protected and need_key else
                  "Signing the request uses the key, which needs the PIN." if not need_key else
                  "Changing PIV slots needs the management key." if fields[0].id == "key"
                  else "Signing the certificate uses the key, which needs the PIN.")
        if any(f.id == "pin" for f in fields) and left is not None:
            detail += (f"\n[$text-warning]{left}{'/' + str(total) if total else ''} PIN "
                       "tries left.[/]")

        def validate(v: dict[str, str]) -> str:
            if "key" in v:
                try:
                    if len(bytes.fromhex(v["key"])) not in (16, 24, 32):
                        return "The management key must be 32, 48 or 64 hex digits."
                except ValueError:
                    return "The management key must be hex digits."
            return ykcore.validate_piv_code(v["pin"], "PIN") if "pin" in v else ""

        def done(vals: dict[str, str] | None) -> None:
            if vals:
                then(ykcore.PivAuth(protected=protected,
                                    mgmt_key=vals.get("key", "").lower(),
                                    pin=vals.get("pin", "")))

        self.push_screen(SecretFormDialog(SecretForm(
            title=title, target=self.target_text(), detail=detail, fields=fields,
            submit_label=submit, validate=validate)), done)

    def form_piv_key(self, mode: str) -> None:
        st = self.state
        slots = self.piv_slot_map()
        sel = self.selected_piv_slot()
        if mode == "cert" and sel is None:
            return
        fw = ykcore.parse_version(st.device.firmware) or (0, 0, 0)
        if mode == "generate":
            # Start on a free slot; replacing a key should be a deliberate choice.
            slot = next((s for s in ykcore.PIV_SLOTS if s not in slots), "9A")
        else:
            slot = ykcore.piv_slot_id(sel.slot)
        subject = sel.subject if (mode == "cert" and sel and sel.subject) else ""

        def go(req: ykcore.PivKeyRequest) -> None:
            label = ("Generate key" if req.new_key else "Create certificate")
            # A request for the key already in the slot only signs, which needs the PIN.
            need_key = req.new_key or req.cert != "csr"
            self.ask_piv_auth(req.cert != "none", "PIV credentials", label,
                              lambda auth: self.run_piv_key(req, auth), need_key=need_key)

        def done(req: ykcore.PivKeyRequest | None) -> None:
            if req is None:
                return
            held = slots.get(req.slot)
            has_key = held is not None and held.key_type not in ("", "EMPTY")
            if req.new_key and held is not None and (has_key or held.subject):
                lost = []
                if has_key:
                    lost.append(f"the {escape(held.key_type)} private key")
                if held.subject:
                    lost.append(f"the certificate for [b]{escape(held.subject)}[/]")
                body = (f"Slot {req.slot} holds {' and '.join(lost)}. Generating a new key "
                        "erases the old key for good: logins, signatures and anything "
                        "encrypted to it stop working with this key. This cannot be undone.")
            elif not req.new_key and req.cert == "self" and held is not None and held.subject:
                body = (f"Replaces the certificate for [b]{escape(held.subject)}[/] in slot "
                        f"{req.slot} with a self-signed one. If a CA issued the current "
                        "certificate, keep a copy of it to import again later.")
            elif req.new_key and (fw < (5, 3, 0) or self.yk.older_than(5, 3)):
                # Before firmware 5.3, and with ykman before 5.3, a key only shows up in
                # ykman's list once it has a certificate, so an "empty" slot may still
                # hold a private key.
                what = (f"this firmware ({escape(st.device.firmware)})" if fw < (5, 3, 0)
                        else "this ykman (before 5.3)")
                body = (f"Slot {req.slot} shows no certificate, but {what} cannot report "
                        "whether it holds a private key without one (for example while a "
                        "certificate request is with your CA). If it does, generating "
                        "erases that key for good. This cannot be undone.")
            else:
                go(req)
                return

            def confirmed(ok: bool) -> None:
                if ok:
                    go(req)

            self.push_screen(ConfirmDialog(
                f"Replace slot {req.slot}", self.target_text(), body, "Replace",
                typed=req.slot, danger=True), confirmed)

        piv = self._tree("piv")
        fips = (ykcore.device_family(st.device.name, st.device.firmware) in ("yk5_fips", "fips4")
                or (piv is not None and piv.get("FIPS approved") != ""))
        self.push_screen(PivKeyDialog(self.target_text(), mode, st.device.firmware,
                                      st.device.serial or "", slots, slot, subject,
                                      ykman=self.yk.version(), fips=fips), done)

    def run_piv_key(self, req: ykcore.PivKeyRequest, auth: ykcore.PivAuth) -> None:
        if req.cert == "self":
            success = f"Slot {req.slot} has a new self-signed certificate."
        elif req.cert == "csr":
            success = f"Certificate request saved for slot {req.slot}."
        else:
            success = f"New key generated in slot {req.slot}."
        if req.new_key and req.cert != "none":
            success = f"New key in slot {req.slot}. " + success.split(". ", 1)[-1]
        csr = os.path.abspath(os.path.expanduser(req.csr_path)) if req.cert == "csr" else ""

        def after() -> None:
            if csr:
                self.push_screen(InfoScreen(
                    "Certificate request saved",
                    f"The request for slot {req.slot} is in:\n\n  [b]{escape(csr)}[/]\n\n"
                    "Send it to your certificate authority. When the signed certificate "
                    "comes back, use [b]Import certificate[/] on the PIV tab to store it "
                    "in the same slot."))

        touch = req.touch_policy in ("ALWAYS", "CACHED") or not req.new_key
        self.run_steps(lambda tmp: ykcore.piv_key_steps(
            req, auth, os.path.join(tmp, "public.pem")), "piv", success,
            touch=touch and req.cert != "none", after=after)

    def form_piv_import(self) -> None:
        slots = self.piv_slot_map()
        sel = self.selected_piv_slot()
        slot = ykcore.piv_slot_id(sel.slot) if sel else "9A"

        def go(slot_id: str, path: str) -> None:
            self.ask_piv_auth(True, "PIV credentials", "Import",
                              lambda auth: self.run_steps(
                                  lambda tmp: [ykcore.piv_import_action(slot_id, path, auth)],
                                  "piv", f"Certificate imported into slot {slot_id}.",
                                  touch=True))

        def done(result: tuple[str, str] | None) -> None:
            if not result:
                return
            slot_id, path = result
            held = slots.get(slot_id)
            if held is None or not held.subject:
                go(slot_id, path)
                return

            def confirmed(ok: bool) -> None:
                if ok:
                    go(slot_id, path)

            self.push_screen(ConfirmDialog(
                f"Replace certificate in slot {slot_id}", self.target_text(),
                f"Slot {slot_id} holds the certificate for [b]{escape(held.subject)}[/]. "
                "Importing replaces it. Keep a copy if you may need it again.",
                "Replace", typed=slot_id, danger=True), confirmed)

        self.push_screen(PivImportDialog(self.target_text(), slots, slot), done)

    def form_piv_delete(self, what: str) -> None:
        sel = self.selected_piv_slot()
        if sel is None:
            return
        slot = ykcore.piv_slot_id(sel.slot)
        if what == "cert":
            title = f"Delete certificate in slot {slot}"
            body = (f"Deletes the certificate for [b]{escape(sel.subject)}[/] from slot "
                    f"{slot}. The private key stays, but most smart card tools no longer "
                    "offer it until a certificate is stored again. Keep a copy if a CA "
                    "issued it. This cannot be undone.")
            action_fn = ykcore.piv_delete_cert_action
            success = f"Certificate in slot {slot} deleted."
        else:
            title = f"Delete key in slot {slot}"
            body = (f"Erases the {escape(sel.key_type)} private key in slot {slot} for good. "
                    "Logins and signatures that use it stop working, and anything "
                    "encrypted to it can no longer be decrypted with this key."
                    + (" The certificate in the slot is left in place." if sel.subject else "")
                    + " This cannot be undone.")
            action_fn = ykcore.piv_delete_key_action
            success = f"Key in slot {slot} deleted."

        def confirmed(ok: bool) -> None:
            if ok:
                self.ask_piv_auth(False, "PIV credentials", "Delete",
                                  lambda auth: self.run_steps(
                                      lambda tmp: [action_fn(slot, auth)], "piv", success))

        self.push_screen(ConfirmDialog(title, self.target_text(), body, "Delete",
                                       typed=slot, danger=True), confirmed)

    # ---- OpenPGP touch policies ---------------------------------------------------------------
    def form_pgp_touch(self) -> None:
        tree = self._tree("openpgp")
        assert tree is not None
        policies = ykcore.pgp_touch_policies(tree)
        left, _ = ykcore.parse_tries(tree.get("Admin PIN tries remaining"))
        names = ykcore.PGP_KEYS

        def run(result: dict) -> None:
            changes, pin = result["changes"], result["admin_pin"]
            n = len(changes)
            self.run_steps(lambda tmp: [ykcore.pgp_touch_action(k, p, pin)
                                        for k, p in changes.items()],
                           "openpgp", f"{n} touch {'policy' if n == 1 else 'policies'} set.")

        def done(result: dict | None) -> None:
            if not result:
                return
            fixed = [k for k, p in result["changes"].items() if ykcore.pgp_policy_fixed(p)]
            if not fixed:
                run(result)
                return
            listed = ", ".join(names.get(k, k).lower() for k in fixed)

            def confirmed(ok: bool) -> None:
                if ok:
                    run(result)

            self.push_screen(ConfirmDialog(
                "Fixed touch policy", self.target_text(),
                f"A fixed policy on the {escape(listed)} cannot be changed or turned off "
                "later. Only replacing that key (or an OpenPGP reset, which erases every "
                "OpenPGP key) removes it.", "Set fixed policy", danger=True), confirmed)

        self.push_screen(PgpTouchDialog(self.target_text(), policies, left), done)

    @write_worker
    def run_steps(self, make, tab: str, success: str, touch: bool = False,
                  after=None) -> None:
        """Run several ykman commands in order, stopping at the first failure.

        make(tmpdir) builds the actions; tmpdir is a private folder (mode 0700) for
        files passed between steps, such as a public key, removed afterward.
        """
        st, gen = self.write_state, self.write_gen
        dev = st.device
        failed: tuple[ykcore.Action, str] | None = None
        done_labels: list[str] = []
        with tempfile.TemporaryDirectory(prefix="keydash-") as tmp:
            for action in make(tmp):
                wait = ""
                if touch and action.args[:3] in (["piv", "certificates", "generate"],
                                                 ["piv", "certificates", "request"],
                                                 ["piv", "certificates", "import"]):
                    wait = " (touch the key if it blinks)"
                    self._post(gen, self.notify, "Touch the YubiKey if it starts blinking.",
                               title=action.label, timeout=10)
                self._post(gen, self.set_status, f"[$accent]>[/] {escape(action.label)}..."
                           + wait)
                # Large RSA keys can take minutes to generate on the key.
                slow = action.args[:3] == ["piv", "keys", "generate"] and any(
                    a in action.args for a in ("RSA3072", "RSA4096"))
                limit = 600 if slow else 180
                r = self.yk.run(*action.args, serial=dev.serial, secret=action.lines or None,
                                timeout=limit)
                if not r.ok:
                    msg = r.message()
                    if r.rc == 124:
                        msg += (". The key may still have finished the change; check the "
                                "slot after the reload before trying again")
                    failed = (action, msg)
                    break
                done_labels.append(action.label)
        cmd = SECTION_COMMANDS[tab]
        info = self.yk.run(*cmd, serial=dev.serial)
        tree = ykcore.parse_tree(info.out) if info.ok else None
        self._post(gen, self.apply_section, tab, tree, "" if info.ok else info.message())

        def done() -> None:
            stamp = f"[$foreground-muted]{time.strftime('%H:%M:%S')}[/]"
            if failed is None:
                self.notify(success, title=self.tab_title(tab), timeout=6, markup=False)
                self.set_status(f"[$text-success]{escape(success)}[/] {stamp}")
                if after is not None:
                    after()
            else:
                action, msg = failed
                if done_labels:
                    msg = f"{'; '.join(done_labels)}: done. Then: {msg}"
                self.notify(msg, title=f"{action.label} failed", severity="error",
                            timeout=12, markup=False)
                self.set_status(f"[$text-error]{escape(action.label)} failed[/] {stamp}")
            if self.state is st:
                self.render_overview()
            self.refresh_bindings()

        self._deliver(done)

    # ---- OTP slots -----------------------------------------------------------------------------
    def form_otp_program(self, slot: int) -> None:
        st = self.state
        programmed = st.otp_slots.get(f"Slot {slot}") == "programmed"

        def done(req: ykcore.OtpRequest | None) -> None:
            if req is None:
                return
            if not programmed:
                self.run_otp(ykcore.otp_program_action(req), req)
                return

            def confirmed(ok: bool) -> None:
                if ok:
                    self.run_otp(ykcore.otp_program_action(req), req)

            self.push_screen(ConfirmDialog(
                f"Replace OTP slot {slot}", self.target_text(),
                f"Slot {slot} already holds a credential. Replacing it erases it for good: "
                "anything that relies on it (a static password, challenge-response for a "
                "password manager or disk encryption, Yubico OTP sign-ins) stops working."
                + (f"\n\n{FACTORY_OTP_NOTE}" if slot == 1 else ""),
                "Replace", typed=f"Slot {slot}", danger=True), confirmed)

        self.push_screen(OtpProgramDialog(self.target_text(), slot, programmed), done)

    def form_otp_delete(self, slot: int) -> None:
        def confirmed(ok: bool) -> None:
            if ok:
                self.run_otp(ykcore.otp_delete_action(slot), None, delete_slot=slot)

        self.push_screen(ConfirmDialog(
            f"Delete OTP slot {slot}", self.target_text(),
            f"Erases the credential in slot {slot}. Anything that relies on it (a static "
            "password, challenge-response for a password manager or disk encryption, Yubico "
            "OTP sign-ins) stops working. This cannot be undone."
            + (f"\n\n{FACTORY_OTP_NOTE}" if slot == 1 else ""),
            "Delete", typed=f"Slot {slot}", danger=True), confirmed)

    def form_otp_swap(self) -> None:
        def confirmed(ok: bool) -> None:
            if ok:
                self.run_otp(ykcore.otp_swap_action(), None, swap=True)

        self.push_screen(ConfirmDialog(
            "Swap OTP slots", self.target_text(),
            "Slot 1 (short touch) and slot 2 (long touch) trade places. Nothing is erased.",
            "Swap"), confirmed)

    def ask_access_code(self, retry) -> None:
        """Ask for an OTP access code after a write was refused, then retry with it."""

        def got(vals: dict[str, str] | None) -> None:
            if vals:
                retry(vals["code"])

        self.push_screen(SecretFormDialog(SecretForm(
            title="OTP access code", target=self.target_text(),
            detail="The key refused the change. If this slot is protected with an access "
                   "code, enter it to try again (12 hexadecimal digits).",
            fields=[Field("code", "Access code")], submit_label="Try again",
            validate=lambda v: ykcore.validate_access_code(v["code"]))), got)

    @write_worker
    def run_otp(self, action: ykcore.Action, req: ykcore.OtpRequest | None,
                delete_slot: int = 0, swap: bool = False) -> None:
        st, gen = self.write_state, self.write_gen
        dev = st.device
        self._post(gen, self.set_status, f"[$accent]>[/] {escape(action.label)}...")
        r = self.yk.run(*action.args, serial=dev.serial, secret=action.lines or None,
                        timeout=60)
        info = self.yk.run("otp", "info", serial=dev.serial)
        slots = {k: v for k, v in ykcore.parse_otp(info.out).items()} if info.ok else None
        generated = ykcore.otp_generated_values(r.out) if r.ok else []

        def done() -> None:
            if self.state is st:
                if slots is not None:
                    self.apply_otp(slots)
                self.render_overview()
            self.refresh_bindings()
            stamp = time.strftime("%H:%M:%S")
            if r.ok:
                self.notify(f"{action.label}: done.", title="OTP", timeout=5)
                self.set_status(f"[$text-success]{escape(action.label)}: done[/] "
                                f"[$foreground-muted]{stamp}[/]")
                if generated:
                    self.show_generated(req, generated)
                return
            msg = r.message()
            self.set_status(f"[$text-error]{escape(action.label)} failed[/] "
                            f"[$foreground-muted]{stamp}[/]")
            already_coded = bool(req and req.access_code) or "--access-code" in action.args
            if swap and ykcore.otp_write_hint(msg):
                self.notify("The key refused to swap the slots. ykman cannot send an access "
                            "code with a swap, so a slot protected by one cannot be swapped "
                            "here.", title="Swap failed", severity="error", timeout=12)
                return
            if ykcore.otp_write_hint(msg) and not already_coded and self.state is st:
                def retry(code: str) -> None:
                    if req is not None:
                        req.access_code = code
                        self.run_otp(ykcore.otp_program_action(req), req)
                    elif delete_slot:
                        self.run_otp(ykcore.otp_delete_action(delete_slot, code), None,
                                     delete_slot=delete_slot)

                self.ask_access_code(retry)
                return
            hint = ykcore.otp_write_hint(msg)
            self.notify(msg + (f" {hint}" if hint else ""), title=f"{action.label} failed",
                        severity="error", timeout=12, markup=False)

        self._deliver(done)

    def show_generated(self, req: ykcore.OtpRequest | None, values: list[tuple[str, str]]) -> None:
        rows = "\n".join(f"  [b]{escape(k)}[/]  {escape(v)}" for k, v in values)
        if req and req.kind == "yubiotp":
            advice = ("Upload these at [b]https://upload.yubico.com[/] (or to your own "
                      "validation server). Until then, services that check Yubico OTPs "
                      "will reject this slot's codes.")
        else:
            advice = ("Program the same key into a backup YubiKey if you use this for a "
                      "password manager or disk encryption, or you lose access when this "
                      "key is lost.")
        self.push_screen(InfoScreen(
            "Save these values now",
            f"keydash does not keep them; this is the only time they are shown.\n\n"
            f"{rows}\n\n{advice}"))

    # ---- is it genuine? -----------------------------------------------------------------------
    @staticmethod
    def script_name() -> str:
        """The name keydash was started as (kept by the launcher across its re-run)."""
        return os.environ.get("KEYDASH_NAME") or "keydash"

    def form_genuine(self) -> None:
        body = ("Asks the key to prove it holds an attestation key that Yubico put there at "
                "the factory, and checks its answer against Yubico's root certificates "
                "(the check Yubico's own verify page makes).\n\n"
                "[b]Touch the key when it blinks.[/] It makes a throwaway FIDO2 "
                "credential for the check; nothing is saved on the key. Where FIDO2 "
                "cannot be used, keydash attests a PIV key that was made on the key "
                "instead, then asks for the PIV PIN so that key can sign a challenge.")
        if len(self.devices) > 1:
            body += ("\n\n[$text-warning]Other keys are plugged in. FIDO2 cannot tell keys "
                     "apart, so unplug them first, or keydash checks with PIV only.[/]")

        def confirmed(ok: bool) -> None:
            if ok:
                self.run_genuine(None)

        self.push_screen(ConfirmDialog("Check that this key is genuine", self.target_text(),
                                       body, "Check"), confirmed)

    def ask_genuine_pin(self) -> None:
        form = SecretForm(
            "FIDO2 PIN", self.target_text(),
            "This key asks for its FIDO2 PIN before it makes the throwaway credential. "
            "The PIN goes to the key only.",
            [Field("pin", "FIDO2 PIN")], "Check",
            validate=lambda v: "" if len(v["pin"]) >= 4 else "The PIN has at least 4 characters.")

        def done(vals: dict[str, str] | None) -> None:
            if vals:
                self.run_genuine(vals["pin"])

        self.push_screen(SecretFormDialog(form), done)

    def ask_genuine_piv_pin(self, weak: ykgenuine.Verdict, why_fido: str,
                            pki: ykgenuine.Pki) -> None:
        form = SecretForm(
            "PIV PIN", self.target_text(),
            f"The {weak.method} attestation chains to Yubico. To show the key holds that "
            "attested key, and is not replaying certificates copied from another key, "
            "keydash has it sign a random challenge (a certificate request kept in a "
            "temporary file; nothing is written to the key). That needs the PIV PIN, and "
            "a wrong PIN uses up one of its retries. Touch the key if it blinks.",
            [Field("pin", "PIV PIN")], "Check",
            validate=lambda v: "" if 6 <= len(v["pin"]) <= 8
            else "The PIV PIN has 6 to 8 characters.")

        def done(vals: dict[str, str] | None) -> None:
            if vals:
                self.run_genuine(None, vals["pin"], why_fido)
            else:
                self.show_genuine(weak, why_fido, "", pki)

        self.push_screen(SecretFormDialog(form), done)

    @write_worker
    def run_genuine(self, pin: str | None, piv_pin: str | None = None,
                    skip_fido: str = "") -> None:
        """skip_fido: why FIDO2 was not used, when only the PIV step runs again."""
        try:
            self._run_genuine(pin, piv_pin, skip_fido)
        except Exception as e:  # noqa: BLE001 - never let the check take the app down
            self._deliver(self.set_status, "")
            self._deliver(self.show_genuine, None, f"unexpected error: {e}", "",
                          ykgenuine.Pki())

    def _run_genuine(self, pin: str | None, piv_pin: str | None, skip_fido: str) -> None:
        st, gen = self.write_state, self.write_gen
        pki = ykgenuine.load_pki()
        if pki.error:
            self._deliver(self.show_genuine, None, f"No usable Yubico certificates: {pki.error}."
                          f" Run {self.script_name()} -u.", "", pki)
            return
        fido_ok = st.info is None or st.info.usable(ykcore.APP_FIDO2)
        verdict, why_fido, why_piv = None, "", ""
        if skip_fido:
            why_fido = skip_fido
        elif not fido_ok:
            why_fido = "FIDO2 is turned off over USB on this key"
        elif len(self.devices) > 1:
            why_fido = "other keys are plugged in, and FIDO2 cannot tell keys apart"
        else:
            self._post(gen, self.set_status, "[$accent]>[/] Touch the key when it blinks...")
            try:
                with self.yk.lock:  # keep ykman off the key while it waits for the touch
                    verdict = ykgenuine.fido_check(
                        pki, pin, firmware=ykcore.parse_version(st.device.firmware),
                        event=self.yk.cancel)
            except ykgenuine.NeedPin:
                self._deliver(self.set_status, "")
                self._deliver(self.ask_genuine_pin)
                return
            except ykgenuine.CannotCheck as e:
                why_fido = str(e)
        if verdict is None:
            self._post(gen, self.set_status,
                       "[$accent]>[/] Signing a challenge with the PIV key; touch the key "
                       "if it blinks..." if piv_pin else "[$accent]>[/] Attesting a PIV key...")
            piv = st.sections["piv"].tree
            slots = [ykcore.piv_slot_id(s.slot).lower() for s in ykcore.piv_slots(piv)
                     if s.key_type not in ("", "EMPTY")] if piv is not None else []
            try:
                verdict = ykgenuine.piv_check(
                    lambda *a, secret=None: self.yk.run(*a, serial=st.device.serial,
                                                        secret=secret, timeout=60),
                    slots, pki, piv_pin)
            except ykgenuine.NeedPivPin as e:
                self._deliver(self.set_status, "")
                self._deliver(self.ask_genuine_piv_pin, e.verdict, why_fido, pki)
                return
            except ykgenuine.CannotCheck as e:
                why_piv = str(e)
        self._deliver(self.set_status, "")
        self._deliver(self.show_genuine, verdict, why_fido, why_piv, pki)

    def show_genuine(self, verdict: ykgenuine.Verdict | None, why_fido: str, why_piv: str,
                     pki: ykgenuine.Pki) -> None:
        source = (f"Checked against Yubico's certificates ({pki.origin} copy, "
                  f"{len(pki.roots)} roots, {len(pki.intermediates)} intermediates).")
        if verdict is not None and verdict.genuine:
            chain = "\n".join(("  " if i == 0 else "  <- ") + escape(n)
                              for i, n in enumerate(verdict.chain))
            if verdict.fresh and verdict.method == "FIDO2":
                title = "Genuine YubiKey"
                body = (f"[$text-success][b]Genuine YubiKey.[/b][/] It signed a fresh "
                        f"{escape(verdict.method)} attestation with a key Yubico "
                        f"certified:\n\n{chain}")
            elif verdict.fresh:
                title = "Genuine YubiKey"
                body = (f"[$text-success][b]Genuine YubiKey.[/b][/] Its {escape(verdict.method)}"
                        " key signed a random challenge, and Yubico's attestation certifies "
                        f"that key:\n\n{chain}")
            else:
                title = "Yubico certificates check out"
                body = (f"[$text-warning][b]Yubico certificates check out.[/b][/] Its "
                        f"{escape(verdict.method)} attestation chains to Yubico:\n\n{chain}")
            if verdict.detail:
                body += f"\n\n{escape(verdict.detail)}"
            if why_fido:
                body += f"\n\nFIDO2 was not used: {escape(why_fido)}."
            self.push_screen(InfoScreen(title, f"{body}\n\n{source}"))
            return
        if verdict is not None:
            body = (f"[$text-error][b]Not verified as genuine.[/b][/] The {escape(verdict.method)} "
                    f"attestation failed: {escape(verdict.detail)}.\n\n"
                    "This can mean a counterfeit key. It can also mean Yubico has a newer "
                    f"certificate than keydash has: run {self.script_name()} -u and check "
                    "again, or check at yubico.com/genuine.")
            self.push_screen(InfoScreen("Not verified", f"{body}\n\n{source}"))
            return
        reasons = [r for r in (why_fido and f"FIDO2: {escape(why_fido)}.",
                               why_piv and f"PIV: {escape(why_piv)}.") if r]
        body = ("[$text-warning][b]Could not check this key.[/b][/] Neither way could run:"
                "\n\n" + "\n".join(reasons))
        self.push_screen(InfoScreen("Could not check", body))

    # ---- resets ------------------------------------------------------------------------------
    def form_reset(self, tab: str) -> None:
        st = self.state
        info = ykcore.RESETS[tab]
        body = (f"Erases {escape(info.erases)}\n\n{escape(info.afterward)}\n\n"
                "[b]This cannot be undone.[/]")
        if tab == "fido":
            body += ("\n\nAfter you confirm: [b]unplug this key, plug it back in, then "
                     "touch it[/] when it blinks (some keys need the touch held for 5 "
                     "seconds). ykman waits about a minute for that."
                     "\n\n[$text-warning]Plug back in only this key (serial "
                     f"{escape(st.device.serial)}). "
                     + ("ykman 5.8 and later refuses a different key."
                        if not self.yk.older_than(5, 8) else
                        "This ykman (before 5.8) resets whichever single key is plugged in "
                        "next, so a different key plugged in now would be the one erased.")
                     + "[/]")

        def confirmed(ok: bool) -> None:
            if ok:
                self.run_reset(tab)

        self.push_screen(ConfirmDialog(info.title, self.target_text(), body,
                                       info.title, typed=st.device.serial, danger=True),
                         confirmed)

    @write_worker
    def run_reset(self, tab: str) -> None:
        st, gen = self.write_state, self.write_gen
        dev = st.device
        action = ykcore.reset_action(tab)
        fido = tab == "fido"
        if fido:
            # The key is unplugged on purpose: keep the hotplug watcher out of it.
            self._post(gen, setattr, self, "expect_reboot_until", time.time() + 150)
            self._post(gen, self.notify, "Unplug the key, plug it back in, then touch it "
                       "when it blinks (some keys need the touch held for 5 seconds).",
                       title="Reset FIDO2", timeout=60)
            self._post(gen, self.set_status, "[$accent]>[/] Waiting for re-plug and touch...")
        else:
            self._post(gen, self.set_status, f"[$accent]>[/] {escape(action.label)}...")
        r = self.yk.run(*action.args, serial=dev.serial, secret=action.lines or None,
                        timeout=120 if fido else 60)
        back = True
        if fido:
            back = False
            for _ in range(10):  # let the key settle after the re-plug
                if self.yk.run("info", serial=dev.serial, timeout=10).ok:
                    back = True
                    break
                time.sleep(1.0)

        def done() -> None:
            self.expect_reboot_until = 0.0
            self.usb_sig = ykcore.usb_signature()
            if r.ok:
                if tab == "oath":
                    st.oath_password = None
                if tab == "fido":
                    st.passkeys = None
                self.notify(f"{ykcore.RESETS[tab].title}: done.", title="Reset", timeout=6)
                if not back:
                    self.notify(f"ykman reset the key that was plugged back in, but key "
                                f"{dev.serial} is not connected now. If a different key was "
                                "plugged in, that key's passkeys and FIDO2 PIN were erased.",
                                title="Check which key was reset", severity="error",
                                timeout=30, markup=False)
            else:
                self.notify(r.message(), title=f"{action.label} failed", severity="error",
                            timeout=12, markup=False)
            self.scan_devices()
            self.reload()

        self._deliver(done)

    # ---- applications on/off -----------------------------------------------------------------
    def form_config_apps(self) -> None:
        st = self.state
        if not st or st.info is None:
            return

        def done(result: dict | None) -> None:
            if not result:
                return
            plan = ykcore.plan_app_changes(st.info, result["wanted"])
            if not plan.empty and not plan.error:
                self.run_config(plan, result["lock"])

        self.push_screen(AppsDialog(self.target_text(), st.info), done)

    @write_worker
    def run_config(self, plan: ykcore.AppPlan, lock: str | None) -> None:
        st, gen = self.write_state, self.write_gen
        dev = st.device
        if plan.reboot:
            # Keep the hotplug watcher from treating the restart as an unplug.
            self._post(gen, setattr, self, "expect_reboot_until", time.time() + 30)
        self._post(gen, self.set_status, "[$accent]>[/] Changing applications...")
        failure = ""
        usb_changed = False
        applied: list[str] = []
        for transport in ("NFC", "USB"):  # USB last: it may restart the key
            if not (plan.enable[transport] or plan.disable[transport]):
                continue
            action = ykcore.config_apps_action(transport, plan.enable[transport],
                                               plan.disable[transport], lock)
            r = self.yk.run(*action.args, serial=dev.serial, secret=action.lines or None,
                            timeout=60)
            if not r.ok:
                failure = f"{transport}: {r.message()}"
                break
            usb_changed = usb_changed or transport == "USB"
            applied.append(transport)
        if usb_changed and plan.reboot:
            self._post(gen, self.set_status, "[$accent]>[/] Waiting for the key to restart...")
            time.sleep(2.0)
            for _ in range(20):
                if self.yk.run("info", serial=dev.serial, timeout=10).ok:
                    break
                time.sleep(1.0)

        def done() -> None:
            self.expect_reboot_until = 0.0
            self.usb_sig = ykcore.usb_signature()
            if failure and applied:
                self.notify(f"The {' and '.join(applied)} changes were applied. Then "
                            f"{failure}", title="Applications partly changed",
                            severity="error", timeout=12, markup=False)
            elif failure:
                self.notify(failure, title="Applications not changed", severity="error",
                            timeout=10, markup=False)
            else:
                self.notify(f"{len(plan.changes)} change(s) applied.", title="Applications",
                            timeout=5)
            self.scan_devices()
            self.reload()

        self._deliver(done)

    # ---- OATH accounts ---------------------------------------------------------------------
    def oath_password_line(self) -> str | None:
        """The OATH password to send, only when ykman will prompt for it.

        ykman prompts when OATH is protected and it has no remembered key; sending a
        line it does not ask for would be read by the next prompt instead.
        """
        st = self.state
        tree = self._tree("oath")
        if not st or tree is None:
            return None
        protected = tree.get("Password protection").lower() == "enabled"
        return st.oath_password if protected and not tree.has_note("remembered") else None

    def form_oath_add(self) -> None:
        st = self.state
        fw = ykcore.parse_version(st.device.firmware)

        def done(acct: ykcore.NewOathAccount | None) -> None:
            if acct is None or not self.still_on_key():
                return
            now = self.state
            if not now.oath_listed:  # reloaded while the dialog was open
                self.notify("The account list is still loading. Try again in a moment.",
                            title="Not added", severity="warning", timeout=8)
                return
            taken = {a.cred_id for a in now.oath_accounts}
            action = ykcore.oath_add_action(acct, self.oath_password_line())
            if acct.cred_id not in taken:
                self.run_write(action, "oath", f"Added {acct.cred_id}.", select=acct.cred_id)
                return

            def confirmed(ok: bool) -> None:
                if ok:
                    self.run_write(action, "oath", f"Replaced {acct.cred_id}.",
                                   select=acct.cred_id)

            self.push_screen(ConfirmDialog(
                "Replace OATH account", self.target_text(),
                f"An account called [b]{escape(acct.cred_id)}[/] is already on this key. "
                "Replacing it throws away its current secret, so codes from the old setup "
                "stop working here.",
                "Replace account", typed=acct.cred_id, danger=True), confirmed)

        self.push_screen(AddAccountDialog(self.target_text(), fw), done)

    def form_oath_rename(self) -> None:
        st = self.state
        acct = self.selected_account()
        if acct is None:
            return
        taken = {a.cred_id for a in st.oath_accounts} - {acct.cred_id}

        def done(result: tuple[str, str] | None) -> None:
            if result:
                issuer, name = result
                new_id = ykcore.format_cred_id(issuer, name, acct.oath_type, acct.period)
                self.run_write(ykcore.oath_rename_action(acct.raw_id, issuer, name,
                                                         self.oath_password_line()),
                               "oath", f"Renamed to {new_id}.", select=new_id,
                               oath_target=acct.raw_id)

        self.push_screen(RenameDialog(self.target_text(), acct, taken), done)

    def form_oath_delete(self) -> None:
        acct = self.selected_account()
        if acct is None:
            return

        def confirmed(ok: bool) -> None:
            if ok:
                self.run_write(ykcore.oath_delete_action(acct.raw_id,
                                                         self.oath_password_line()),
                               "oath", f"Deleted {acct.cred_id}.", oath_target=acct.raw_id)

        self.push_screen(ConfirmDialog(
            "Delete OATH account", self.target_text(),
            f"Deletes [b]{escape(acct.cred_id)}[/] from this key. Its codes cannot be made "
            "here again, so make sure you can still sign in to that site (another "
            "authenticator, or recovery codes) before you delete it. This cannot be undone.",
            "Delete account", typed=acct.cred_id, danger=True), confirmed)

    # ---- running ------------------------------------------------------------------------
    def oath_target_problem(self, dev, cred_id: str, password_lines: list[str]) -> str:
        """Why the account cannot be renamed or deleted safely, or ''.

        ykman looks the name up as a search: when there is no exact match it takes
        any one account whose name contains it, and with none it does nothing but
        still succeeds. So the exact name must be on the key right now.
        """
        r = self.yk.run("oath", "accounts", "list", "-H", "-o", "-P", serial=dev.serial,
                        secret=password_lines or None)
        if not r.ok:
            return f"Could not check the account list: {r.message()}"
        found = [a for a in ykcore.parse_oath_list(r.raw_out) if a.raw_id == cred_id]
        if len(found) > 1 or any(a.ambiguous for a in found):
            return (f"Another account has the same name as {ykcore.clean_text(cred_id)}, "
                    "so ykman could change the wrong one. Nothing was changed.")
        if not found:
            return (f"{ykcore.clean_text(cred_id)} is no longer on the key (changed "
                    "elsewhere?), so nothing was changed. Reload with r.")
        return ""

    @write_worker
    def run_write(self, action: ykcore.Action, tab: str, success: str,
                  oath_password: str | None = None, select: str | None = None,
                  on_success=None, oath_target: str | None = None, rebuild=None) -> None:
        """rebuild(dev): re-reads the key right before the write and returns the
        action to send, or why nothing may be sent."""
        st, gen = self.write_state, self.write_gen
        dev = st.device
        self._post(gen, self.set_status, f"[$accent]>[/] {escape(action.label)}...")
        problem = ""
        if rebuild is not None:
            built = rebuild(dev)
            if isinstance(built, str):
                problem = built
            else:
                action = built
        if not problem and oath_target is not None:
            problem = self.oath_target_problem(dev, oath_target, action.lines)
        if problem:
            r = ykcore.RunResult(action.args, 1, "", f"Error: {problem}", 0.0)
        else:
            r = self.yk.run(*action.args, serial=dev.serial, secret=action.lines, timeout=60)
            if r.ok and oath_target is not None and "No matches" in r.out:
                r = ykcore.RunResult(action.args, 1, r.out, "Error: "
                                     f"{ykcore.clean_text(oath_target)} was not "
                                     "found on the key, so nothing was changed.", r.secs)
        if r.ok and oath_password is not None:
            self._deliver(setattr, st, "oath_password", oath_password)
        if r.ok and on_success is not None:
            self._deliver(on_success)
        if r.ok and select is not None:
            # Applied by render_oath once the re-read account list contains it.
            self._deliver(setattr, self, "oath_pending_select", select)
        # Re-read the application either way: a failure can still change retry counters.
        cmd = SECTION_COMMANDS[tab]
        info = self.yk.run(*cmd, serial=dev.serial)
        tree = ykcore.parse_tree(info.out) if info.ok else None
        self._post(gen, self.apply_section, tab, tree, "" if info.ok else info.message())
        if tab == "oath" and tree is not None:
            self.load_oath_accounts(dev, gen, tree)

        def done() -> None:
            stamp = f"[$foreground-muted]{time.strftime('%H:%M:%S')}[/]"
            if r.ok:
                self.notify(success, title=action.label, timeout=5, markup=False)
                self.set_status(f"[$text-success]{escape(action.label)}: done[/] {stamp}")
            else:
                msg = r.message()
                self.notify(msg, title=f"{action.label} failed", severity="error", timeout=10,
                            markup=False)
                self.set_status(f"[$text-error]{escape(action.label)} failed[/] {stamp}")
            if self.state is st:
                self.render_overview()
            self.refresh_bindings()

        self._deliver(done)
