# SPDX-License-Identifier: GPL-3.0-or-later
"""Dialogs for keydash's write actions: secret forms, confirmations, action menu.

Every dialog that leads to a change names the key it will change, so with several
keys plugged in it is always clear which one is affected.
"""

import os
from collections.abc import Callable
from dataclasses import dataclass, field

from rich.text import Text
from textual import on
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import (
    Button,
    Checkbox,
    DataTable,
    Input,
    OptionList,
    Select,
    Static,
)
from textual.widgets.option_list import Option

import ykcore
from ykcore import escape_markup as escape

DIALOG_CSS = """
    #dialog-target {
        background: $accent 15%;
        color: $text;
        padding: 0 1;
        margin-bottom: 1;
    }
    .field-label { color: $text-muted; margin-top: 1; }
    .field-note { color: $text-warning; }
    #form-error { color: $text-error; height: auto; margin-top: 1; }
    #confirm-typed-label { margin-top: 1; }
    #menu { height: auto; max-height: 24; margin-top: 1; }
"""


def target_line(target: str) -> str:
    return f"[b]Key:[/] {target}"


def lower_first(text: str) -> str:
    """'New PIN' -> 'new PIN' (keeps acronyms intact)."""
    return text[:1].lower() + text[1:]


@dataclass
class Field:
    """One masked input in a SecretForm."""

    id: str
    label: str
    value: str = ""
    note: str = ""
    confirm: bool = False  # add a "repeat" input that must match


@dataclass
class SecretForm:
    title: str
    target: str  # plain text naming the key, e.g. "YubiKey 5 NFC, serial 12345678"
    detail: str  # Textual markup
    fields: list[Field]
    submit_label: str = "Save"
    # Gets {field id: value}; returns an error message, or "" when the values are fine.
    validate: Callable[[dict[str, str]], str] = field(default=lambda values: "")


class SecretFormDialog(ModalScreen[dict[str, str] | None]):
    """Masked inputs for PINs and passwords. Returns {field id: value} or None."""

    DEFAULT_CSS = "SecretFormDialog { align: center middle; }" + DIALOG_CSS
    BINDINGS = [Binding("escape", "cancel", "Cancel")]

    def __init__(self, form: SecretForm) -> None:
        super().__init__()
        self.form = form

    def compose(self) -> ComposeResult:
        f = self.form
        with Vertical(id="dialog", classes="form"):
            yield Static(f"[b]{escape(f.title)}[/]", id="dialog-title")
            yield Static(target_line(escape(f.target)), id="dialog-target")
            yield Static(f.detail, id="dialog-detail")
            for fld in f.fields:
                yield Static(escape(fld.label), classes="field-label")
                yield Input(fld.value, password=True, id=f"f-{fld.id}")
                if fld.note:
                    yield Static(fld.note, classes="field-note")
                if fld.confirm:
                    yield Static(f"Repeat {escape(lower_first(fld.label))}",
                                 classes="field-label")
                    yield Input(password=True, id=f"f-{fld.id}-repeat")
            yield Static("", id="form-error")
            with Horizontal(id="dialog-buttons"):
                yield Button("Cancel", id="cancel")
                yield Button(f.submit_label, id="ok", variant="primary")

    def on_mount(self) -> None:
        inputs = list(self.query(Input))
        empty = [i for i in inputs if not i.value]
        (empty[0] if empty else inputs[0]).focus()

    def values(self) -> dict[str, str]:
        return {fld.id: self.query_one(f"#f-{fld.id}", Input).value for fld in self.form.fields}

    def error(self) -> str:
        vals = self.values()
        for fld in self.form.fields:
            if not vals[fld.id]:
                return f"{fld.label} is empty."
            if fld.confirm and self.query_one(f"#f-{fld.id}-repeat", Input).value != vals[fld.id]:
                return f"The two {lower_first(fld.label)} entries do not match."
        return self.form.validate(vals)

    @on(Input.Submitted)
    def next_or_submit(self, event: Input.Submitted) -> None:
        inputs = list(self.query(Input))
        idx = inputs.index(event.input)
        if idx + 1 < len(inputs):
            inputs[idx + 1].focus()
        else:
            self.submit()

    @on(Button.Pressed, "#ok")
    def submit(self) -> None:
        problem = self.error()
        if problem:
            self.query_one("#form-error", Static).update(escape(problem))
            return
        self.dismiss(self.values())

    @on(Button.Pressed, "#cancel")
    def action_cancel(self) -> None:
        self.dismiss(None)


class ConfirmDialog(ModalScreen[bool]):
    """Yes/no confirmation. With `typed`, the user must type that text to confirm."""

    DEFAULT_CSS = "ConfirmDialog { align: center middle; }" + DIALOG_CSS
    BINDINGS = [Binding("escape", "cancel", "Cancel")]

    def __init__(self, title: str, target: str, body: str, confirm_label: str,
                 typed: str | None = None, danger: bool = False) -> None:
        super().__init__()
        self.title_text = title
        self.target = target
        self.body = body
        self.confirm_label = confirm_label
        self.typed = typed
        self.danger = danger

    def compose(self) -> ComposeResult:
        with Vertical(id="dialog", classes="-danger" if self.danger else ""):
            yield Static(f"[b]{escape(self.title_text)}[/]", id="dialog-title")
            yield Static(target_line(escape(self.target)), id="dialog-target")
            yield Static(self.body, id="dialog-detail")
            if self.typed is not None:
                yield Static(f"Type [b]{escape(self.typed)}[/] to confirm:",
                             id="confirm-typed-label")
                yield Input(id="confirm-typed")
            with Horizontal(id="dialog-buttons"):
                yield Button("Cancel", id="cancel")
                yield Button(self.confirm_label, id="ok",
                             variant="error" if self.danger else "primary",
                             disabled=self.typed is not None)

    def on_mount(self) -> None:
        if self.typed is not None:
            self.query_one("#confirm-typed", Input).focus()
        else:
            self.query_one("#cancel", Button).focus()

    def matches(self) -> bool:
        if self.typed is None:
            return True
        return self.query_one("#confirm-typed", Input).value.strip() == self.typed.strip()

    @on(Input.Changed, "#confirm-typed")
    def typed_changed(self) -> None:
        self.query_one("#ok", Button).disabled = not self.matches()

    @on(Input.Submitted, "#confirm-typed")
    @on(Button.Pressed, "#ok")
    def confirm(self) -> None:
        if self.matches():
            self.dismiss(True)

    @on(Button.Pressed, "#cancel")
    def action_cancel(self) -> None:
        self.dismiss(False)


@dataclass
class MenuItem:
    id: str
    label: str
    enabled: bool = True
    note: str = ""  # why it is disabled, or a short hint
    recommended: bool = False


class ActionMenu(ModalScreen[str | None]):
    """Pick one action. Disabled items show why they cannot run."""

    DEFAULT_CSS = "ActionMenu { align: center middle; }" + DIALOG_CSS
    BINDINGS = [Binding("escape", "cancel", "Cancel")]

    def __init__(self, title: str, target: str, items: list[MenuItem]) -> None:
        super().__init__()
        self.title_text = title
        self.target = target
        self.items = items

    def compose(self) -> ComposeResult:
        options = []
        for it in self.items:
            text = f"[b]{escape(it.label)}[/]"
            if it.recommended and it.enabled:
                text += "  [$text-warning](recommended)[/]"
            if it.note:
                text += f"\n  [$text-muted]{escape(it.note)}[/]"
            options.append(Option(text, id=it.id, disabled=not it.enabled))
        with Vertical(id="dialog", classes="wide"):
            yield Static(f"[b]{escape(self.title_text)}[/]", id="dialog-title")
            yield Static(target_line(escape(self.target)), id="dialog-target")
            if options:
                yield OptionList(*options, id="menu")
            else:
                yield Static("[$text-muted]No actions here yet.[/]")
            with Horizontal(id="dialog-buttons"):
                yield Button("Close", id="cancel")

    def on_mount(self) -> None:
        menus = self.query(OptionList)
        if menus:
            menus.first().focus()

    @on(OptionList.OptionSelected, "#menu")
    def chosen(self, event: OptionList.OptionSelected) -> None:
        self.dismiss(event.option.id)

    @on(Button.Pressed, "#cancel")
    def action_cancel(self) -> None:
        self.dismiss(None)


ADD_CSS = """
    AddAccountDialog, RenameDialog { align: center middle; }
    #add-scroll { height: auto; max-height: 60vh; }
    #add-scroll > Vertical, .pair, .opts { height: auto; }
    .pair { height: auto; }
    .pair > Vertical { width: 1fr; height: auto; margin-right: 1; }
    .opts { height: auto; margin-top: 1; }
    .opts > Vertical { width: 1fr; height: auto; margin-right: 1; }
    #uri-status { height: auto; }
    #uri-status.-ok { color: $text-success; }
    #uri-status.-bad { color: $text-error; }
    #touch { margin-top: 1; }
"""


def _labeled(label: str, widget) -> Vertical:
    return Vertical(Static(escape(label), classes="field-label"), widget)


class AddAccountDialog(ModalScreen["ykcore.NewOathAccount | None"]):
    """New OATH account: paste an otpauth:// URI to fill the fields, or type them."""

    DEFAULT_CSS = DIALOG_CSS + ADD_CSS
    BINDINGS = [Binding("escape", "cancel", "Cancel")]

    def __init__(self, target: str, firmware: tuple[int, ...] | None) -> None:
        super().__init__()
        self.target = target
        self.firmware = firmware or (0, 0, 0)

    def compose(self) -> ComposeResult:
        with Vertical(id="dialog", classes="form-wide"):
            yield Static("[b]Add OATH account[/]", id="dialog-title")
            yield Static(target_line(escape(self.target)), id="dialog-target")
            yield Static("Paste the otpauth:// link from the site (often behind \"can't scan "
                         "the QR code?\") to fill everything in, or type the details.",
                         id="dialog-detail")
            with VerticalScroll(id="add-scroll"):
                yield _labeled("otpauth:// link (optional)",
                               Input(password=True, id="uri", placeholder="otpauth://totp/...",
                                     compact=True))
                yield Static("", id="uri-status")
                with Horizontal(classes="pair"):
                    yield _labeled("Issuer (site or company)",
                                   Input(id="issuer", placeholder="e.g. GitHub", compact=True))
                    yield _labeled("Account name",
                                   Input(id="name", placeholder="e.g. you@example.com",
                                         compact=True))
                yield _labeled("Secret key (base32)",
                               Input(password=True, id="secret", compact=True,
                                     placeholder="the key shown under the QR code"))
                with Horizontal(classes="opts"):
                    yield _labeled("Type", Select([("TOTP (time)", "TOTP"),
                                                   ("HOTP (counter)", "HOTP")],
                                                  value="TOTP", allow_blank=False, id="type",
                                                  compact=True))
                    yield _labeled("Digits", Select([(str(d), d) for d in ykcore.OATH_DIGITS],
                                                    value=6, allow_blank=False, id="digits",
                                                    compact=True))
                    yield _labeled("Algorithm", Select([(a, a) for a in ykcore.OATH_ALGORITHMS],
                                                       value="SHA1", allow_blank=False,
                                                       id="algorithm", compact=True))
                    yield _labeled("Period (seconds)", Input("30", id="period", compact=True,
                                                             restrict=r"[0-9]*"))
                    yield _labeled("Counter", Input("0", id="counter", restrict=r"[0-9]*",
                                                      compact=True))
                yield Checkbox("Require touch to show a code", id="touch", compact=True)
            yield Static("", id="form-error")
            with Horizontal(id="dialog-buttons"):
                yield Button("Cancel", id="cancel")
                yield Button("Add account", id="ok", variant="primary")

    def on_mount(self) -> None:
        self.show_type_fields()
        self.query_one("#uri", Input).focus()

    def show_type_fields(self) -> None:
        totp = self.query_one("#type", Select).value == "TOTP"
        self.query_one("#period").parent.display = totp
        self.query_one("#counter").parent.display = not totp

    @on(Select.Changed, "#type")
    def type_changed(self) -> None:
        self.show_type_fields()

    @on(Input.Changed, "#uri")
    def uri_changed(self, event: Input.Changed) -> None:
        status = self.query_one("#uri-status", Static)
        status.set_class(False, "-ok")
        status.set_class(False, "-bad")
        if not event.value.strip():
            status.update("")
            return
        try:
            acct = ykcore.parse_otpauth(event.value)
        except ValueError as e:
            status.update(escape(str(e)))
            status.set_class(True, "-bad")
            return
        self.query_one("#issuer", Input).value = acct.issuer
        self.query_one("#name", Input).value = acct.name
        self.query_one("#secret", Input).value = acct.secret
        self.query_one("#type", Select).value = acct.oath_type
        self.query_one("#digits", Select).value = acct.digits
        self.query_one("#algorithm", Select).value = acct.algorithm
        self.query_one("#period", Input).value = str(acct.period)
        self.query_one("#counter", Input).value = str(acct.counter)
        self.show_type_fields()
        status.update("Filled in from the link. Check the issuer and name, then add it.")
        status.set_class(True, "-ok")

    def account(self) -> ykcore.NewOathAccount:
        def num(sel: str, default: int) -> int:
            text = self.query_one(sel, Input).value.strip()
            return int(text) if text.isdigit() else default

        return ykcore.NewOathAccount(
            name=self.query_one("#name", Input).value.strip(),
            secret=self.query_one("#secret", Input).value.strip(),
            issuer=self.query_one("#issuer", Input).value.strip(),
            oath_type=str(self.query_one("#type", Select).value),
            algorithm=str(self.query_one("#algorithm", Select).value),
            digits=int(self.query_one("#digits", Select).value),
            period=num("#period", 0),
            counter=num("#counter", 0),
            touch=self.query_one("#touch", Checkbox).value,
        )

    def problem(self, acct: ykcore.NewOathAccount) -> str:
        if not acct.secret:
            return "The secret key is empty."
        found = ykcore.validate_new_oath(acct)
        if found:
            return found
        if acct.touch and self.firmware < (4, 2, 6):
            return "This key cannot require touch (needs firmware 4.2.6 or later)."
        if acct.algorithm == "SHA512" and self.firmware < (4, 3, 1):
            return "This key does not support SHA512 (needs firmware 4.3.1 or later)."
        return ""

    @on(Input.Submitted)
    @on(Button.Pressed, "#ok")
    def submit(self) -> None:
        acct = self.account()
        found = self.problem(acct)
        if found:
            self.query_one("#form-error", Static).update(escape(found))
            return
        acct.secret = ykcore.normalize_b32(acct.secret)
        self.dismiss(acct)

    @on(Button.Pressed, "#cancel")
    def action_cancel(self) -> None:
        self.dismiss(None)


class RenameDialog(ModalScreen["tuple[str, str] | None"]):
    """New issuer and name for an OATH account. Returns (issuer, name) or None."""

    DEFAULT_CSS = DIALOG_CSS + ADD_CSS
    BINDINGS = [Binding("escape", "cancel", "Cancel")]

    def __init__(self, target: str, account: ykcore.OathAccount, taken: set[str]) -> None:
        super().__init__()
        self.target = target
        self.account = account
        self.taken = taken

    def compose(self) -> ComposeResult:
        a = self.account
        with Vertical(id="dialog", classes="form-wide"):
            yield Static("[b]Rename OATH account[/]", id="dialog-title")
            yield Static(target_line(escape(self.target)), id="dialog-target")
            yield Static(f"Renaming [b]{escape(a.cred_id)}[/]. The secret and settings stay "
                         "the same.", id="dialog-detail")
            with Horizontal(classes="pair"):
                yield _labeled("Issuer", Input(a.issuer, id="issuer", compact=True))
                yield _labeled("Account name", Input(a.name, id="name", compact=True))
            yield Static("", id="form-error")
            with Horizontal(id="dialog-buttons"):
                yield Button("Cancel", id="cancel")
                yield Button("Rename", id="ok", variant="primary")

    def on_mount(self) -> None:
        self.query_one("#name", Input).focus()

    @on(Input.Submitted)
    @on(Button.Pressed, "#ok")
    def submit(self) -> None:
        a = self.account
        issuer = self.query_one("#issuer", Input).value.strip()
        name = self.query_one("#name", Input).value.strip()
        new_id = ykcore.format_cred_id(issuer, name, a.oath_type, a.period)
        problem = (
            ykcore.oath_name_problem(issuer, name)
            or ("That is the current name." if new_id == a.cred_id else "")
            or (f"Another account is already called {new_id}." if new_id in self.taken
                else "")
        )
        if problem:
            self.query_one("#form-error", Static).update(escape(problem))
            return
        self.dismiss((issuer, name))

    @on(Button.Pressed, "#cancel")
    def action_cancel(self) -> None:
        self.dismiss(None)


class AppToggle(Static, can_focus=True):
    """An on/off cell: space, enter or a click flips it. Clearer than a 1-line Switch."""

    BINDINGS = [Binding("space,enter", "flip", "Switch", show=False)]

    def __init__(self, value: bool, name: str) -> None:
        super().__init__(name=name, classes="app-cell app-toggle")
        self.value = value

    def on_mount(self) -> None:
        self.show()

    def show(self) -> None:
        self.set_class(self.value, "-on")
        self.update(" ON  " if self.value else " off ")

    def action_flip(self) -> None:
        self.value = not self.value
        self.show()
        self.screen.changed()

    def on_click(self) -> None:
        self.focus()
        self.action_flip()


APPS_CSS = """
    AppsDialog { align: center middle; }
    .app-row, .app-head-row { height: 1; }
    .app-name { width: 16; height: 1; }
    .app-cell { width: 12; height: 1; }
    .app-toggle { width: 7; margin-right: 5; background: $panel; color: $text-muted; }
    .app-toggle.-on { background: $success-muted; color: $text-success; text-style: bold; }
    .app-toggle:focus { text-style: bold reverse; }
    #plan-scroll { height: auto; max-height: 9; margin-top: 1; }
    .app-head { color: $text-muted; }
    .app-na { color: $text-muted; }
    #plan { height: auto; padding: 0 1; background: $boost; }
    #plan.-empty { color: $text-muted; }
"""


class AppsDialog(ModalScreen["dict | None"]):
    """Switch applications on or off per transport. Returns {"wanted", "lock"} or None."""

    DEFAULT_CSS = DIALOG_CSS + APPS_CSS
    BINDINGS = [Binding("escape", "cancel", "Cancel")]

    def __init__(self, target: str, info: ykcore.DeviceInfo) -> None:
        super().__init__()
        self.target = target
        self.info = info
        self.locked = ykcore.config_is_locked(info)
        self.transports = [t for t in ("USB", "NFC") if t in (info.transports or ["USB"])]

    def compose(self) -> ComposeResult:
        with Vertical(id="dialog", classes="form"):
            yield Static("[b]Turn applications on or off[/]", id="dialog-title")
            yield Static(target_line(escape(self.target)), id="dialog-target")
            yield Static("Turned-off applications keep their data; turning them back on "
                         "brings everything back. Tab moves; space, enter or a click switches.",
                         id="dialog-detail")
            with Horizontal(classes="app-head-row"):
                yield Static("Application", classes="app-name app-head")
                for t in self.transports:
                    yield Static(t, classes="app-cell app-head")
            for app in ykcore.APP_CLI_NAMES:
                with Horizontal(classes="app-row"):
                    yield Static(escape(app), classes="app-name")
                    for t in self.transports:
                        on = ykcore.app_states(self.info, t)[app]
                        if on is None:
                            yield Static("  not on key", classes="app-cell app-na")
                        else:
                            yield AppToggle(on, name=f"{t}|{app}")
            with VerticalScroll(id="plan-scroll"):
                yield Static("", id="plan")
            if self.locked:
                yield Static("Lock code (32 hex digits)", classes="field-label")
                yield Input(password=True, id="lock", compact=True)
                yield Static("This key's configuration is protected by a lock code.",
                             classes="field-note")
            yield Static("", id="form-error")
            with Horizontal(id="dialog-buttons"):
                yield Button("Cancel", id="cancel")
                yield Button("Apply", id="ok", variant="primary", disabled=True)

    def on_mount(self) -> None:
        self.update_plan()
        boxes = list(self.query(AppToggle))
        if boxes:
            boxes[0].focus()

    def wanted(self) -> dict[str, dict[str, bool]]:
        out: dict[str, dict[str, bool]] = {t: {} for t in self.transports}
        for box in self.query(AppToggle):
            transport, app = (box.name or "|").split("|", 1)
            out[transport][app] = box.value
        return out

    def update_plan(self) -> ykcore.AppPlan:
        plan = ykcore.plan_app_changes(self.info, self.wanted())
        box = self.query_one("#plan", Static)
        ok = self.query_one("#ok", Button)
        box.set_class(plan.empty, "-empty")
        if plan.empty:
            box.update("No changes yet. Tick or untick the boxes above.")
        else:
            lines = [f"[b]{len(plan.changes)} change(s):[/]"]
            lines += [f"  {escape(c)}" for c in plan.changes]
            if plan.error:
                lines.append(f"[$text-error]{escape(plan.error)}[/]")
            lines += [f"[$text-warning]! {escape(w)}[/]" for w in plan.warnings]
            box.update("\n".join(lines))
        ok.disabled = plan.empty or bool(plan.error)
        ok.label = "Apply changes"
        return plan

    def changed(self) -> None:
        self.query_one("#form-error", Static).update("")
        self.update_plan()

    @on(Button.Pressed, "#ok")
    @on(Input.Submitted, "#lock")
    def submit(self) -> None:
        plan = self.update_plan()
        if plan.empty or plan.error:
            return
        lock = None
        if self.locked:
            lock = self.query_one("#lock", Input).value.strip()
            problem = ykcore.validate_lock_code(lock)
            if problem:
                self.query_one("#form-error", Static).update(escape(problem))
                return
        self.dismiss({"wanted": self.wanted(), "lock": lock})

    @on(Button.Pressed, "#cancel")
    def action_cancel(self) -> None:
        self.dismiss(None)


# ---- screens used by the dashboard itself ---------------------------------------
class SecretPrompt(ModalScreen[str | None]):
    """Masked PIN or password prompt. The value goes straight to ykman's stdin."""

    BINDINGS = [Binding("escape", "cancel", "Cancel")]

    def __init__(self, title: str, detail: str,
                 validate: Callable[[str], str] | None = None) -> None:
        super().__init__()
        self.title_text = title
        self.detail = detail
        self.check = validate

    def compose(self) -> ComposeResult:
        with Vertical(id="dialog"):
            yield Static(f"[b]{escape(self.title_text)}[/]", id="dialog-title")
            yield Static(self.detail, id="dialog-detail")
            yield Input(password=True, id="secret", placeholder="type it here")
            yield Static("", id="form-error")
            with Horizontal(id="dialog-buttons"):
                yield Button("Cancel", id="cancel")
                yield Button("OK", id="ok", variant="primary")

    def on_mount(self) -> None:
        self.query_one("#secret", Input).focus()

    @on(Input.Submitted, "#secret")
    @on(Button.Pressed, "#ok")
    def submit(self) -> None:
        value = self.query_one("#secret", Input).value
        problem = self.check(value) if (value and self.check) else ""
        if problem:
            self.query_one("#form-error", Static).update(escape(problem))
            return
        self.dismiss(value or None)

    @on(Button.Pressed, "#cancel")
    def action_cancel(self) -> None:
        self.dismiss(None)


class InfoScreen(ModalScreen[None]):
    BINDINGS = [
        Binding("escape", "close", "Close"),
        Binding("q", "close", "Close", show=False),
        Binding("question_mark", "close", "Close", show=False),
    ]

    def __init__(self, title: str, body: str) -> None:
        super().__init__()
        self.title_text = title
        self.body = body

    def compose(self) -> ComposeResult:
        with Vertical(id="dialog", classes="wide"):
            yield Static(f"[b]{escape(self.title_text)}[/]", id="dialog-title")
            with VerticalScroll(id="dialog-scroll"):
                yield Static(self.body)
            with Horizontal(id="dialog-buttons"):
                yield Button("Close", id="close", variant="primary")

    @on(Button.Pressed, "#close")
    def action_close(self) -> None:
        self.dismiss(None)


class LogScreen(ModalScreen[None]):
    BINDINGS = [Binding("escape", "close", "Close"), Binding("l", "close", "Close", show=False)]

    def __init__(self, yk: ykcore.Ykman) -> None:
        super().__init__()
        self.yk = yk

    def compose(self) -> ComposeResult:
        with Vertical(id="dialog", classes="wide"):
            yield Static("[b]ykman commands run this session[/]", id="dialog-title")
            yield Static(
                "[$foreground-muted]PINs and passwords are sent on stdin and never logged.[/]"
            )
            yield DataTable(id="log-table", zebra_stripes=True, cursor_type="row")
            with Horizontal(id="dialog-buttons"):
                yield Button("Close", id="close", variant="primary")

    def on_mount(self) -> None:
        t = self.query_one("#log-table", DataTable)
        t.add_columns("Time", "Status", "Secs", "Command")
        for h in reversed(self.yk.history):
            status = Text("ok", style="green") if h.rc == 0 else Text(f"rc {h.rc}", style="red")
            cmd = " ".join(h.args[1:]) + ("  (secret on stdin)" if h.used_secret else "")
            t.add_row(h.when.strftime("%H:%M:%S"), status, f"{h.secs:.2f}", Text(cmd))
        t.focus()

    @on(Button.Pressed, "#close")
    def action_close(self) -> None:
        self.dismiss(None)


OTP_CSS = """
    OtpProgramDialog { align: center middle; }
    #otp-scroll { height: auto; max-height: 60vh; }
    #otp-scroll > Vertical, .kind-fields, .kind-fields > Vertical { height: auto; }
    .otp-row { height: auto; margin-top: 1; }
    .otp-row > Vertical { width: 1fr; height: auto; margin-right: 1; }
"""


class OtpProgramDialog(ModalScreen["ykcore.OtpRequest | None"]):
    """Program an OTP slot: static password, challenge-response, HOTP or Yubico OTP."""

    DEFAULT_CSS = DIALOG_CSS + ADD_CSS + OTP_CSS
    BINDINGS = [Binding("escape", "cancel", "Cancel")]

    def __init__(self, target: str, slot: int, programmed: bool) -> None:
        super().__init__()
        self.target = target
        self.slot = slot
        self.programmed = programmed

    def compose(self) -> ComposeResult:
        touch_word = "short touch" if self.slot == 1 else "long touch (about 3 seconds)"
        with Vertical(id="dialog", classes="form-wide"):
            yield Static(f"[b]Program OTP slot {self.slot}[/]", id="dialog-title")
            yield Static(target_line(escape(self.target)), id="dialog-target")
            detail = f"Slot {self.slot} answers a {touch_word}."
            if self.programmed:
                detail += " [$text-warning]It is programmed now; this replaces it.[/]"
            yield Static(detail, id="dialog-detail")
            with VerticalScroll(id="otp-scroll"):
                yield _labeled("What to store", Select(
                    [(label, k) for k, label in ykcore.OTP_KINDS.items()],
                    value="static", allow_blank=False, id="kind", compact=True))
                with Vertical(id="f-static", classes="kind-fields"):
                    with Horizontal(classes="otp-row"):
                        yield _labeled("Password", Select(
                            [("Type my own", "own"), ("Generate a random one", "gen")],
                            value="own", allow_blank=False, id="static-src", compact=True))
                        yield _labeled("Keyboard layout", Select(
                            [(x, x) for x in ykcore.OTP_LAYOUTS], value="US",
                            allow_blank=False, id="layout", compact=True))
                    yield _labeled("Password (up to 38 characters)",
                                   Input(password=True, id="password", compact=True))
                    yield _labeled("Repeat password",
                                   Input(password=True, id="password2", compact=True))
                    yield _labeled("Length of the generated password",
                                   Input("38", id="length", restrict=r"[0-9]*", compact=True))
                with Vertical(id="f-chalresp", classes="kind-fields"):
                    yield _labeled("Secret key", Select(
                        [("Generate a random key (shown once)", "gen"),
                         ("Use my own key (hex)", "own")],
                        value="gen", allow_blank=False, id="cr-src", compact=True))
                    yield _labeled("Key (hex, up to 40 digits)",
                                   Input(password=True, id="cr-key", compact=True))
                    yield Checkbox("Require touch for each response", id="cr-touch",
                                   compact=True)
                with Vertical(id="f-hotp", classes="kind-fields"):
                    yield _labeled("Secret key (base32)",
                                   Input(password=True, id="hotp-key", compact=True))
                    with Horizontal(classes="otp-row"):
                        yield _labeled("Digits", Select([("6", 6), ("8", 8)], value=6,
                                                        allow_blank=False, id="hotp-digits",
                                                        compact=True))
                        yield _labeled("Starting counter", Input("0", id="hotp-counter",
                                                                 restrict=r"[0-9]*",
                                                                 compact=True))
                with Vertical(id="f-yubiotp", classes="kind-fields"):
                    yield Static("The private ID and secret key are generated and shown "
                                 "once afterward. Upload them at upload.yubico.com (or to "
                                 "your own validation server) before the OTPs are accepted.",
                                 classes="field-label")
                    yield _labeled("Public ID (modhex; leave empty to use the serial)",
                                   Input(id="public-id", compact=True))
                yield Checkbox("Press Enter after typing", value=True, id="enter",
                               compact=True)
                yield _labeled("Access code (12 hex digits; only if this slot has one)",
                               Input(password=True, id="access", compact=True))
            yield Static("", id="form-error")
            with Horizontal(id="dialog-buttons"):
                yield Button("Cancel", id="cancel")
                yield Button(f"Program slot {self.slot}", id="ok", variant="primary")

    def on_mount(self) -> None:
        self.show_fields()
        self.query_one("#kind", Select).focus()

    def show_fields(self) -> None:
        kind = self.query_one("#kind", Select).value
        for k in ykcore.OTP_KINDS:
            self.query_one(f"#f-{k}").display = k == kind
        own = self.query_one("#static-src", Select).value == "own"
        for sel in ("#password", "#password2"):
            self.query_one(sel).parent.display = own
        self.query_one("#length").parent.display = not own
        self.query_one("#cr-key").parent.display = (
            self.query_one("#cr-src", Select).value == "own")
        self.query_one("#enter").display = kind in ("static", "hotp", "yubiotp")

    @on(Select.Changed)
    def select_changed(self) -> None:
        self.show_fields()

    def request(self) -> ykcore.OtpRequest:
        def val(sel: str) -> str:
            return self.query_one(sel, Input).value.strip()

        def num(sel: str, default: int) -> int:
            return int(val(sel)) if val(sel).isdigit() else default

        kind = str(self.query_one("#kind", Select).value)
        return ykcore.OtpRequest(
            slot=self.slot,
            kind=kind,
            access_code=val("#access"),
            enter=self.query_one("#enter", Checkbox).value,
            password=self.query_one("#password", Input).value,
            generate=(kind == "static" and self.query_one("#static-src", Select).value == "gen")
            or (kind == "chalresp" and self.query_one("#cr-src", Select).value == "gen"),
            length=num("#length", 0),
            layout=str(self.query_one("#layout", Select).value),
            key=val("#cr-key") if kind == "chalresp" else val("#hotp-key"),
            touch=self.query_one("#cr-touch", Checkbox).value,
            digits=int(self.query_one("#hotp-digits", Select).value),
            counter=num("#hotp-counter", 0),
            public_id=val("#public-id"),
        )

    @on(Button.Pressed, "#ok")
    def submit(self) -> None:
        req = self.request()
        problem = ykcore.validate_otp_request(req)
        if (not problem and req.kind == "static" and not req.generate
                and req.password != self.query_one("#password2", Input).value):
            problem = "The two password entries do not match."
        if problem:
            self.query_one("#form-error", Static).update(escape(problem))
            return
        self.dismiss(req)

    @on(Button.Pressed, "#cancel")
    def action_cancel(self) -> None:
        self.dismiss(None)


PIV_CSS = """
    PivKeyDialog, PivImportDialog, PgpTouchDialog { align: center middle; }
    #piv-scroll { height: auto; max-height: 60vh; }
    #piv-scroll > Vertical, .cert-fields, .cert-fields > Vertical { height: auto; }
    #slot-about { color: $text-muted; height: auto; }
    .pgp-row { height: auto; margin-top: 1; }
    PivImportDialog #dialog > Vertical { height: auto; }
    .pgp-row > .pgp-label { width: 22; color: $text-muted; }
    .pgp-row > Select { width: 1fr; }
    .pgp-fixed { color: $text-warning; width: 1fr; }
"""


def _slot_option(slot_id: str, in_use: ykcore.PivSlot | None) -> str:
    label = ykcore.piv_slot_label(slot_id)
    if in_use is not None:
        held = in_use.key_type if in_use.key_type not in ("", "EMPTY") else ""
        what = ", ".join(x for x in (f"{held} key" if held else "",
                                     "certificate" if in_use.subject else "") if x)
        label += f"  (holds {what})" if what else ""
    return label


class PivKeyDialog(ModalScreen["ykcore.PivKeyRequest | None"]):
    """Generate a PIV key (mode "generate"), or a certificate for the key already in a
    slot (mode "cert"). Returns the request; credentials are asked for afterward."""

    DEFAULT_CSS = DIALOG_CSS + ADD_CSS + OTP_CSS + PIV_CSS
    BINDINGS = [Binding("escape", "cancel", "Cancel")]

    def __init__(self, target: str, mode: str, firmware: str, serial: str,
                 slots: dict[str, ykcore.PivSlot], slot: str = "9A",
                 subject: str = "", ykman: tuple[int, ...] | None = None,
                 fips: bool = False) -> None:
        super().__init__()
        self.target = target
        self.mode = mode
        self.firmware = firmware
        self.ykman = ykman  # its version: older ones know fewer key types
        self.fips = fips  # a FIPS key refuses RSA1024 and X25519
        self.serial = serial or "key"
        self.slots = slots
        self.slot = slot
        self.subject = subject
        self._csr_default = ""

    def compose(self) -> ComposeResult:
        gen = self.mode == "generate"
        title = "Generate PIV key" if gen else f"New certificate for slot {self.slot}"
        with Vertical(id="dialog", classes="form-wide"):
            yield Static(f"[b]{escape(title)}[/]", id="dialog-title")
            yield Static(target_line(escape(self.target)), id="dialog-target")
            if gen:
                detail = ("The private key is made on the YubiKey and never leaves it. "
                          "A certificate lets smart card tools and browsers find and use it.")
            else:
                held = self.slots.get(self.slot)
                detail = (f"Uses the {escape(held.key_type if held else '')} key already in "
                          "this slot. The key is not changed.")
            yield Static(detail, id="dialog-detail")
            with VerticalScroll(id="piv-scroll"):
                if gen:
                    order = list(ykcore.PIV_SLOTS) + ykcore.PIV_RETIRED
                    yield _labeled("Slot", Select(
                        [(_slot_option(s, self.slots.get(s)), s) for s in order],
                        value=self.slot if self.slot in order else "9A", allow_blank=False,
                        id="slot", compact=True))
                yield Static("", id="slot-about")
                if gen:
                    algs = ykcore.piv_algorithms(self.firmware, self.fips, ykman=self.ykman)
                    yield _labeled("Key type", Select(
                        [(ykcore.PIV_ALGORITHMS[a], a) for a in algs],
                        value="RSA2048" if "RSA2048" in algs else algs[0],
                        allow_blank=False, id="algorithm", compact=True))
                    with Horizontal(classes="otp-row"):
                        yield _labeled("PIN needed", Select(
                            [(v, k) for k, v in ykcore.PIV_PIN_POLICIES.items()],
                            value="DEFAULT", allow_blank=False, id="pin-policy",
                            compact=True))
                        yield _labeled("Touch needed", Select(
                            [(v, k) for k, v in ykcore.PIV_TOUCH_POLICIES.items()],
                            value="DEFAULT", allow_blank=False, id="touch-policy",
                            compact=True))
                choices = {k: v for k, v in ykcore.PIV_CERT_CHOICES.items()
                           if gen or k != "none"}
                yield _labeled("Certificate", Select(
                    [(v, k) for k, v in choices.items()], value="self", allow_blank=False,
                    id="cert", compact=True))
                with Vertical(classes="cert-fields", id="cert-fields"):
                    yield _labeled("Subject (for example CN=Alice Smith,O=Example)",
                                   Input(self.subject or f"CN=YubiKey {self.serial}",
                                         id="subject", compact=True))
                    yield _labeled("Valid for (days)",
                                   Input("365", id="days", restrict=r"[0-9]*", compact=True))
                    yield _labeled("Save the request (CSR) to",
                                   Input("", id="csr-path", compact=True))
            yield Static("", id="form-error")
            with Horizontal(id="dialog-buttons"):
                yield Button("Cancel", id="cancel")
                yield Button("Generate key" if gen else "Create certificate", id="ok",
                             variant="primary")

    def on_mount(self) -> None:
        self.show_fields()
        self.query_one(Select).focus()

    def current_slot(self) -> str:
        if self.mode == "generate":
            return str(self.query_one("#slot", Select).value)
        return self.slot

    def show_fields(self) -> None:
        slot = self.current_slot()
        about = ykcore.PIV_SLOTS.get(slot, ("", "Holds an old key-management key, for "
                                            "decrypting data encrypted to it."))[1]
        held = self.slots.get(slot)
        if self.mode == "generate" and held is not None and held.key_type not in ("", "EMPTY"):
            about += (f"\n[$text-warning]This slot holds a private key now "
                      f"({escape(held.key_type)}). Generating replaces it for good.[/]")
        elif self.mode == "generate" and held is not None and held.subject:
            about += "\n[$text-warning]This slot holds a certificate now; it is replaced.[/]"
        self.query_one("#slot-about", Static).update(about)
        default = os.path.join("~", f"yubikey-{self.serial}-{slot.lower()}.csr")
        path = self.query_one("#csr-path", Input)
        if not path.value or path.value == self._csr_default:
            path.value = default
        self._csr_default = default
        cert = self.query_one("#cert", Select).value
        if self.mode == "generate" and self.query_one("#algorithm", Select).value == "X25519":
            cert = "none"
        self.query_one("#cert-fields").display = cert != "none"
        self.query_one("#days").parent.display = cert == "self"
        self.query_one("#csr-path").parent.display = cert == "csr"

    @on(Select.Changed)
    def select_changed(self) -> None:
        self.show_fields()

    def request(self) -> ykcore.PivKeyRequest:
        gen = self.mode == "generate"
        slot = self.current_slot()
        days = self.query_one("#days", Input).value.strip()
        held = self.slots.get(slot)

        def sel(name: str, default: str) -> str:
            return str(self.query_one(name, Select).value) if gen else default

        return ykcore.PivKeyRequest(
            slot=slot,
            algorithm=sel("#algorithm", held.key_type if held else ""),
            pin_policy=sel("#pin-policy", "DEFAULT"),
            touch_policy=sel("#touch-policy", "DEFAULT"),
            cert=str(self.query_one("#cert", Select).value),
            subject=self.query_one("#subject", Input).value.strip(),
            days=int(days) if days.isdigit() else 0,
            csr_path=self.query_one("#csr-path", Input).value.strip(),
            new_key=gen,
            remove_old_cert=bool(gen and held is not None and held.subject),
        )

    @on(Button.Pressed, "#ok")
    def submit(self) -> None:
        req = self.request()
        problem = ykcore.validate_piv_request(req, self.firmware if req.new_key else "")
        if problem:
            self.query_one("#form-error", Static).update(escape(problem))
            return
        self.dismiss(req)

    @on(Button.Pressed, "#cancel")
    def action_cancel(self) -> None:
        self.dismiss(None)


class PivImportDialog(ModalScreen["tuple[str, str] | None"]):
    """Pick a slot and a certificate file. Returns (slot id, path)."""

    DEFAULT_CSS = DIALOG_CSS + ADD_CSS + PIV_CSS
    BINDINGS = [Binding("escape", "cancel", "Cancel")]

    def __init__(self, target: str, slots: dict[str, ykcore.PivSlot], slot: str) -> None:
        super().__init__()
        self.target = target
        self.slots = slots
        self.slot = slot

    def compose(self) -> ComposeResult:
        order = list(ykcore.PIV_SLOTS) + ykcore.PIV_RETIRED
        with Vertical(id="dialog", classes="form"):
            yield Static("[b]Import certificate[/]", id="dialog-title")
            yield Static(target_line(escape(self.target)), id="dialog-target")
            yield Static("Stores a certificate (for example one your CA signed from a "
                         "request made here) in a slot. It must match the private key in "
                         "that slot; ykman checks this before writing. PEM or DER files.",
                         id="dialog-detail")
            yield _labeled("Slot", Select(
                [(_slot_option(s, self.slots.get(s)), s) for s in order],
                value=self.slot if self.slot in order else "9A", allow_blank=False,
                id="slot", compact=True))
            yield _labeled("Certificate file", Input(placeholder="~/alice.crt", id="path",
                                                     compact=True))
            yield Static("", id="form-error")
            with Horizontal(id="dialog-buttons"):
                yield Button("Cancel", id="cancel")
                yield Button("Import", id="ok", variant="primary")

    def on_mount(self) -> None:
        self.query_one("#path", Input).focus()

    @on(Input.Submitted, "#path")
    @on(Button.Pressed, "#ok")
    def submit(self) -> None:
        path = self.query_one("#path", Input).value.strip()
        problem = ykcore.cert_file_problem(path)
        if problem:
            self.query_one("#form-error", Static).update(escape(problem))
            return
        self.dismiss((str(self.query_one("#slot", Select).value), path))

    @on(Button.Pressed, "#cancel")
    def action_cancel(self) -> None:
        self.dismiss(None)


class PgpTouchDialog(ModalScreen["dict | None"]):
    """Touch policy per OpenPGP key. Returns {"changes": {key: policy}, "admin_pin": str}."""

    DEFAULT_CSS = DIALOG_CSS + PIV_CSS
    BINDINGS = [Binding("escape", "cancel", "Cancel")]

    def __init__(self, target: str, policies: dict[str, str], admin_tries: int | None) -> None:
        super().__init__()
        self.target = target
        self.policies = policies
        self.admin_tries = admin_tries

    def compose(self) -> ComposeResult:
        labels = ykcore.PGP_KEYS
        with Vertical(id="dialog", classes="form-wide"):
            yield Static("[b]OpenPGP touch policies[/]", id="dialog-title")
            yield Static(target_line(escape(self.target)), id="dialog-target")
            detail = ("With touch on, each signature, decryption or SSH login waits for a "
                      "touch of the key, so malware cannot use the keys silently. A fixed "
                      "policy cannot be turned off again until that key is replaced (or "
                      "OpenPGP is reset).")
            if self.admin_tries is not None:
                detail += f"\n[$text-warning]{self.admin_tries} Admin PIN tries left.[/]"
            yield Static(detail, id="dialog-detail")
            options = [(f"{v}  ({ykcore.PGP_POLICY_NOTES[k]})", k)
                       for k, v in ykcore.PGP_POLICIES.items()]
            for key, policy in self.policies.items():
                with Horizontal(classes="pgp-row"):
                    yield Static(escape(labels.get(key, key)), classes="pgp-label")
                    if ykcore.pgp_policy_fixed(policy):
                        yield Static(f"{ykcore.PGP_POLICIES[policy]}: fixed, cannot be "
                                     "changed", classes="pgp-fixed")
                    elif policy in ykcore.PGP_POLICIES:
                        yield Select(options, value=policy, allow_blank=False,
                                     id=f"pol-{key}", compact=True)
                    else:
                        yield Static(escape(policy), classes="pgp-fixed")
            yield Static("Admin PIN", classes="field-label")
            yield Input(password=True, id="admin-pin", compact=True)
            yield Static(f"The factory Admin PIN is {ykcore.PGP_DEFAULT_ADMIN_PIN}. A wrong "
                         "one uses up a try; at 0 only an OpenPGP reset helps.",
                         classes="field-note")
            yield Static("", id="form-error")
            with Horizontal(id="dialog-buttons"):
                yield Button("Cancel", id="cancel")
                yield Button("Save policies", id="ok", variant="primary")

    def on_mount(self) -> None:
        selects = self.query(Select)
        (selects.first() if selects else self.query_one("#admin-pin")).focus()

    def changes(self) -> dict[str, str]:
        out = {}
        for sel in self.query(Select):
            key = (sel.id or "")[len("pol-"):]
            if sel.value != self.policies.get(key):
                out[key] = str(sel.value)
        return out

    @on(Input.Submitted, "#admin-pin")
    @on(Button.Pressed, "#ok")
    def submit(self) -> None:
        changes = self.changes()
        pin = self.query_one("#admin-pin", Input).value
        problem = ("Nothing changed: pick a new policy for at least one key."
                   if not changes else ykcore.validate_pgp_admin_pin(pin))
        if problem:
            self.query_one("#form-error", Static).update(escape(problem))
            return
        self.dismiss({"changes": changes, "admin_pin": pin})

    @on(Button.Pressed, "#cancel")
    def action_cancel(self) -> None:
        self.dismiss(None)
