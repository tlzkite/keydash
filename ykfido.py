# SPDX-License-Identifier: GPL-3.0-or-later
"""FIDO2 tab: PIN status and the passkey list.

Mixed into KeyDash (yktui.py). The class subclasses textual.App so that
Textual registers its @on handlers; KeyDash provides the shared state.
"""

import time

from rich.text import Text
from textual import on, work
from textual.widgets import (
    Button,
    DataTable,
    Static,
)

import ykcore
from ykdialogs import SecretPrompt
from ykui import (
    TabBase,
    flat_pairs,
    kv_block,
    m,
    notes_block,
)


class FidoTab(TabBase):
    def selected_passkey(self) -> ykcore.Passkey | None:
        st = self.state
        if not st or not st.passkeys:
            return None
        return next((p for p in st.passkeys if p.cred_id == self.fido_selected), None)

    @on(DataTable.RowHighlighted, "#fido-table")
    def passkey_highlighted(self, event: DataTable.RowHighlighted) -> None:
        key = event.row_key.value if event.row_key else None
        if key and key != self.fido_selected:
            self.fido_selected = key
            self.sync_action_buttons()

    def render_fido(self) -> None:
        st = self.state
        card = self.query_one("#fido-info", Static)
        table = self.query_one("#fido-table", DataTable)
        load = self.query_one("#fido-load", Button)
        if not st:
            card.update("")
            return
        sec = st.sections["fido"]
        text, kind = self.section_msg("fido")
        self.set_msg("#fido-msg", text, kind or "warning")
        tree = sec.tree
        if sec.loading:
            card.update(self.loading_text())
        elif tree is not None:
            body = kv_block(flat_pairs(tree))
            if tree.notes:
                body += "\n\n" + notes_block(tree.notes)
            card.update(body)
        else:
            card.update("")
        card.display = sec.loading or tree is not None
        pin_set = tree is not None and ykcore.fido_pin_set(tree)
        load.display = pin_set
        hint = self.query_one("#fido-hint", Static)
        if tree is not None and not ykcore.fido2_supported(tree):
            hint.update("This key has U2F only. Passkeys need FIDO2.")
        else:
            hint.update("Passkeys can be listed here once the key has a FIDO2 PIN.")
        hint.display = tree is not None and not pin_set
        if st.passkeys_error:
            self.set_msg("#fido-pk-msg", f"[b]Passkeys:[/] {m(st.passkeys_error)}", "error")
        elif st.passkeys is not None and not st.passkeys:
            self.set_msg("#fido-pk-msg", "No passkeys (discoverable credentials) on this key.",
                         "info")
        else:
            self.set_msg("#fido-pk-msg", "")
        table.clear()
        if st.passkeys:
            table.remove_class("hidden")
            ordered = sorted(st.passkeys, key=lambda p: (p.rp_id, p.user_name))
            for pk in ordered:
                table.add_row(Text(pk.rp_id, style="bold"), Text(pk.user_name),
                              Text(pk.display_name),
                              Text(pk.cred_id[:16] + "...", style=self.color("foreground-muted")),
                              key=pk.cred_id)
            ids = [p.cred_id for p in ordered]
            if self.fido_selected not in ids:
                self.fido_selected = ids[0]
            table.move_cursor(row=ids.index(self.fido_selected))
            remaining = tree.get("Credential storage remaining") if tree else ""
            table.border_subtitle = f"{len(st.passkeys)} stored" + (
                f", room for {remaining} more" if remaining else ""
            )
        else:
            table.add_class("hidden")

    def action_passkeys(self) -> None:
        st = self.state
        if not st:
            return
        self.switch_tab("fido")
        tree = st.sections["fido"].tree
        if tree is None:
            self.notify("FIDO2 info is not loaded yet.", severity="warning")
            return
        if not ykcore.fido_pin_set(tree):
            self.notify("This key has no FIDO2 PIN. Passkey management needs one.",
                        severity="warning")
            return
        if ykcore.fido_pin_retries(tree) == 0:
            self.notify("The FIDO2 PIN is blocked. Only a FIDO reset (which erases every "
                        "passkey) helps.", severity="error")
            return
        retries = ykcore.fido_pin_retries(tree)
        detail = "Needed to list passkeys. A wrong PIN uses up one attempt."
        if retries is not None:
            detail += f"\n[b]{retries}[/] attempts remaining."

        def got(pin: str | None) -> None:
            if pin and self.state is st:
                self.list_passkeys(pin)

        # A PIN of the wrong length would only use up a try.
        self.push_screen(SecretPrompt("FIDO2 PIN", detail,
                                      lambda pin: ykcore.validate_fido_pin(pin, 4)), got)

    @on(Button.Pressed, "#fido-load")
    def fido_load_pressed(self) -> None:
        self.action_passkeys()

    @work(thread=True, exclusive=True, group="fido")
    def list_passkeys(self, pin: str) -> None:
        st = self.state
        if not st:
            return
        gen = st.gen
        self._post(gen, self.set_status, "[$accent]>[/] Reading passkeys...")
        r = self.yk.run("fido", "credentials", "list", "--csv", serial=st.device.serial,
                        secret=pin)
        keys = ykcore.parse_fido_csv(r.out) if r.ok else None
        err = "" if r.ok else r.message()
        info = self.yk.run("fido", "info", serial=st.device.serial)

        def done() -> None:
            st.passkeys = keys
            st.passkeys_error = err
            if info.ok:
                st.sections["fido"].tree = ykcore.parse_tree(info.out)
            self.set_status(
                f"[$text-success]Up to date[/] [$foreground-muted]{time.strftime('%H:%M:%S')}[/]"
            )
            self.render_fido()
            self.render_overview()
            if err:
                self.notify(f"FIDO2: {err}", severity="error", markup=False)

        self._post(gen, done)
