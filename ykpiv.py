# SPDX-License-Identifier: GPL-3.0-or-later
"""PIV tab: PIN and PUK counters, management key, slots and certificates.

Mixed into KeyDash (yktui.py). The class subclasses textual.App so that
Textual registers its @on handlers; KeyDash provides the shared state.
"""


from rich.text import Text
from textual import on
from textual.widgets import (
    DataTable,
    Static,
)

import ykcore
from ykui import (
    TabBase,
    flat_pairs,
    kv_block,
    notes_block,
)


class PivTab(TabBase):
    def selected_piv_slot(self) -> ykcore.PivSlot | None:
        """The slot highlighted in the PIV table, if it is still on the key."""
        st = self.state
        tree = st.sections["piv"].tree if st else None
        if tree is None or not self.piv_selected:
            return None
        return next((s for s in ykcore.piv_slots(tree)
                     if ykcore.piv_slot_id(s.slot) == self.piv_selected), None)

    @on(DataTable.RowHighlighted, "#piv-table")
    def piv_slot_highlighted(self, event: DataTable.RowHighlighted) -> None:
        key = event.row_key.value if event.row_key else None
        if key and key != self.piv_selected:
            self.piv_selected = key
            self.sync_action_buttons()

    def render_piv(self) -> None:
        st = self.state
        card = self.query_one("#piv-info", Static)
        table = self.query_one("#piv-table", DataTable)
        table.clear()
        if not st:
            card.update("")
            return
        sec = st.sections["piv"]
        text, kind = self.section_msg("piv")
        self.set_msg("#piv-msg", text, kind or "warning")
        tree = sec.tree
        card.display = sec.loading or tree is not None
        table.display = tree is not None
        if sec.loading:
            card.update(self.loading_text())
            return
        if tree is None:
            return
        pairs = []
        for k, v in flat_pairs(tree):
            if len(v) > 40 and all(c in "0123456789abcdefABCDEF" for c in v):
                v = f"{v[:24]}... ({len(v) // 2} bytes)"
            pairs.append((k, v))
        body = kv_block(pairs)
        if tree.notes:
            body += "\n\n" + notes_block(tree.notes)
        card.update(body)
        slots = ykcore.piv_slots(tree)
        table.border_subtitle = f"{len(slots)} in use" if slots else "no keys or certificates"
        muted = self.color("foreground-muted")
        for s in slots:
            days = s.days_left()
            if days is None:
                exp = Text(s.error or "-", style=muted)
            elif days < 0:
                exp = Text(f"expired {s.not_after[:10]}", style=f"bold {self.color('error')}")
            elif days < 30:
                exp = Text(f"{s.not_after[:10]} ({days}d)", style=self.color("warning"))
            else:
                exp = Text(f"{s.not_after[:10]} ({days}d)", style=self.color("success"))
            key_style = muted if s.key_type in ("", "EMPTY") else f"bold {self.color('accent')}"
            table.add_row(
                Text(s.slot, style="bold"),
                Text(s.key_type or "-", style=key_style),
                Text(s.subject) if s.subject else Text("no certificate", style=muted),
                Text(s.issuer or ""),
                exp,
                key=ykcore.piv_slot_id(s.slot),
            )
        ids = [ykcore.piv_slot_id(s.slot) for s in slots]
        if ids:
            if self.piv_selected not in ids:
                self.piv_selected = ids[0]
            table.move_cursor(row=ids.index(self.piv_selected))
        else:
            self.piv_selected = None
