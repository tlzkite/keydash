# SPDX-License-Identifier: GPL-3.0-or-later
"""OpenPGP, OTP and HSM Auth tabs.

Mixed into KeyDash (yktui.py). The class subclasses textual.App so that
Textual registers its @on handlers; KeyDash provides the shared state.
"""


from rich.text import Text
from textual.widgets import (
    DataTable,
    Static,
)

import ykcore
from ykui import (
    TabBase,
    badge,
    flat_pairs,
    kv_block,
    m,
    notes_block,
)


class OtherTabs(TabBase):
    def render_openpgp(self) -> None:
        st = self.state
        info = self.query_one("#pgp-info", Static)
        touch = self.query_one("#pgp-touch", Static)
        if not st:
            info.update("")
            touch.update("")
            return
        sec = st.sections["openpgp"]
        text, kind = self.section_msg("openpgp")
        self.set_msg("#openpgp-msg", text, kind or "warning")
        tree = sec.tree
        info.display = touch.display = sec.loading or tree is not None
        if sec.loading:
            info.update(self.loading_text())
            touch.update(self.loading_text())
            return
        if tree is None:
            return
        body = kv_block(flat_pairs(tree))
        if tree.notes:
            body += "\n\n" + notes_block(tree.notes)
        info.update(body)
        policies = ykcore.pgp_touch_policies(tree)
        per_key = ykcore.pgp_touch_per_key(tree, self.yk.version())
        rows = kv_block([(ykcore.PGP_KEYS[k], ykcore.PGP_POLICIES.get(p, p))
                         for k, p in policies.items()]) if policies else ""
        if per_key:
            # ykman 5.6 and later: only keys that are stored, never the attestation key.
            note = ("[$foreground-muted]Shown for stored keys only (ykman lists no "
                    "policy for an empty slot or the attestation key).[/]")
            if not policies:
                note = "[$foreground-muted]No OpenPGP keys are stored.[/]"
            rows = f"{rows}\n\n{note}" if rows else note
        touch.update(rows or "[$foreground-muted]Not reported by this key.[/]")

    def render_otp(self) -> None:
        st = self.state
        cards = [self.query_one("#otp-1", Static), self.query_one("#otp-2", Static)]
        about = self.query_one("#otp-about", Static)
        about.update(
            "Slot 1 answers a short touch, slot 2 a long touch (about 3 seconds).\n"
            "A slot can hold a Yubico OTP, a static password, a challenge-response\n"
            "secret, or a HOTP. ykman does not reveal what a programmed slot holds."
        )
        if not st:
            for c in cards:
                c.update("")
            return
        sec = st.sections["otp"]
        text, kind = self.section_msg("otp")
        self.set_msg("#otp-msg", text, kind or "warning")
        for i, card in enumerate(cards, start=1):
            card.display = sec.loading or sec.tree is not None
            if sec.loading:
                card.update(self.loading_text())
                continue
            state = st.otp_slots.get(f"Slot {i}", "")
            if state == "programmed":
                card.update(f"{badge('PROGRAMMED', 'success')}\n\n"
                            "[$foreground-muted]This slot holds a credential.[/]")
            elif state == "empty":
                card.update(f"{badge('EMPTY', 'muted')}\n\n"
                            "[$foreground-muted]Nothing is stored in this slot.[/]")
            else:
                card.update(m(state or "unknown"))

    def render_hsm(self) -> None:
        st = self.state
        card = self.query_one("#hsm-info", Static)
        table = self.query_one("#hsm-table", DataTable)
        table.clear()
        if not st:
            card.update("")
            return
        sec = st.sections["hsm"]
        text, kind = self.section_msg("hsm")
        self.set_msg("#hsm-msg", text, kind or "warning")
        card.display = sec.loading or sec.tree is not None
        table.display = bool(st.hsm_creds)
        if sec.loading:
            card.update(self.loading_text())
            return
        if sec.tree is None:
            return
        body = kv_block(flat_pairs(sec.tree))
        if not st.hsm_creds:
            body += "\n\n[$foreground-muted]No YubiHSM Auth credentials stored.[/]"
        card.update(body)
        for c in st.hsm_creds:
            table.add_row(Text(c.label, style="bold"), Text(c.algorithm), Text(c.touch),
                          Text(c.retries))
        table.border_subtitle = f"{len(st.hsm_creds)} stored"
