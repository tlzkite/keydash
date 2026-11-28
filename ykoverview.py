# SPDX-License-Identifier: GPL-3.0-or-later
"""Overview tab: device, applications, security checkup, firmware advisories.

Mixed into KeyDash (yktui.py). The class subclasses textual.App so that
Textual registers its @on handlers; KeyDash provides the shared state.
"""


from rich.console import Group
from rich.table import Table
from rich.text import Text
from textual.binding import Binding
from textual.containers import Vertical
from textual.reactive import reactive
from textual.widget import Widget
from textual.widgets import (
    Button,
    Static,
)

import ykcore
from ykui import (
    TAB_TITLES,
    TabBase,
    badge,
    kv_block,
    m,
    notes_block,
    state_badge,
)


class AdvisoryItem(Widget, can_focus=True):
    """One firmware advisory: two lines when collapsed, everything when expanded."""

    DEFAULT_CSS = """
    AdvisoryItem { height: auto; padding: 0 1; margin-bottom: 1; }
    AdvisoryItem:hover { background: $boost; }
    AdvisoryItem:focus { background: $primary 15%; }
    """
    BINDINGS = [Binding("enter,space", "toggle", "Details")]
    expanded: reactive[bool] = reactive(False, layout=True)

    def __init__(self, advisory: ykcore.Advisory, expanded: bool = False) -> None:
        super().__init__()
        self.advisory = advisory
        self.set_reactive(AdvisoryItem.expanded, expanded)

    def action_toggle(self) -> None:
        self.expanded = not self.expanded
        opened = self.app.adv_open
        (opened.add if self.expanded else opened.discard)(self.advisory.id)

    def on_click(self) -> None:
        self.focus()
        self.action_toggle()

    def render(self):
        a = self.advisory
        color = self.app.color
        muted = color("foreground-muted")
        tone = a.tone
        head = Text.assemble(
            ("[-] " if self.expanded else "[+] ", muted),
            (f" {a.label} ", f"bold {color('text-' + tone)} on {color(tone + '-muted')}"),
            " ",
            (" ".join([a.id, *a.cves]), "bold"),
            "  ",
            a.title,
        )
        if a.headline_score():
            head.append(f"  {a.headline_score()}", style=muted)
        affects = ", ".join(a.apps) + (f"  (fixed in {a.fixed_in})" if a.fixed_in else "")
        if not self.expanded:
            line2 = Text.assemble("    ", ("Affects ", muted), affects)
            if a.auto:
                line2.append("  (read automatically)", style=color("warning"))
            line2.append("   enter or click for details", style=muted)
            line2.no_wrap = True
            line2.overflow = "ellipsis"
            return Group(head, line2)
        grid = Table.grid(padding=(0, 1))
        grid.add_column(width=2)
        grid.add_column(style=muted, no_wrap=True)
        grid.add_column(ratio=1)
        grid.add_row("", "Affects", Text(affects))
        scores = sorted(a.scores, key=ykcore._score_rank)
        lines = [ykcore.score_text(sc) + (f"  {sc['vector']}" if sc.get("vector") else "")
                 for sc in scores]
        none = ("No CVSS score on NVD yet." if a.cves else "No CVE, so no CVSS score.")
        grid.add_row("", "CVSS", Text("\n".join(lines) if lines else none))
        grid.add_row("", "When it matters", Text(a.when))
        grid.add_row("", "What to do", Text(a.action))
        if a.published:
            grid.add_row("", "Published", Text(a.published))
        grid.add_row("", "Details", Text(a.url, style=muted))
        if a.auto:
            grid.add_row("", "Source", Text(
                "Read from Yubico's page automatically by keydash -u; check the page "
                "to confirm.", style=color("warning")))
        grid.add_row("", "", Text("enter or click to collapse", style=muted))
        return Group(head, grid)


class OverviewTab(TabBase):
    def device_advisories(self) -> list[ykcore.Advisory]:
        st = self.state
        if not st:
            return []
        name = st.info.fields.get("Device type", st.device.name) if st.info else st.device.name
        fw = st.info.fields.get("Firmware version", st.device.firmware) if st.info else \
            st.device.firmware
        return self.advisories.for_device(name, fw)

    def render_advisories(self) -> None:
        card = self.query_one("#ov-advisories")
        box = self.query_one("#adv-items", Vertical)
        foot_w = self.query_one("#adv-foot", Static)
        st = self.state
        data = self.advisories
        hits = self.device_advisories() if st and not data.error else []
        # Rebuild the items only when the key, its advisories or the theme change, so
        # expanding one is not undone by the frequent re-renders while a key loads.
        key = (st.device.key if st else None, tuple(a.id for a in hits), self.theme,
               bool(data.error))
        if key != self._adv_key:
            self._adv_key = key
            box.remove_children()
            if st and data.error:
                box.mount(Static(f"[$text-warning]{m(data.error)}[/]"))
            elif st and not hits:
                fw = st.info.fields.get("Firmware version", st.device.firmware) if st.info \
                    else st.device.firmware
                box.mount(Static(f"{badge(' OK ', 'success')} No published Yubico firmware "
                                 f"advisory matches this key (firmware {m(fw or '?')})."))
            else:
                box.mount_all(AdvisoryItem(a, a.id in self.adv_open) for a in hits)
        if not st:
            foot_w.update("")
            return
        muted = self.color("foreground-muted")
        parts: list = []
        if data.needs_review:
            parts.append(Text("Yubico published advisories that could not be read "
                              "automatically; they may or may not affect this key:",
                              style=self.color("warning")))
            for item in data.needs_review:
                parts.append(Text.assemble(
                    "   ", (item.get("id", "?"), "bold"), "  ",
                    (item.get("title") or "", ""), "  ", (item.get("url", ""), muted)))
            parts.append(Text(""))
        foot = Text(style=muted)
        if hits:
            foot.append("YubiKey firmware cannot be updated; an affected key needs the "
                        "mitigation in the details or a replacement.\n")
        checked = f", checked against yubico.com {data.checked}" if data.checked else ""
        foot.append(f"Advisory data reviewed {data.reviewed}{checked} ({data.origin}). "
                    f"Source: {data.source}")
        if data.is_stale():
            foot.append(f"\nThis data is {data.age_days()} days old. Run keydash -u to "
                        "refresh it.", style=self.color("warning"))
        parts.append(foot)
        card.border_subtitle = "1 match" if len(hits) == 1 else f"{len(hits)} matches"
        foot_w.update(Group(*parts))

    def render_overview(self) -> None:
        st = self.state
        banner = self.query_one("#ov-banner", Static)
        dev_card = self.query_one("#ov-device", Static)
        apps_card = self.query_one("#ov-apps", Static)
        check = self.query_one("#ov-checkup", Static)
        if not st:
            for w in (banner, dev_card, apps_card, check):
                w.update("")
            self.query_one("#ov-fix").set_class(False, "-shown")
            self.render_advisories()
            return
        dev = st.device
        info = st.info
        form = info.fields.get("Form factor", "") if info else ""
        banner.update(
            f"[b $accent]{m(dev.name)}[/]   "
            f"[$foreground-muted]serial[/] [b]{m(dev.serial or 'hidden')}[/]   "
            f"[$foreground-muted]firmware[/] [b]{m(dev.firmware or '?')}[/]"
            + (f"   [$foreground-muted]{m(form)}[/]" if form else "")
        )
        if st.info_error:
            hint = ykcore.hint_for(st.info_error)
            self.set_msg(
                "#ov-msg",
                f"[b]Could not read device info:[/] {m(st.info_error)}"
                + (f"\n[$foreground-muted]{m(hint)}[/]" if hint else ""),
                "error",
            )
        else:
            self.set_msg("#ov-msg", "")

        if info is None:
            dev_card.update(self.loading_text() if not st.info_error else "")
            apps_card.update(self.loading_text() if not st.info_error else "")
        else:
            pairs = list(info.fields.items())
            text = kv_block(pairs)
            if info.notes:
                text += "\n\n" + notes_block(info.notes)
            dev_card.update(text)
            dev_card.border_subtitle = f"{len(info.apps)} apps"
            transports = info.transports or ["USB"]
            width = max((len(a) for a in info.apps), default=12)
            head = f"[$foreground-muted]{'Application'.ljust(width)}[/]  " + "  ".join(
                f"[$foreground-muted]{m(t.center(5))}[/]" for t in transports
            )
            rows = [head]
            for app, states in info.apps.items():
                cells = "  ".join(state_badge(states.get(t, "")) for t in transports)
                rows.append(f"{m(app.ljust(width))}  {cells}")
            apps_card.update("\n".join(rows))

        secs = st.sections
        findings = self.current_findings()
        hits = self.device_advisories()
        if hits:
            word = "advisory" if len(hits) == 1 else "advisories"
            top = ykcore.most_serious(hits)
            findings.insert(0, ykcore.Finding(
                "warn", "Firmware",
                f"This firmware is listed in {len(hits)} Yubico security {word} (see below).",
                label=top.label, tone=top.tone))
            order = {"bad": 0, "warn": 1, "info": 2, "good": 3}
            findings.sort(key=lambda f: order.get(f.level, 9))
        lines = []
        words = {"bad": "FAIL", "warn": "WARN", "info": "INFO", "good": "OK"}
        tones = {"bad": "error", "warn": "warning", "info": "primary", "good": "success"}
        width = max((len(f.label or words[f.level]) for f in findings), default=4)
        for f in findings:
            text = (f.label or words[f.level]).center(width)
            tag = badge(text, f.tone or tones[f.level])
            lines.append(f"{tag} [$foreground-muted]{m(f.app.ljust(8))}[/] {m(f.text)}")
        still = [TAB_TITLES[t] for t in ("oath", "fido", "piv", "openpgp") if secs[t].loading]
        if still:
            lines.append(f"[$foreground-muted]Still reading: {m(', '.join(still))}...[/]")
        if not lines:
            lines.append(f"{badge(' OK ', 'success')} Nothing to report.")
        counts = []
        for level, one, many in (("bad", "problem", "problems"), ("warn", "warning", "warnings"),
                                 ("info", "note", "notes")):
            n = sum(1 for f in findings if f.level == level)
            if n:
                counts.append(f"{n} {one if n == 1 else many}")
        check.border_subtitle = ", ".join(counts) or "all good"
        check.update("\n".join(lines))
        fixable = [i for i in self.menu_items(None) if i.recommended and i.enabled]
        fix = self.query_one("#ov-fix", Button)
        fix.set_class(bool(fixable), "-shown")
        fix.label = f"Fix {len(fixable)} of these  (a)" if fixable else "Fix these  (a)"
        self.sync_action_buttons()
        self.render_advisories()
