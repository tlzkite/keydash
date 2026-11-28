# SPDX-License-Identifier: GPL-3.0-or-later
"""OATH tab: live codes, the code display, filtering, copying, unlocking.

Mixed into KeyDash (yktui.py). The class subclasses textual.App so that
Textual registers its @on handlers; KeyDash provides the shared state.
"""

import re
import time

from rich.progress_bar import ProgressBar as RichBar
from rich.table import Table
from rich.text import Text
from textual import on, work
from textual.widgets import (
    Button,
    DataTable,
    Digits,
    Input,
    ProgressBar,
    Static,
    TabbedContent,
)

import ykcore
from ykcore import OathAccount, Tree
from ykdialogs import SecretPrompt
from ykui import (
    TabBase,
    copy_to_system_clipboard,
    group_code,
    m,
)


class OathTab(TabBase):
    def visible_accounts(self) -> list[OathAccount]:
        if not self.state:
            return []
        q = self.oath_filter.lower().strip()
        accts = self.state.oath_accounts
        if q:
            accts = [a for a in accts if q in f"{a.issuer} {a.name}".lower()]
        return sorted(accts, key=lambda a: ((a.issuer or a.name).lower(), a.name.lower()))

    def render_oath(self) -> None:
        st = self.state
        table = self.query_one("#oath-table", DataTable)
        unlock = self.query_one("#oath-unlock", Button)
        hero = self.query_one("#oath-hero")
        table.clear()
        unlock.set_class(bool(st and st.oath_locked), "-shown")
        if not st:
            return
        sec = st.sections["oath"]
        text, kind = self.section_msg("oath")
        if st.oath_locked:
            text, kind = (
                "[b]OATH is password protected.[/] Press [b]u[/] to unlock. "
                "The password is kept in memory only while this key is selected.",
                "info",
            )
        elif sec.loading:
            text, kind = self.loading_text(), "info"
        elif not text and sec.tree is not None and not st.oath_listed:
            text, kind = "Reading the accounts...", "info"
        elif not text and sec.tree is not None and not st.oath_accounts:
            text, kind = ("No OATH accounts on this key yet. Add one with the "
                          "[b]Add OATH account[/] button or [b]n[/]."), "info"
        self.set_msg("#oath-msg", text, kind or "warning")
        accts = self.visible_accounts()
        hero.display = bool(st.oath_accounts)
        table.display = bool(st.oath_accounts)
        self.query_one("#oath-filter").display = bool(st.oath_accounts)
        table.border_subtitle = (
            f"{len(accts)} of {len(st.oath_accounts)}" if self.oath_filter else
            f"{len(st.oath_accounts)} accounts"
        )
        for a in accts:
            table.add_row(
                Text(a.issuer or "-", style="bold"),
                Text(a.name),
                self.type_cell(a),
                self.code_cell(a),
                self.time_cell(a),
                key=a.cred_id,
            )
        ids = [a.cred_id for a in accts]
        if self.oath_pending_select in ids:
            self.oath_selected, self.oath_pending_select = self.oath_pending_select, None
        if not st.oath_listed:
            pass  # reloading: keep the selection for when the accounts are back
        elif self.oath_selected in ids:
            table.move_cursor(row=ids.index(self.oath_selected))
        elif ids:
            self.oath_selected = ids[0]
            table.move_cursor(row=0)
        else:
            self.oath_selected = None  # the filter hides everything: act on nothing
        self.render_hero()
        self.sync_action_buttons()

    def type_cell(self, a: OathAccount) -> Text:
        label = a.oath_type
        if a.oath_type.upper() == "TOTP" and a.period != 30:
            label += f" {a.period}s"
        return Text(label, style=self.color("foreground-muted"))

    def code_cell(self, a: OathAccount) -> Text:
        if a.ambiguous:
            return Text("name clash", style=f"italic {self.color('warning')}")
        if a.has_code:
            if a.remaining() <= 0 and not a.is_hotp:
                return Text(group_code(a.code), style=f"strike {self.color('foreground-muted')}")
            return Text(group_code(a.code), style=f"bold {self.color('accent')}")
        if a.needs_touch:
            return Text("touch", style=f"italic {self.color('warning')}")
        if a.is_hotp:
            return Text("press enter", style=f"italic {self.color('primary')}")
        return Text("-", style=self.color("foreground-muted"))

    def time_cell(self, a: OathAccount) -> Text | Table:
        if not a.has_code or a.is_hotp or a.period <= 0:
            return Text("")
        left = a.remaining()
        if left > 10:
            col = self.color("success")
        elif left > 5:
            col = self.color("warning")
        else:
            col = self.color("error")
        grid = Table.grid(padding=(0, 1))
        grid.add_column(width=10)
        grid.add_column(width=3, justify="right")
        grid.add_row(
            RichBar(total=a.period, completed=left, width=10, complete_style=col,
                    finished_style=col, style=self.color("panel")),
            Text(f"{int(left)}s", style=col),
        )
        return grid

    def selected_account(self) -> OathAccount | None:
        if not self.state or not self.oath_selected:
            return None
        for a in self.state.oath_accounts:
            if a.cred_id == self.oath_selected:
                return a
        return None

    def render_hero(self) -> None:
        a = self.selected_account()
        title = self.query_one("#oath-hero-title", Static)
        digits = self.query_one("#oath-digits", Digits)
        big = self.query_one("#oath-bigtext", Static)
        bar = self.query_one("#oath-bar", ProgressBar)
        if a is None:
            title.update("[$foreground-muted]No account selected[/]")
            digits.display, big.display = True, False
            digits.update("--- ---")
            bar.update(total=30, progress=0)
            self.query_one("#oath-hero-hint", Static).update("")
            return
        title.update(
            f"[b $accent]{m(a.issuer or a.name)}[/]"
            + (f"  [$foreground-muted]{m(a.name)}[/]" if a.issuer else "")
        )
        hint = self.query_one("#oath-hero-hint", Static)
        if a.has_code:
            code = group_code(a.code)
            if all(ch in "0123456789ABCDEF " for ch in code):
                digits.display, big.display = True, False
                digits.update(code)
            else:
                digits.display, big.display = False, True
                big.update(m(code))
            hint.update("enter for a new code, c to copy" if a.is_hotp else
                        "enter / c to copy")
        else:
            digits.display, big.display = True, False
            digits.update("--- ---")
            hint.update(
                "enter, then touch your key" if a.needs_touch else "enter to generate"
            )
        self.update_hero_bar(a)

    def update_hero_bar(self, a: OathAccount) -> None:
        bar = self.query_one("#oath-bar", ProgressBar)
        if a.has_code and not a.is_hotp and a.period > 0:
            left = a.remaining()
            bar.display = True
            bar.update(total=a.period, progress=left)
            bar.set_class(5 < left <= 10, "-low")
            bar.set_class(left <= 5, "-crit")
        else:
            bar.display = False

    def tick(self) -> None:
        """Once a second: update countdowns and refresh expired TOTP codes."""
        st = self.state
        if not st or not st.oath_accounts:
            return
        tabs = self.query_one("#tabs", TabbedContent)
        if tabs.active != "oath":
            return
        table = self.query_one("#oath-table", DataTable)
        expired = False
        for a in self.visible_accounts():
            if a.has_code and not a.is_hotp:
                try:
                    table.update_cell(a.cred_id, "time", self.time_cell(a))
                    table.update_cell(a.cred_id, "code", self.code_cell(a))
                except Exception:  # row went away during a re-render
                    pass
                if a.remaining() <= 0 and not a.needs_touch:
                    expired = True
        sel = self.selected_account()
        if sel:
            self.update_hero_bar(sel)
        expired = expired or st.oath_codes_failed
        # Not while a change is written: a password change would make it fail.
        if (expired and not self.oath_busy and not self.writing
                and time.time() >= st.oath_retry_at):
            # Set on the UI thread so the next tick cannot start a second refresh.
            self.oath_busy = True
            self.refresh_codes()

    def read_codes(self, dev, accounts: list[OathAccount],
                   password: str | None) -> tuple[bool, dict[str, str], float, str]:
        """Codes for every account that does not need a touch or a counter step.

        Returns (ok, {cred_id: code}, started, error). The codes belong to the time
        window ykman starts in. ykman calculates an account by itself when it is the
        only match, even without -s: for a lone HOTP account that would use up a
        counter value on every load, and a lone touch account would blink for a
        touch on every refresh. Those are left for enter.
        """
        started = time.time()  # replaced by ykman's own start time when it runs
        if len(accounts) == 1:
            a = accounts[0]
            if a.is_hotp:
                return True, {a.cred_id: ykcore.CODE_HOTP}, started, ""
            if (dev.key, a.cred_id) in self.oath_touch:
                return True, {a.cred_id: ykcore.CODE_TOUCH}, started, ""
        periods = {a.period for a in accounts if not a.is_hotp and a.period > 0}
        for _ in range(2):
            r = self.yk.run("oath", "accounts", "code", serial=dev.serial, secret=password)
            started = r.started or started
            # ykman reads the clock somewhere between start and finish. If a time
            # window ended in between, the codes could be from either: ask again
            # (now well inside the new window) rather than guess.
            if not r.ok or not r.finished or all(
                    started // p == r.finished // p for p in periods):
                break
            if len(accounts) == 1:
                break  # a lone account may have needed a touch; do not ask twice
        if len(accounts) == 1 and ykcore.TOUCH_PROMPT in r.err:
            # Learned once and kept on disk: do not ask for a touch on every load.
            self.oath_touch.add((dev.key, accounts[0].cred_id))
            if not r.ok:
                return True, {accounts[0].cred_id: ykcore.CODE_TOUCH}, started, ""
        if not r.ok:
            return False, {}, started, r.message()
        codes = ykcore.parse_oath_codes(r.out, [a.cred_id for a in accounts])
        for a in accounts:
            if a.ambiguous:  # which line belongs to which account cannot be told
                codes[a.cred_id] = ykcore.CODE_AMBIGUOUS
        return True, codes, started, ""

    def oath_password_lost(self, st, error: str) -> bool:
        """After a failed code read: is OATH now protected by a password keydash
        does not have (set or changed on another machine)? Runs on a worker."""
        r = self.yk.run("oath", "info", serial=st.device.serial)
        if not r.ok:
            return False
        tree = ykcore.parse_tree(r.out)
        if tree.get("Password protection").lower() != "enabled":
            return False
        return st.oath_password is None or bool(
            re.search(r"password|authenticat|abort", error, re.IGNORECASE))

    @work(thread=True, group="oath-refresh")
    def refresh_codes(self) -> None:
        st = self.state
        if not st:
            self.oath_busy = False
            return
        try:
            gen = st.gen
            accounts = list(st.oath_accounts)
            password = st.oath_password
            ok, codes, started, error = self.read_codes(st.device, accounts, password)
            if ok:
                st.oath_retry_at = 0.0
                st.oath_codes_failed = False
                self._post(gen, self.apply_codes, codes, started)
            elif st.oath_password != password:
                pass  # the password was changed meanwhile: this failure is stale
            elif self.oath_password_lost(st, error):
                # Set or changed elsewhere: ask for it instead of failing every 30 s.
                self._post(gen, self.apply_oath_locked, error)
            else:
                # Wait before trying again instead of asking the key every second.
                st.oath_retry_at = time.time() + 30
                self._post(gen, self.notify, f"OATH refresh failed: {error} "
                           "Trying again in 30 seconds.", severity="error", markup=False)
        finally:
            self.oath_busy = False

    def apply_codes(self, codes: dict[str, str], now: float | None = None) -> None:
        assert self.state
        now = time.time() if now is None else now
        for a in self.state.oath_accounts:
            new = codes.get(a.cred_id)
            if new is None:
                # No longer listed: drop an expired code so it is not refreshed again
                # and again every second.
                if a.has_code and not a.is_hotp and a.remaining() <= 0:
                    a.set_code("")
                continue
            # Keep a code generated on demand (touch or HOTP) while it is still valid.
            if new.startswith("[") and a.has_code and (a.is_hotp or a.remaining(now) > 0):
                continue
            a.set_code(new, now)
        self.render_oath()

    @on(DataTable.RowHighlighted, "#oath-table")
    def oath_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        key = event.row_key.value if event.row_key else None
        if key and key != self.oath_selected:
            self.oath_selected = key
            self.render_hero()
            self.sync_action_buttons()

    @on(DataTable.RowSelected, "#oath-table")
    def oath_row_selected(self, event: DataTable.RowSelected) -> None:
        if event.row_key and event.row_key.value:
            self.oath_selected = event.row_key.value
        self.action_copy_code(new_hotp=True)

    @on(Input.Changed, "#oath-filter")
    def oath_filter_changed(self, event: Input.Changed) -> None:
        self.oath_filter = event.value
        self.render_oath()

    @on(Input.Submitted, "#oath-filter")
    def oath_filter_submitted(self) -> None:
        self.query_one("#oath-table", DataTable).focus()

    def action_focus_filter(self) -> None:
        if not self.state or not self.state.oath_accounts:
            return
        self.switch_tab("oath", focus="#oath-filter")

    def action_leave_filter(self) -> None:
        f = self.query_one("#oath-filter", Input)
        if f.has_focus:
            if f.value:
                f.value = ""
            self.query_one("#oath-table", DataTable).focus()

    def action_copy_code(self, new_hotp: bool = False) -> None:
        """c: copy the code shown, or make one. enter (new_hotp): a HOTP account always
        gets a new code, since the one shown may have been used already."""
        if self.query_one("#tabs", TabbedContent).active != "oath":
            return
        st = self.state
        a = self.selected_account()
        if st is None or a is None:
            return
        if a.ambiguous:
            self.notify("Another account has the same name, so its code cannot be told "
                        "apart. See the README (OATH names that clash).", title="No code",
                        severity="warning")
            return
        fresh = a.has_code and (a.is_hotp or a.remaining() > 0)
        # A second enter right after a code was made is a double press: copy that code
        # again instead of using up another counter value.
        just_made = time.monotonic() - a.made_at < 2.0
        if fresh and not (new_hotp and a.is_hotp and not just_made):
            self.copy_code(a)
            return
        # No code yet, an expired one, or a new HOTP code asked for.
        job = (st.device.key, a.cred_id)
        if job in self.oath_generating:
            return  # already waiting; a second HOTP code would advance the counter
        self.oath_generating.add(job)
        self.generate_single(st, a.cred_id)

    def copy_code(self, a: OathAccount) -> None:
        tool = copy_to_system_clipboard(a.code)
        if not tool:
            self.copy_to_clipboard(a.code)  # OSC 52
            tool = "terminal (OSC 52)"
        label = a.issuer or a.name
        self.notify(f"Copied {label} code with {tool}.", title="Copied", timeout=3, markup=False)

    @work(thread=True, group="oath-single")
    def generate_single(self, st, cred_id: str) -> None:
        try:
            self._generate_single(st, cred_id)
        finally:
            self.oath_generating.discard((st.device.key, cred_id))

    def _generate_single(self, st, cred_id: str) -> None:
        dev = st.device
        acct = next((a for a in st.oath_accounts if a.cred_id == cred_id), None)
        if acct is None:
            return
        label = acct.issuer or acct.name
        touch_known = (dev.key, cred_id) in self.oath_touch
        if acct.needs_touch or touch_known:
            self._deliver(self.notify, "Touch your YubiKey now.", title="Touch needed",
                          timeout=15)
        for _ in range(2):
            # "--" so that a name starting with "-" is not read as an option.
            r = self.yk.run("oath", "accounts", "code", "-s", "--", acct.raw_id,
                            serial=dev.serial, secret=st.oath_password, timeout=35)
            # The code belongs to the window ykman read the clock in: after it started
            # (the call may have waited its turn) and before any touch.
            started = r.started or time.time()
            touched = ykcore.TOUCH_PROMPT in r.err and not acct.is_hotp
            p = acct.period
            if (not r.ok or acct.is_hotp or touched or p <= 0 or not r.finished
                    or started // p == r.finished // p):
                break
            # No touch, and a window ended while ykman ran: the code could be from
            # either window. Asking again costs nothing.
        if touched and p > 0:
            # ykman reads the clock just after it starts, before the touch wait. A window
            # that ends within that moment most likely already had the new time.
            boundary = (started // p + 1) * p
            if boundary - started < 1.0:
                started = boundary
        # ykman also prints the touch prompt for any HOTP code that takes over half a
        # second, so only TOTP accounts are remembered as needing a touch.
        if touched:
            self.oath_touch.add((dev.key, cred_id))
        elif r.ok and touch_known and not acct.is_hotp:
            self.oath_touch.discard((dev.key, cred_id))  # re-added without touch
        if not r.ok:
            self._deliver(self.notify, f"{label}: {r.message()}", severity="error",
                          markup=False)
            return
        code = r.out.strip().splitlines()[-1].strip() if r.out.strip() else ""
        if not code:
            return

        def done() -> None:
            # A reload meanwhile made new account objects: show the code on the
            # current one if it is the same key. A HOTP code is never dropped, since
            # making it advanced the counter.
            now = self.state
            target = acct
            if now is not None and now is not st and now.device.key == dev.key:
                target = next((a for a in now.oath_accounts if a.cred_id == cred_id), acct)
            target.set_code(code, started)
            target.made_at = time.monotonic()
            if now is not None and now.device.key == dev.key:
                self.render_oath()
            if target.is_hotp or target.remaining() > 0:
                self.copy_code(target)
            else:
                self.notify("The code expired before it could be copied. Press enter "
                            "for a new one.", title="Not copied", severity="warning")

        self._deliver(done)

    def action_unlock_oath(self) -> None:
        st = self.state
        if not st or not st.oath_locked:
            return
        self.switch_tab("oath")

        def got(pw: str | None) -> None:
            if pw and self.state is st:
                st.oath_password = pw
                st.sections["oath"].loading = True
                self.render_oath()
                self.unlock_oath_worker(pw)

        self.push_screen(
            SecretPrompt("OATH password", "Unlocks the authenticator codes on this key."), got
        )

    @on(Button.Pressed, "#oath-unlock")
    def unlock_pressed(self) -> None:
        self.action_unlock_oath()

    @work(thread=True, exclusive=True, group="oath")
    def unlock_oath_worker(self, pw: str) -> None:
        st = self.state
        if not st:
            return
        gen = st.gen
        tree = st.sections["oath"].tree or Tree()
        self.load_oath_accounts(st.device, gen, tree)

        def done() -> None:
            # A refused password was already reported by apply_oath_locked.
            st.sections["oath"].loading = False
            self.render_oath()

        self._post(gen, done)

    def action_oath_new(self) -> None:
        self.start_action("oath_add")

    def action_oath_remove(self) -> None:
        self.start_action("oath_delete")
