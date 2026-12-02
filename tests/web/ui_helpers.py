# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
"""Shared helpers for the browser tests: dropdown access and the form-grid sweep.

Every native <select> is enhanced by assets/shared/select.js: the select stays in the form as the source of the value but is hidden,
and a combobox button (the control the label points at) opens a listbox. `pick` and `value_of` work on that button or on a plain
select, so a test names the control by its label whichever it is.

Importing this module also installs the grid sweep: every page a test opens gets a watcher that checks, on a wide window, that each
[data-field] row of a form panel (and each repeater) keeps its label and its control in the two shared columns. The first violation
fails the test when its page closes, so a page that renders one row label-above or off the grid cannot ship unnoticed.

A click returns before the page has done anything about it. A test waits for what the person would see, or with
`sends` for the server's answer, before it reads the page or the fixture's records; `signed_in` waits for the first page
after a sign-in. Fixed sleeps are not waits.
"""
from contextlib import contextmanager
import os
import time

from playwright.sync_api import Browser, BrowserContext, Locator, Page
from playwright.sync_api import LocatorAssertions, expect

def workspace_mount(root) -> str:
    """The Docker mount source for the workspace. tools/check.py holds a snapshot volume of the tree (a Windows bind mount costs a
    round trip per PHP file); a suite that is run alone mounts the tree itself."""
    return os.environ.get("FREESENSE_CHECK_VOLUME") or str(root)


SWEEP = r"""
(() => {
	const found = new Set();
	const near = (a, b) => Math.abs(a - b) <= 1.5;
	const check = () => {
		// The shell header owns the one breadcrumb (#page-crumb). A page that draws its own, or a paragraph that spells one, shows it twice.
		for (const crumb of document.querySelectorAll('#content [data-breadcrumb]')) found.add('second breadcrumb in the page: ' + crumb.textContent.trim().slice(0, 40));
		// Page-design rule: every settings panel heading and every page tab shows its concept icon.
		for (const bar of document.querySelectorAll('#content [data-panel-header]')) if (bar.textContent.trim() && !bar.querySelector('[data-panel-icon]')) found.add('panel heading without an icon: ' + bar.textContent.trim().slice(0, 40));
		for (const tab of document.querySelectorAll('[data-page-tabs] > a')) if (!tab.querySelector('i')) found.add('tab without an icon: ' + tab.textContent.trim().slice(0, 40));
		for (const line of document.querySelectorAll('#content p, #content small, #content span')) {
			const text = line.textContent.trim(), crumb = document.getElementById('page-crumb')?.textContent ?? '';
			// A line made of parts of the header trail ("System / General Setup") repeats it; a label such as "Packet Capture / Troubleshooting" does not.
			if (!line.childElementCount && text.includes(' / ') && text.split(' / ').every(part => crumb.includes(part))) found.add('breadcrumb text in the page: ' + text.slice(0, 40));
		}
		// Stray controls: things a page builder can drop in by accident (the 'Expand all' bar at the top of a modal).
		for (const tools of document.querySelectorAll('[data-accordion-tools]')) {
			if (!tools.getClientRects().length) continue;
			if (tools.closest('dialog')) found.add('Expand/Collapse all inside a modal');
			const count = tools.parentElement.querySelectorAll(':scope > details[data-form-panel]').length;
			if (count < 4) found.add('Expand/Collapse all for ' + count + ' collapsible panels (needs 4 or more)');
		}
		// Overlays come from shared/ui.js only: modal()/drawer() mark the dialog (data-modal, aria-modal) and name it, popupMenu() gives
		// the Bootstrap .menu class. The shell (#workspace) is required so stand-alone harness pages with a plain <dialog> are left alone.
		if (document.getElementById('workspace')) {
			for (const dialog of document.querySelectorAll('dialog[open]')) {
				if (!dialog.matches('[data-modal][aria-modal="true"]')) found.add('dialog not opened through ui.modal()');
				if (!dialog.getAttribute('aria-labelledby') && !dialog.getAttribute('aria-label')) found.add('dialog without an accessible name');
			}
			for (const menu of document.querySelectorAll('[role="menu"]')) if (!menu.classList.contains('menu')) found.add('menu not built with ui.popupMenu()');
		}
		for (const dialog of document.querySelectorAll('dialog[open]')) {
			const first =[...dialog.querySelectorAll('[data-form-panel], form, table')].find(item => item.getClientRects().length);
			if (!first) continue;
			const top = first.getBoundingClientRect().top, header = dialog.querySelector('header, h1, h2');
			for (const control of dialog.querySelectorAll('button, a.btn')) {
				const box = control.getBoundingClientRect();
				if (!box.width || box.bottom > top || control.closest('header') || (header && header.contains(control)) || control.closest('[data-panel-header], .fs-select, [data-field], label, [role=combobox], [role=tablist]')) continue;
				if (control.matches('[aria-label="Close"], [data-close], .btn-close')) continue;
				found.add('button above the modal content: ' + (control.getAttribute('aria-label') || control.textContent.trim()).slice(0, 40));
			}
		}
		for (const control of document.querySelectorAll('#content button, dialog[open] button')) {
			if (!control.getClientRects().length || control.closest('.fs-select, [data-tabs-more], .popover, .tooltip')) continue;
			const name = (control.getAttribute('aria-label') || control.textContent || control.title || '').trim();
			if (!name) found.add('button without an accessible name');
			if (!control.className && ![...control.attributes].some(attribute => attribute.name.startsWith('data-'))) found.add('unstyled button: ' + name.slice(0, 40));
		}
		if (innerWidth < 900 || !document.styleSheets.length) return;
		for (const form of document.querySelectorAll('form')) {
			const panels = [...form.querySelectorAll('[data-form-panel]')].filter(panel => panel.getClientRects().length);
			if (!panels.length) continue;
			const labels = [], controls = [];
			for (const panel of panels) {
				const rows = [...panel.querySelectorAll('[data-field], [data-repeat]')].filter(row => row.getClientRects().length
					&& !row.parentElement.closest('[data-repeat]') && !row.closest('[data-repeat-row]') && !row.closest('dialog'));
				for (const row of rows) {
					const name = (row.querySelector('label, [data-repeat-label]')?.textContent ?? '?').trim().slice(0, 40);
					// A switch row (the 2.0 look) is the other way round: switch first, label and description beside it.
					if (row.matches('[data-switch]')) {
						const track = row.querySelector(':scope > input[role=switch]'), caption = row.querySelector(':scope > label');
						if (!track || !caption || caption.getBoundingClientRect().left < track.getBoundingClientRect().right - 1) found.add('switch row without a label beside the switch: ' + name);
						continue;
					}
					const repeat = row.matches('[data-repeat]');
					const label = repeat ? row.querySelector(':scope > [data-repeat-label]') : row.querySelector(':scope > label');
					const body = repeat ? row.querySelector(':scope > [data-repeat-body]')
						: [...row.children].find(child => child.tagName !== 'LABEL' && child.getClientRects().length && !child.matches('.visually-hidden'));
					if (!label || !body) { found.add('row without a label and a control: ' + name); continue; }
					const l = label.getBoundingClientRect(), b = body.getBoundingClientRect();
					if (row.matches('.form-check') && body.matches('input[type=checkbox], input[type=radio]')) continue;
					if (b.left < l.right - 1) found.add('label above or overlapping the control: ' + name);
					labels.push([name, l.left]);
					controls.push([name, b.left]);
					for (const help of row.querySelectorAll(':scope > .form-text')) {
						if (!help.getClientRects().length) continue; // an error replaces the help while it shows
						if (!near(help.getBoundingClientRect().left + parseFloat(getComputedStyle(help).paddingLeft), b.left)) found.add('help not under the control: ' + name);
					}
				}
			}
			// Help that a page adds after a row belongs under that row's control, not in the label column or the page margin.
			for (const help of form.querySelectorAll('[data-form-panel] .form-text')) {
				const before = help.previousElementSibling;
				if (!help.getClientRects().length || !before || !before.matches('[data-field], [data-repeat]') || before.matches('[data-switch]') || before.closest('[data-repeat-row]')) continue;
				if (controls.length && !near(help.getBoundingClientRect().left + parseFloat(getComputedStyle(help).paddingLeft), controls[0][1])) found.add('help after a row not in the input column: ' + help.textContent.trim().slice(0, 30));
			}
			for (const [kind, list] of [['label', labels], ['control', controls]]) {
				if (!list.length) continue;
				const base = list[0][1];
				for (const [name, left] of list) if (!near(left, base)) found.add(kind + ' off the grid column (' + Math.round(left - base) + 'px): ' + name);
			}
		}
	};
	let timer = 0;
	const later = () => { clearTimeout(timer); timer = setTimeout(check, 250); };
	window.__fsGrid = () => { check(); return [...found]; };
	addEventListener('DOMContentLoaded', () => new MutationObserver(later).observe(document, {childList: true, subtree: true, attributes: true}));
	addEventListener('resize', later);
})();
"""

# For a page whose panels are an accordion: a test of the fields opens every panel the way "Expand all" would.
OPEN_PANELS = r"""
(() => {
	const open = () => { for (const panel of document.querySelectorAll('details[data-settings-section]:not([data-opened])')) { panel.dataset.opened = ''; panel.open = true; } };
	addEventListener('DOMContentLoaded', () => new MutationObserver(open).observe(document, {childList: true, subtree: true}));
})();
"""

_new_page = Browser.new_page
_context_page = BrowserContext.new_page
_close = Page.close


def _watch(page):
    """Install the sweep and collect every Content Security Policy violation the page reports, across navigations.

    Chromium reports each violation as a console error ("Refused to ... because it violates the following Content Security Policy
    directive"). A test that plants one on purpose (a positive control) removes it from `page.csp_violations` itself.
    """
    page.add_init_script(SWEEP)
    page.csp_violations = []
    page.on("console", lambda message: page.csp_violations.append(message.text[:200])
            if message.type == "error" and "Content Security Policy" in message.text else None)
    page.add_init_script(COUNT_FETCHES)
    return page


# The fetches under way, counted in the page. Listening to Playwright's request events instead slowed every page load
# so much on Windows that sign-in timed out.
COUNT_FETCHES = r"""
(() => {
	let open = 0;
	const real = window.fetch.bind(window);
	window.fetch = (...args) => { open += 1; return real(...args).finally(() => { open -= 1; }); };
	Object.defineProperty(window, '__fsOpenFetches', {get: () => open});
})();
"""


def idle(page, seconds=5.0):
    """Wait until every fetch the page has started is answered (at most `seconds`).

    The fixture servers record a request when their thread gets to it, which on a busy machine is after the page is gone.
    """
    deadline = time.monotonic() + seconds
    while page.evaluate("window.__fsOpenFetches || 0") and time.monotonic() < deadline:
        page.wait_for_timeout(10)


RENDERED = """() => Promise.race([
	new Promise(done => requestAnimationFrame(() => requestAnimationFrame(done))),
	new Promise(done => setTimeout(done, 1000))])"""


def rendered(page):
    """Wait for two frames: layout is done and the page's resize and media-query listeners have run."""
    page.evaluate(RENDERED)


_set_viewport_size = Page.set_viewport_size


def _resized(self, *args, **kwargs):
    # The new width reaches the page's listeners with the next frame; a measurement taken before that sees the old layout.
    _set_viewport_size(self, *args, **kwargs)
    try:
        rendered(self)
    except Exception:
        pass


Page.set_viewport_size = _resized


def sends(page):
    """`with sends(page): click()` returns once the server has answered the change that the action sends."""
    return page.expect_response(lambda response: response.request.method not in ("GET", "HEAD"))


def until(page, condition, seconds=10.0):
    """Wait for a condition that only the test can see (a record of the fixture server); the browser keeps running."""
    deadline = time.monotonic() + seconds
    while not condition():
        if time.monotonic() > deadline:
            raise AssertionError("the condition did not come true in time")
        page.wait_for_timeout(20)


@contextmanager
def renders_again(page):
    """`with renders_again(page): click()` returns once the page has been built anew (a save or Refresh) and has loaded.

    Without it the next step can act on the old forms a moment before they are replaced.
    """
    page.evaluate("() => { const old = document.querySelector('#content > *'); if (old) old.dataset.stale = ''; }")
    yield
    expect(page.locator("#content > [data-stale]")).to_have_count(0)
    expect(page.locator("#content[data-loading]")).to_have_count(0)


def signed_in(page):
    """Wait for the shell of a successful sign-in and for its first page (loaded or refused)."""
    expect(page.locator("html[data-signed-in]")).to_have_count(1)
    expect(page.locator("#content[data-loading]")).to_have_count(0)


def _watched_new_page(self, *args, **kwargs):
    return _watch(_new_page(self, *args, **kwargs))


def _watched_context_page(self, *args, **kwargs):
    return _watch(_context_page(self, *args, **kwargs))


def _checked_close(self, *args, **kwargs):
    problems = []
    try:
        if not self.is_closed():
            # The sweep judges a finished page: no stylesheet or data still on its way. That also keeps a late request out of
            # the next test's records.
            idle(self)
    except Exception:
        pass
    try:
        if not self.is_closed() and self.url.startswith("http"):
            rendered(self)
            problems = self.evaluate("window.__fsGrid ? window.__fsGrid() : []")
    except Exception:
        problems = []
    _close(self, *args, **kwargs)
    problems = list(problems) + ["CSP violation: " + text for text in getattr(self, "csp_violations", [])]
    if problems:
        raise AssertionError("page problems (grid, breadcrumb, icons, stray controls or CSP): " + "; ".join(problems))


Browser.new_page = _watched_new_page
BrowserContext.new_page = _watched_context_page
Page.close = _checked_close

SETTLE = """() => Promise.race([
	Promise.all(document.getAnimations().filter(item => item.playState === 'running'
		&& Number.isFinite(item.effect?.getComputedTiming().endTime)).map(item => item.finished.catch(() => null))),
	new Promise(done => setTimeout(done, 1000))])"""


def settle(page):
    """Wait until every finite CSS animation and transition on the page has finished (a modal's entry fade, a drawer's slide,
    a menu's fade), at most one second. Looping indicators such as the live dot are infinite and do not count."""
    page.evaluate(SETTLE)


_screenshot = Page.screenshot


def _settled_screenshot(self, *args, **kwargs):
    # A screenshot never captures an overlay half way through its entry motion (see-through modal, half-dimmed backdrop).
    try:
        if not self.is_closed() and self.url.startswith("http"):
            settle(self)
    except Exception:
        pass
    return _screenshot(self, *args, **kwargs)


Page.screenshot = _settled_screenshot


_select_option = Locator.select_option
_locator = Locator.locator
_to_have_value = LocatorAssertions.to_have_value


def _is_trigger(locator):
    return locator.evaluate_all("els => els.length === 1 && els[0].classList.contains('fs-select-trigger')")


def pick(locator, value):
    """Choose an option by its value (or its visible text) the way a person does: open the list and click it."""
    if locator.evaluate("e => e.tagName") == "SELECT":
        _select_option(locator, value)
        return
    locator.click()
    holder = locator.locator("xpath=..")
    popup = holder.locator(".fs-select-popup")
    popup.wait_for(state="visible")
    option = popup.locator(f'[role=option][data-value="{value}"]')
    if option.count() == 0:
        option = popup.get_by_role("option", name=value, exact=True)
    option.first.click()
    popup.wait_for(state="hidden")


def value_of(locator):
    """The value of the dropdown (or plain select)."""
    if locator.evaluate("e => e.tagName") == "SELECT":
        return locator.input_value()
    return locator.evaluate("e => e.nativeSelect.value")


def text_of(locator):
    """The text shown in the dropdown control."""
    return locator.inner_text().strip() if locator.evaluate("e => e.tagName") != "SELECT" else locator.evaluate("e => e.selectedOptions[0]?.text ?? ''")


def options_of(locator):
    """The option texts of the dropdown (or plain select), in order."""
    if locator.evaluate("e => e.tagName") == "SELECT":
        return locator.locator("option").all_text_contents()
    return locator.evaluate("e => [...e.nativeSelect.options].map(option => option.text)")


def option_text(locator, value):
    """The text of one option, by value."""
    return locator.evaluate("(e, v) => [...(e.nativeSelect ?? e).options].find(option => option.value === v)?.text", value)


# Existing tests call select_option and to_have_value on the control a label points at. For a dropdown that is the combobox button, so
# these two calls follow the person's path (open, click) and the native select's value instead of failing on a button.
def _select_option_for_dropdowns(self, value=None, **kwargs):
    try:
        self.first.wait_for(state="attached", timeout=5000)
    except Exception:
        return _select_option(self, value, **kwargs)
    if kwargs or not isinstance(value, str) or self.count() != 1:
        return _select_option(self, value, **kwargs)
    if _is_trigger(self):
        pick(self, value)
        return [value]
    if self.evaluate("e => e.classList.contains('fs-select-native')"):
        pick(_locator(self, "xpath=following-sibling::div[contains(@class,'fs-select')][1]/button"), value)
        return [value]
    return _select_option(self, value, **kwargs)


def _to_have_value_for_dropdowns(self, value, **kwargs):
    actual = Locator(self._impl_obj._actual_locator)
    try:
        actual.first.wait_for(state="attached", timeout=kwargs.get("timeout") or 5000)
    except Exception:
        return _to_have_value(self, value, **kwargs)
    if _is_trigger(actual):
        self._impl_obj._actual_locator = actual.locator("xpath=../preceding-sibling::select[1]")._impl_obj
    return _to_have_value(self, value, **kwargs)


Locator.select_option = _select_option_for_dropdowns
LocatorAssertions.to_have_value = _to_have_value_for_dropdowns
_input_value = Locator.input_value


# input_value() on the shared select's combobox button reads the native select behind it, which holds the value.
def _input_value_for_dropdowns(self, **kwargs):
    try:
        self.first.wait_for(state="attached", timeout=kwargs.get("timeout") or 5000)
    except Exception:
        return _input_value(self, **kwargs)
    if _is_trigger(self):
        return _input_value(_locator(self, "xpath=../preceding-sibling::select[1]"), **kwargs)
    return _input_value(self, **kwargs)


Locator.input_value = _input_value_for_dropdowns


# A test that lists the options of a dropdown asks for locator("option"); the options belong to the native select behind the button.
def _locator_for_dropdowns(self, selector, **kwargs):
    if isinstance(selector, str) and selector.startswith("option"):
        try:
            self.first.wait_for(state="attached", timeout=3000)
        except Exception:
            pass
    if isinstance(selector, str) and selector.startswith("option") and self.count() == 1 and _is_trigger(self):
        return _locator(_locator(self, "xpath=../preceding-sibling::select[1]"), selector, **kwargs)
    return _locator(self, selector, **kwargs)


Locator.locator = _locator_for_dropdowns


def german_texts():
    """Every English key of the German catalogues: core and each Optional Package (lang/<owner>/de_DE.json)."""
    import json
    from pathlib import Path
    root = Path(__file__).resolve().parents[3]
    keys = set()
    for pattern in ("freesense/src/usr/local/share/FreeSense/lang/*/de_DE.json",
                    "freesense-packages/*/FreeSense-pkg-*/files/usr/local/share/FreeSense/lang/*/de_DE.json"):
        for file in root.glob(pattern):
            keys |= set(json.loads(file.read_text(encoding="utf-8"))) - {"_meta"}
    return keys
