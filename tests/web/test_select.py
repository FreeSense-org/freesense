"""The shared dropdown (assets/shared/select.js) in Chromium. Static assets only; every value is synthetic.

A native <select> stays in the form as the source of the value; a combobox button and a listbox popup present it. These tests drive
the widget the way a person does (mouse, touch, keyboard) and check that the native select keeps agreeing: value, change events,
validation state, disabled, form reset and programmatic changes.
"""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
import os
import re
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

from playwright.sync_api import expect, sync_playwright
import ui_helpers  # noqa: F401  (installs the form-grid sweep; see ui_helpers.py)

ASSETS = Path(__file__).resolve().parents[2] / "src/usr/local/www/assets"
EVIDENCE = Path(__file__).resolve().parents[5] / "test-lab/freesense20-ui/base/polish"
ZONES = "".join(f'<option value="Zone/City{n:03}">Zone/City{n:03}</option>' for n in range(1, 61))
PAGE = f"""<!doctype html><html data-bs-theme="dark" data-accent="coral" lang="en"><head><meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="stylesheet" href="/assets/third-party/bootstrap/bootstrap.min.css">
<link rel="stylesheet" href="/assets/shell/fonts.css">
<link rel="stylesheet" href="/assets/third-party/fontawesome/css/all.min.css">
<link rel="stylesheet" href="/assets/shell/theme.css">
<link rel="stylesheet" href="/assets/shell/app.css">
<link rel="stylesheet" href="/assets/shell/appearance.css"></head><body><main>
<form id=f><fieldset data-form-panel><legend data-panel-header>Choices</legend>
<div data-field><label for=fruit>Fruit</label><select id=fruit name=fruit class="form-control">
<option value=apple>Apple</option><option value=banana selected>Banana</option><option value=cherry disabled>Cherry (sold out)</option>
<option value=citrus>Citrus</option><option value=date>Date</option></select></div>
<div data-field><label for=kind>Kind</label><select id=kind name=kind class="form-control">
<optgroup label="Soft"><option value=a>Plum</option><option value=b>Peach</option></optgroup>
<optgroup label="Hard"><option value=c>Apple</option><option value=d>Pear</option></optgroup></select></div>
<div data-field><label for=zone>Timezone</label><select id=zone name=zone class="form-control">{ZONES}</select></div>
<div data-field><label for=locked>Locked</label><select id=locked name=locked class="form-control" disabled><option>Fixed</option></select></div>
<div data-field><label for=bad>Checked</label><select id=bad name=bad class="form-control"><option value=x>X</option><option value=y>Y</option></select></div>
</fieldset><button type=reset id=reset>Reset</button></form>
<div style="height:60rem"></div>
<div data-field style="display:block"><label for=low>Low</label><select id=low name=low class="form-control"><option value=1>One</option><option value=2>Two</option><option value=3>Three</option></select></div>
<dialog id=dlg style="width:30rem"><form method=dialog><div data-field style="display:block"><label for=modal>In a modal</label>
<select id=modal name=modal class="form-control"><option value=1>First</option><option value=2>Second</option></select></div></form></dialog>
<script>window.changes = []; document.addEventListener('change', e => window.changes.push(e.target.name + '=' + e.target.value));</script>
<script type=module>import {{watchSelects}} from '/assets/shared/select.js'; watchSelects(document); window.ready = true;</script>
</main></body></html>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path.startswith("/assets/"):
            path = ASSETS / self.path[len("/assets/"):].split("?")[0]
            if not path.is_file():
                self.send_error(404)
                return
            kinds = {".js": "text/javascript", ".css": "text/css", ".woff2": "font/woff2", ".ttf": "font/ttf"}
            body, kind = path.read_bytes(), kinds.get(path.suffix, "application/octet-stream")
        else:
            body, kind = PAGE.encode(), "text/html; charset=utf-8"
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class SelectTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.engine = sync_playwright().start()
        channel = os.environ.get("FREESENSE_BROWSER_CHANNEL", "chrome" if os.name == "nt" else None)
        cls.browser = cls.engine.chromium.launch(channel=channel)
        EVIDENCE.mkdir(parents=True, exist_ok=True)

    @classmethod
    def tearDownClass(cls):
        cls.browser.close()
        cls.engine.stop()
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        self.page = self.browser.new_page(viewport={"width": 1100, "height": 800})
        self.errors = []
        self.page.on("pageerror", lambda error: self.errors.append(str(error)))
        self.page.goto(f"http://127.0.0.1:{self.server.server_port}/")
        self.page.wait_for_function("window.ready === true")

    def tearDown(self):
        self.page.close()
        self.assertEqual(self.errors, [])

    def box(self, label):
        return self.page.get_by_label(label, exact=True)

    def value(self, name):
        return self.page.evaluate("n => document.querySelector(`select[name=${n}]`).value", name)

    def changes(self):
        return self.page.evaluate("window.changes")

    def popup(self):
        return self.page.locator(".fs-select-popup:not([hidden])")

    def test_every_select_is_enhanced_and_the_native_one_stays_the_source(self):
        fruit = self.box("Fruit")
        expect(fruit).to_have_attribute("role", "combobox")
        expect(fruit).to_have_text("Banana")
        self.assertEqual(self.value("fruit"), "banana")
        self.assertTrue(self.page.evaluate("getComputedStyle(document.querySelector('#fruit')).display === 'none'"))
        self.assertEqual(self.page.locator("label[for=fruit]").count(), 0)  # the label belongs to the visible control now
        self.assertEqual(self.page.get_by_role("combobox", name="Fruit", exact=True).count(), 1)

    def test_click_opens_marks_the_selected_option_and_chooses(self):
        fruit = self.box("Fruit")
        fruit.click()
        expect(fruit).to_have_attribute("aria-expanded", "true")
        banana = self.page.get_by_role("option", name="Banana", exact=True)
        expect(banana).to_have_attribute("aria-selected", "true")
        expect(banana.locator(".fs-select-check i")).to_be_visible()
        expect(self.page.get_by_role("option", name="Apple", exact=True).locator(".fs-select-check i")).to_be_hidden()
        self.assertEqual(self.page.evaluate("document.querySelector('.fs-select[data-open]') !== null"), True)
        up = self.page.evaluate("getComputedStyle(document.querySelector('#fruit-trigger'), '::after').borderBottomWidth")
        self.assertNotEqual(up, "0px")  # the chevron points up while open
        self.page.get_by_role("option", name="Date", exact=True).click()
        expect(fruit).to_have_text("Date")
        expect(fruit).to_have_attribute("aria-expanded", "false")
        self.assertEqual(self.value("fruit"), "date")
        self.assertEqual(self.changes(), ["fruit=date"])
        expect(self.page.locator("#fruit ~ .fs-select [role=status]")).to_have_text("Date selected")

    def test_keyboard_arrows_home_end_enter_escape_and_type_ahead(self):
        fruit = self.box("Fruit")
        fruit.focus()
        self.page.keyboard.press("ArrowDown")
        expect(fruit).to_have_attribute("aria-expanded", "true")
        active = lambda: self.page.evaluate("document.getElementById(document.activeElement.getAttribute('aria-activedescendant')).textContent.trim()")
        self.assertEqual(active(), "Banana")
        self.page.keyboard.press("ArrowDown")  # Cherry is disabled and skipped
        self.assertEqual(active(), "Citrus")
        self.page.keyboard.press("End")
        self.assertEqual(active(), "Date")
        self.page.keyboard.press("Home")
        self.assertEqual(active(), "Apple")
        self.page.keyboard.press("Escape")
        expect(fruit).to_have_attribute("aria-expanded", "false")
        expect(fruit).to_be_focused()
        self.assertEqual(self.value("fruit"), "banana")
        self.assertEqual(self.changes(), [])
        self.page.keyboard.press("Enter")
        self.page.keyboard.press("ArrowUp")
        self.page.keyboard.press("Enter")
        self.assertEqual(self.value("fruit"), "apple")
        self.page.keyboard.type("ci")  # type-ahead on the closed control selects like a native select
        self.assertEqual(self.value("fruit"), "citrus")
        self.assertEqual(self.changes(), ["fruit=apple", "fruit=citrus"])

    def test_disabled_option_cannot_be_chosen_and_groups_have_headings(self):
        self.box("Fruit").click()
        cherry = self.page.get_by_role("option", name="Cherry (sold out)")
        expect(cherry).to_have_attribute("aria-disabled", "true")
        cherry.click(force=True)
        self.assertEqual(self.value("fruit"), "banana")
        self.page.keyboard.press("Escape")
        self.box("Kind").click()
        groups = self.page.get_by_role("listbox").get_by_role("group")
        expect(groups).to_have_count(2)
        expect(self.page.get_by_role("group", name="Hard")).to_be_visible()
        expect(self.page.get_by_role("group", name="Soft").get_by_role("option")).to_have_text(["Plum", "Peach"])

    def test_long_list_is_searchable_and_scrolls(self):
        zone = self.box("Timezone")
        zone.click()
        search = self.page.get_by_role("combobox", name="Search")
        expect(search).to_be_focused()
        self.assertGreater(self.page.evaluate("document.querySelector('.fs-select-popup:not([hidden]) .fs-select-list').scrollHeight"),
                           self.page.evaluate("document.querySelector('.fs-select-popup:not([hidden]) .fs-select-list').clientHeight"))
        search.fill("city04")
        expect(self.popup().get_by_role("option")).to_have_count(10)
        self.assertTrue(self.page.evaluate("document.querySelector('#zone-trigger').getAttribute('aria-controls') !== null"))
        search.fill("nothing like this")
        expect(self.popup().get_by_text("No matches", exact=True)).to_be_visible()
        search.fill("city057")
        self.page.keyboard.press("Enter")
        self.assertEqual(self.value("zone"), "Zone/City057")
        expect(zone).to_have_text("Zone/City057")
        zone.click()
        expect(self.page.get_by_role("combobox", name="Search")).to_have_value("")  # a new opening starts unfiltered
        expect(self.page.get_by_role("option", name="Zone/City057")).to_have_attribute("aria-selected", "true")

    def test_short_lists_have_no_search(self):
        self.box("Fruit").click()
        expect(self.page.get_by_role("combobox", name="Search")).to_have_count(0)

    def test_outside_click_closes_and_only_one_list_is_open(self):
        self.box("Fruit").click()
        self.box("Kind").click()
        expect(self.box("Fruit")).to_have_attribute("aria-expanded", "false")
        expect(self.box("Kind")).to_have_attribute("aria-expanded", "true")
        self.page.mouse.click(5, 5)
        expect(self.box("Kind")).to_have_attribute("aria-expanded", "false")
        self.assertEqual(self.changes(), [])

    def test_opens_upward_when_there_is_no_room_below(self):
        low = self.box("Low")
        low.scroll_into_view_if_needed()
        self.page.evaluate("window.scrollTo(0, document.body.scrollHeight)")
        low.click()
        popup = self.popup()
        expect(popup).to_be_visible()
        trigger_box, popup_box = low.bounding_box(), popup.bounding_box()
        if popup_box["y"] < trigger_box["y"]:
            self.assertLessEqual(popup_box["y"] + popup_box["height"], trigger_box["y"] + 1)
        self.page.set_viewport_size({"width": 1100, "height": 300})
        self.page.keyboard.press("Escape")
        self.page.evaluate("window.scrollTo(0, document.body.scrollHeight)")
        low.click()
        popup_box, trigger_box = self.popup().bounding_box(), low.bounding_box()
        self.assertEqual(self.popup().get_attribute("data-placement"), "up")
        self.assertLessEqual(popup_box["y"] + popup_box["height"], trigger_box["y"] + 1)
        self.assertGreaterEqual(popup_box["y"], 0)

    def test_works_inside_a_modal_dialog_and_escape_closes_only_the_list(self):
        self.page.evaluate("document.getElementById('dlg').showModal()")
        modal = self.box("In a modal")
        modal.click()
        popup = self.popup()
        expect(popup).to_be_visible()
        self.assertTrue(self.page.evaluate("document.elementFromPoint(%d, %d).closest('.fs-select-popup') !== null" % (
            popup.bounding_box()["x"] + 20, popup.bounding_box()["y"] + 10)))
        self.page.keyboard.press("Escape")
        expect(popup).to_be_hidden()
        self.assertTrue(self.page.evaluate("document.getElementById('dlg').open"))
        modal.click()
        self.page.get_by_role("option", name="Second", exact=True).click()
        self.assertEqual(self.value("modal"), "2")
        self.assertTrue(self.page.evaluate("document.getElementById('dlg').open"))
        self.page.screenshot(path=EVIDENCE / "dropdown-in-modal.png")

    def test_validation_state_is_mirrored_and_native_changes_are_followed(self):
        bad = self.box("Checked")
        self.page.evaluate("() => { const s = document.getElementById('bad'); s.setAttribute('aria-invalid', 'true'); s.classList.add('is-invalid'); }")
        expect(bad).to_have_attribute("aria-invalid", "true")
        expect(bad).to_have_class(re.compile("is-invalid"))
        self.page.wait_for_timeout(400)  # the border colour transitions
        red = self.page.evaluate("getComputedStyle(document.querySelector('#bad-trigger')).borderTopColor")
        self.assertEqual(red, self.page.evaluate("(() => { const p = document.createElement('p'); p.style.color = 'var(--danger)'; document.body.append(p); return getComputedStyle(p).color; })()"))
        self.page.evaluate("() => { const s = document.getElementById('bad'); s.removeAttribute('aria-invalid'); s.classList.remove('is-invalid'); }")
        expect(bad).not_to_have_attribute("aria-invalid", "true")
        self.page.evaluate("document.getElementById('bad').value = 'y'")
        expect(bad).to_have_text("Y")
        self.page.evaluate("document.getElementById('bad').add(new Option('Z', 'z'))")
        bad.click()
        expect(self.page.get_by_role("option", name="Z", exact=True)).to_be_visible()
        self.page.keyboard.press("Escape")
        self.page.evaluate("document.getElementById('bad').selectedIndex = 0")
        expect(bad).to_have_text("X")
        self.page.get_by_role("option", name="X").count()
        self.page.evaluate("document.getElementById('bad').value = 'y'")
        self.page.locator("#reset").click()
        expect(bad).to_have_text("X")

    def test_disabled_select_cannot_open(self):
        locked = self.box("Locked")
        expect(locked).to_be_disabled()
        locked.click(force=True)
        expect(self.page.locator(".fs-select-popup:not([hidden])")).to_have_count(0)
        self.page.evaluate("document.getElementById('fruit').disabled = true")
        expect(self.box("Fruit")).to_be_disabled()
        self.page.evaluate("document.getElementById('fruit').disabled = false")
        expect(self.box("Fruit")).to_be_enabled()

    def test_accents_and_modes_colour_the_selected_row(self):
        for mode in ("dark", "light"):
            for accent in ("coral", "blue", "teal", "green", "violet", "amber"):
                self.page.evaluate("([m, a]) => { document.documentElement.dataset.bsTheme = m; document.documentElement.dataset.mode = m; document.documentElement.dataset.accent = a; }", [mode, accent])
                fruit = self.box("Fruit")
                fruit.click()
                accent_colour = self.page.evaluate("getComputedStyle(document.documentElement).getPropertyValue('--accent')")
                self.assertTrue(accent_colour)
                selected = self.page.get_by_role("option", name="Banana", exact=True)
                self.assertEqual(selected.evaluate("e => getComputedStyle(e).color"),
                                 self.page.evaluate("(() => { const p = document.createElement('p'); p.style.color = 'var(--accent)'; document.body.append(p); const c = getComputedStyle(p).color; p.remove(); return c; })()"))
                if accent == "coral":
                    self.page.screenshot(path=EVIDENCE / f"dropdown-open-{mode}.png")
                self.page.keyboard.press("Escape")
        self.page.evaluate("document.documentElement.dataset.bsTheme = 'dark'")
        self.page.screenshot(path=EVIDENCE / "dropdown-closed.png")

    def test_timezone_search_screenshot(self):
        self.box("Timezone").click()
        self.page.get_by_role("combobox", name="Search").fill("city01")
        self.page.screenshot(path=EVIDENCE / "dropdown-timezone-search.png")


class TouchSelectTests(SelectTests):
    """Touch screen: tapping opens and chooses, and rows are finger-sized."""

    def setUp(self):
        self.context = self.browser.new_context(viewport={"width": 390, "height": 800}, has_touch=True, is_mobile=True)
        self.page = self.context.new_page()
        self.errors = []
        self.page.on("pageerror", lambda error: self.errors.append(str(error)))
        self.page.goto(f"http://127.0.0.1:{self.server.server_port}/")
        self.page.wait_for_function("window.ready === true")

    def tearDown(self):
        self.page.close()
        self.context.close()
        self.assertEqual(self.errors, [])

    def test_tap_chooses_with_finger_sized_rows(self):
        fruit = self.box("Fruit")
        fruit.tap()
        expect(fruit).to_have_attribute("aria-expanded", "true")
        row = self.page.get_by_role("option", name="Apple", exact=True)
        self.assertGreaterEqual(row.bounding_box()["height"], 44)
        popup = self.popup().bounding_box()
        self.assertGreaterEqual(popup["x"], 0)
        self.assertLessEqual(popup["x"] + popup["width"], 390)
        row.tap()
        self.assertEqual(self.value("fruit"), "apple")
        self.assertEqual(self.changes(), ["fruit=apple"])


for _name in [n for n in dir(TouchSelectTests) if n.startswith("test_") and n not in vars(TouchSelectTests)]:
    # The inherited desktop tests run in their own class; the touch class runs only its own checks.
    setattr(TouchSelectTests, _name, None)

if __name__ == "__main__":
    unittest.main()
