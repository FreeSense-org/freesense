"""Field-type addons (shared/field-types.js) inside settingsForm, in Chromium. Static assets only; the API is a stub that records
the submitted values. Every registered widget renders, accepts a valid value, rejects an invalid one with the shared message,
and round-trips its combined text value.
"""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
import json
import os
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

from playwright.sync_api import expect, sync_playwright
import ui_helpers  # noqa: F401  (installs the form-grid sweep; see ui_helpers.py)

ASSETS = Path(__file__).resolve().parents[2] / "src/usr/local/www/assets"
SHARED = "Enter a value in the specified network format."


def string(label, **extra):
    return {"type": "string", "label": label, "minBytes": 0, "maxBytes": 255, **extra}


FIELDS = {
    "address": string("Address", format="ip"),
    "v4": string("IPv4 address", format="ipv4"),
    "v6": string("IPv6 address", format="ipv6"),
    "network": string("Network", format="ipv4Cidr"),
    "network6": string("Network six", format="ipv6Cidr"),
    "mixed": string("Mixed network", format="ipCidr"),
    "mac": string("MAC", format="mac"),
    "host": string("Hostname", format="hostname"),
    "port": {"type": "integer", "label": "Port", "widget": "port", "min": 1, "max": 65535},
    "range": string("Port range", widget="portRange"),
    "alias": string("Alias", widget="alias"),
}
VALUES = {"address": "192.0.2.9", "v4": "192.0.2.1", "v6": "2001:db8::1", "mixed": "192.0.2.0/24", "host": "fw.example", "network": "10.0.0.0/24", "network6": "2001:db8::/48", "mac": "00:11:22:33:44:55",
          "range": "80:90", "port": 8080, "alias": "web"}
PAGE = """<!doctype html><html><body><main id=app></main><script type=module>
import {settingsForm} from '/assets/shared/settings-form.js';
window.submitted = [];
const descriptor = %s;
settingsForm(document.getElementById('app'), {operation: 'test.save', descriptor, values: %s, title: 'Test', submit: 'Save',
	api: {request: async (path, options) => { window.submitted.push(options.body); }}, signal: new AbortController().signal,
	saved: async () => {}});
</script></body></html>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path.startswith("/assets/"):
            path = ASSETS / self.path[len("/assets/"):]
            if path.is_file():
                body, kind = path.read_bytes(), "text/javascript; charset=utf-8"
            else:
                self.send_error(404)
                return
        else:
            descriptor = {"path": "/x", "method": "POST", "encoding": "json", "fields": FIELDS,
                          "suggestions": {"alias": {"web": "web servers", "dns": "dns servers"}}}
            body, kind = (PAGE % (json.dumps(descriptor), json.dumps(VALUES))).encode(), "text/html; charset=utf-8"
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class FieldTypes(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.engine = sync_playwright().start()
        channel = os.environ.get("FREESENSE_BROWSER_CHANNEL", "chrome" if os.name == "nt" else None)
        cls.browser = cls.engine.chromium.launch(channel=channel)

    @classmethod
    def tearDownClass(cls):
        cls.browser.close()
        cls.engine.stop()
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        self.page = self.browser.new_page()
        self.errors = []
        self.page.on("pageerror", lambda error: self.errors.append(str(error)))
        self.page.goto(f"http://127.0.0.1:{self.server.server_port}/")
        self.page.get_by_role("button", name="Save").wait_for()

    def tearDown(self):
        self.page.close()
        self.assertEqual(self.errors, [])

    def save(self):
        self.page.get_by_role("button", name="Save").click()

    def last(self):
        return self.page.evaluate("window.submitted.at(-1)")

    def error_for(self, name):
        return self.page.locator(f'[data-error-for="{name}"]')

    def test_renders_labels_and_round_trips_initial_values(self):
        for label in ["Address", "IPv4 address", "IPv6 address", "Network", "MAC", "Hostname", "Port", "Port range", "Alias", "Prefix length"]:
            expect(self.page.get_by_label(label, exact=True).first).to_be_visible()
        expect(self.page.locator("[data-input-group]")).to_have_count(4)
        self.save()
        self.page.wait_for_function("window.submitted.length === 1")
        sent = self.last()
        for name, value in VALUES.items():
            self.assertEqual(sent[name], value, name)

    def test_valid_values_are_combined_as_the_server_expects(self):
        self.page.get_by_label("Network", exact=True).fill("172.16.5.0")
        self.page.get_by_label("Prefix length").first.select_option("16")
        self.page.get_by_label("Network six", exact=True).fill("fd00:1::")
        self.page.get_by_label("Port range").fill("1000")
        self.page.get_by_label("Last port").fill("2000")
        self.page.get_by_label("MAC", exact=True).fill("AA:BB:CC:DD:EE:FF")
        self.page.get_by_label("Port", exact=True).fill("443")
        self.save()
        self.page.wait_for_function("window.submitted.length === 1")
        sent = self.last()
        self.assertEqual(sent["network"], "172.16.5.0/16")
        self.assertEqual(sent["network6"], "fd00:1::/48")
        self.assertEqual(sent["range"], "1000:2000")
        self.assertEqual(sent["mac"], "AA:BB:CC:DD:EE:FF")
        self.assertEqual(sent["port"], 443)

    def test_prefix_choices_follow_the_family(self):
        mixed = self.page.get_by_label("Mixed network", exact=True)
        prefix = self.page.locator('[aria-label="Prefix length"]').nth(2)
        mixed.fill("192.0.2.0")
        self.assertEqual(prefix.locator("option").count(), 33)
        mixed.fill("2001:db8::")
        self.assertEqual(prefix.locator("option").count(), 129)
        self.assertEqual(prefix.input_value(), "64")
        mixed.fill("2001:db8::")
        self.save()
        self.page.wait_for_function("window.submitted.length === 1")
        self.assertEqual(self.last()["mixed"], "2001:db8::/64")

    def test_typed_address_with_prefix_fills_the_select(self):
        network, six = self.page.get_by_label("Network", exact=True), self.page.get_by_label("Network six", exact=True)
        prefix = self.page.locator('[aria-label="Prefix length"]')
        network.fill("10.0.5.0/20")
        network.blur()
        self.assertEqual(network.input_value(), "10.0.5.0")
        self.assertEqual(prefix.nth(0).input_value(), "20")
        network.fill("10.0.0.0/99")
        network.blur()
        self.assertEqual(prefix.nth(0).input_value(), "32")
        six.fill("2001:db8::/48")
        six.blur()
        self.assertEqual(six.input_value(), "2001:db8::")
        self.assertEqual(prefix.nth(1).input_value(), "48")
        network.fill("10.0.0.0/24")
        six.fill("2001:db8::/x")
        six.blur()
        expect(self.error_for("network6")).to_have_text(SHARED)
        self.assertEqual(six.input_value(), "2001:db8::/x")
        six.fill("2001:db8::/48")
        self.save()
        self.page.wait_for_function("window.submitted.length === 1")
        self.assertEqual(self.last()["network"], "10.0.0.0/24")
        self.assertEqual(self.last()["network6"], "2001:db8::/48")

    def test_invalid_values_show_the_shared_message_and_mark_the_field(self):
        cases = [("Address", "address", "999.1.1.1"), ("IPv4 address", "v4", "2001:db8::1"), ("IPv6 address", "v6", "10.0.0.1"),
                 ("Network", "network", "10.0.0.300"), ("MAC", "mac", "00:11:22"), ("Hostname", "host", "bad_host!")]
        for label, name, value in cases:
            field = self.page.get_by_label(label, exact=True)
            good = field.input_value()
            field.fill(value)
            field.blur()
            expect(self.error_for(name)).to_have_text(SHARED)
            expect(field).to_have_attribute("aria-invalid", "true")
            self.assertIn(f"test.save-{name}-error", field.get_attribute("aria-describedby"))
            self.save()
            self.assertEqual(self.page.evaluate("window.submitted.length"), 0, name)
            expect(self.error_for(name)).to_have_text(SHARED)
            field.fill(good)
            field.blur()
            expect(field).not_to_have_attribute("aria-invalid", "true")

    def test_port_range_and_port_reject_out_of_range(self):
        first = self.page.get_by_label("Port range", exact=True)
        first.fill("90")
        self.page.get_by_label("Last port").fill("80")
        self.page.get_by_label("Last port").blur()
        expect(self.error_for("range")).to_have_text(SHARED)
        port = self.page.get_by_label("Port", exact=True)
        port.fill("70000")
        port.blur()
        expect(self.error_for("port")).to_have_text(SHARED)
        self.save()
        expect(self.error_for("port")).not_to_be_empty()
        self.assertEqual(self.page.evaluate("window.submitted.length"), 0)

    def test_alias_picker_lists_options_and_submits_the_choice(self):
        alias = self.page.get_by_label("Alias", exact=True)
        self.assertEqual(alias.locator("option").all_text_contents(), ["web servers", "dns servers"])
        alias.select_option("dns")
        self.save()
        self.page.wait_for_function("window.submitted.length === 1")
        self.assertEqual(self.last()["alias"], "dns")


if __name__ == "__main__":
    unittest.main()
