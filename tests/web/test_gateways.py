"""System > Routing > Gateways and the gateway editor in Chromium against a fixture appliance (synthetic data, real PHP command descriptors)."""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
import unittest

from playwright.sync_api import expect
import ui_helpers  # noqa: F401  (installs the form-grid sweep; see ui_helpers.py)

from advanced_fixture import AdvancedBrowserCase, AdvancedFixture

LIST = "/system/routing/gateways"
EDIT = LIST + "/edit"
API = "/api/v1/routing/gateways"
GATEWAY = "a" * 32


def fresh_state():
    return {"counter": 1, "rows": [{"id": GATEWAY, "name": "Probe_One", "role": "lan", "address": "192.0.2.2", "enabled": True,
                                    "monitor": "192.0.2.99", "latencyhigh": 300, "weight": 3, "description": "Monitored"}],
            "selection": {"defaultgw4": "", "defaultgw6": ""}}


class Fixture(AdvancedFixture):
    def read(self, path):
        s = self.server.state
        if path == API + "/edit":
            return {"revision": self.revision, "row": None, "choices": {"lan": "em0", "wan": "em1"}}
        if path == API + "/edit/" + GATEWAY:
            return {"revision": self.revision, "row": s["rows"][0], "choices": {"lan": "em0", "wan": "em1"}}
        if path == API:
            return {"revision": self.revision, "rows": s["rows"], "confirmed": {"active": "0" * 64, "can_rollback": False, "pending": False},
                    "defaults": [{"id": "wan4", "name": "WAN default IPv4", "role": "wan", "address": "198.51.100.254", "enabled": True}],
                    "defaultSelection": s["selection"], "defaultChoices": {"4": ["Probe_One"], "6": []}}
        return None

    def write(self, command, path, body):
        if command == "saveDefaultGateways":
            self.server.state["selection"] = {"defaultgw4": body["defaultgw4"], "defaultgw6": body["defaultgw6"]}
            self.ok({})
        elif body.get("monitor") == "192.0.2.1":
            self.fail(422, "invalid_fields", "Check the highlighted fields.", {"monitor": "The monitor address belongs to this firewall."})
        else:
            self.ok({"id": "b" * 32})


class GatewayBrowserTests(AdvancedBrowserCase):
    handler = Fixture
    enums = ["FreeSense\\Http\\Routing\\StaticRoutingForm"]
    pages = {LIST, EDIT, EDIT + "/" + GATEWAY}
    commands = {API: "createGateway", API + "/edit": "editGateway", API + "/default": "saveDefaultGateways"}
    permissions = {"gateways": True, "gatewayEditor": True}
    name = "gateways"

    def setUp(self):
        self.server.state = fresh_state()
        super().setUp()

    def open_editor(self, path=EDIT):
        self.sign_in(path)
        expect(self.page.locator("#page-title")).to_have_text("Edit gateway")
        expect(self.page.get_by_label("Name", exact=True)).to_be_visible()

    def test_panels_labels_defaults_and_closed_advanced_panels(self):
        self.open_editor()
        expect(self.page.locator("[data-panel-title]")).to_have_text(["Gateway", "Monitoring", "Thresholds", "Probe timing"])
        expect(self.page.locator("details[data-form-panel] > summary")).to_have_text(["Gateway", "Monitoring", "Thresholds", "Probe timing"])
        panels = self.page.locator("details[data-form-panel]")
        self.assertEqual(panels.evaluate_all("els => els.map(e => e.open)"), [True, True, False, False])
        for label in ["Interface", "Address family", "Name", "Gateway", "Weight", "Description", "Monitor IP", "Disable gateway monitoring",
                      "Disable gateway monitoring action", "Mark gateway as down", "Do not add a route for the monitor IP", "State killing on failure"]:
            expect(self.page.get_by_label(label, exact=True)).to_be_visible()
        # The closed panels hold the pinned defaults and still belong to the form.
        for label, value in [("Latency from", "200"), ("Latency to", "500"), ("Loss from", "10"), ("Loss to", "20"), ("Probe interval", "500"),
                             ("Loss interval", "2000"), ("Time period", "60000"), ("Alert interval", "1000"), ("Data payload", "1")]:
            expect(self.page.get_by_label(label, exact=True)).to_have_value(value)
        self.page.locator("summary", has_text="Thresholds").click()
        self.page.locator("summary", has_text="Probe timing").click()
        self.shot("editor")

    def test_save_sends_every_option_and_the_closed_panels(self):
        self.open_editor()
        self.page.get_by_label("Name", exact=True).fill("Upstream_Two")
        self.page.get_by_label("Gateway", exact=True).fill("192.0.2.3")
        self.page.get_by_label("Monitor IP", exact=True).fill("192.0.2.77")
        self.page.get_by_label("Mark gateway as down", exact=True).check()
        self.page.locator("summary", has_text="Probe timing").click()
        self.page.get_by_label("Probe interval", exact=True).fill("250")
        self.page.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.locator("#page-title")).to_have_text("Gateways")
        put = self.server.puts[-1]
        self.assertEqual(put["command"], "createGateway")
        body = put["body"]
        self.assertEqual((body["name"], body["address"], body["monitor"], body["force_down"], body["interval"]),
                         ("Upstream_Two", "192.0.2.3", "192.0.2.77", True, 250))
        self.assertEqual((body["ipprotocol"], body["latencyhigh"], body["time_period"], body["gw_down_kill_states"], body["monitor_disabled"]),
                         ("inet", 500, 60000, "", False))

    def test_ordering_is_checked_in_the_browser_and_a_server_error_shows_at_its_field(self):
        self.open_editor()
        self.page.get_by_label("Name", exact=True).fill("Upstream_Two")
        self.page.get_by_label("Gateway", exact=True).fill("192.0.2.3")
        self.page.locator("summary", has_text="Thresholds").click()
        self.page.get_by_label("Latency to", exact=True).fill("100")
        self.page.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.get_by_label("Latency to", exact=True)).to_have_attribute("aria-invalid", "true")
        self.assertEqual(self.server.puts, [])
        self.page.get_by_label("Latency to", exact=True).fill("500")
        self.page.get_by_label("Monitor IP", exact=True).fill("192.0.2.1")
        self.page.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.locator('[data-error-for="monitor"]')).to_have_text("The monitor address belongs to this firewall.")

    def test_edit_shows_saved_values_and_the_list_shows_the_monitor_ip(self):
        self.open_editor(EDIT + "/" + GATEWAY)
        expect(self.page.get_by_label("Monitor IP", exact=True)).to_have_value("192.0.2.99")
        expect(self.page.get_by_label("Latency to", exact=True)).to_have_value("300")
        expect(self.page.get_by_label("Latency from", exact=True)).to_have_value("200")
        expect(self.page.get_by_label("Weight", exact=True)).to_have_value("3")
        self.sign_in(LIST)
        expect(self.page.locator("#page-title")).to_have_text("Gateways")
        expect(self.page.locator("th", has_text="Monitor IP")).to_be_visible()
        expect(self.page.get_by_role("cell", name="192.0.2.99", exact=True)).to_be_visible()
        self.assertEqual(self.page.locator("th").all_inner_texts().count("Weight"), 0)

    def test_default_gateway_selection(self):
        self.sign_in(LIST)
        expect(self.page.locator("#page-title")).to_have_text("Gateways")
        select = self.page.get_by_label("Default gateway IPv4", exact=True)
        expect(select).to_be_visible()
        self.assertEqual(self.page.get_by_label("Default gateway IPv6", exact=True).locator("option").all_inner_texts(), ["Automatic"])
        select.select_option("Probe_One")
        self.page.get_by_role("button", name="Save", exact=True).first.click()
        expect(self.page.locator("#feedback")).to_contain_text("Default gateway saved")
        self.assertEqual(self.server.puts[-1]["body"]["defaultgw4"], "Probe_One")
        self.assertEqual(self.server.puts[-1]["body"]["defaultgw6"], "")
        expect(self.page.get_by_role("cell", name="IPv4", exact=True)).to_have_count(2)

    def test_no_horizontal_overflow_on_a_phone(self):
        self.page.set_viewport_size({"width": 360, "height": 800})
        self.open_editor()
        self.page.locator("summary", has_text="Thresholds").click()
        self.assertLessEqual(self.page.evaluate("document.documentElement.scrollWidth"), 360)


if __name__ == "__main__":
    unittest.main()
