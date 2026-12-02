"""Firewall > NAT > NPt in Chromium against a fixture appliance (synthetic data, real PHP command descriptors)."""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
import os
import unittest
from pathlib import Path

from playwright.sync_api import expect
import ui_helpers  # noqa: F401  (installs the form-grid sweep; see ui_helpers.py)

from advanced_fixture import AdvancedBrowserCase, AdvancedFixture

EVIDENCE = Path(os.environ.get("FREESENSE_SHOTS") or Path(__file__).resolve().parents[5] / "test-lab/freesense20-nat-npt/web")
PAGE = "/firewall/nat/npt"
API = "/api/v1" + PAGE
MAPPINGS = [{"id": "a" * 32, "enabled": True, "internal": "fd00:1::/64", "external": "2001:db8:1::/64", "description": "Office prefix"},
            {"id": "b" * 32, "enabled": False, "internal": "fd00:2::/64", "external": "track:lan",
             "description": "A mapping with a long description that has to wrap inside its table cell"}]


class Fixture(AdvancedFixture):
    def read(self, path):
        if path.split("?")[0] == API:
            return {"revision": self.revision, "mappings": MAPPINGS}
        return None

    def write(self, command, path, body):
        self.ok({"id": "c" * 32})


class NptBrowserTests(AdvancedBrowserCase):
    handler = Fixture
    enums = ["FreeSense\\Http\\Firewall\\NptForm"]
    pages = {PAGE}
    commands = {API + "/create": "createNpt", API + "/edit": "editNpt", API + "/manage": "manageNpt", API + "/bulk": "bulkNpt"}
    permissions = {"npt": True, "nptEditor": True, "portForwards": True, "oneToOne": True, "nat": True}
    name = "nat-npt"

    def setUp(self):
        self.server.state = {"counter": 1}
        super().setUp()

    def no_overflow(self):
        self.assertLessEqual(self.page.evaluate("document.documentElement.scrollWidth - document.documentElement.clientWidth"), 0)

    def shot(self, name):
        EVIDENCE.mkdir(parents=True, exist_ok=True)
        self.page.screenshot(path=EVIDENCE / f"{name}.png", full_page=True)

    def test_list_shows_both_mappings_and_fits_a_phone(self):
        self.sign_in(PAGE)
        expect(self.page.get_by_role("cell", name="fd00:1::/64", exact=True)).to_be_visible()
        expect(self.page.get_by_role("cell", name="Delegated Prefix: LAN", exact=True)).to_be_visible()
        expect(self.page.get_by_role("button", name="Move up Office prefix", exact=True)).to_be_disabled()
        self.no_overflow()
        heading = self.page.get_by_role("columnheader", name="Actions", exact=True)
        actions = self.page.get_by_role("row").nth(1).locator("td").last
        expect(heading).to_have_css("position", "sticky")
        self.assertAlmostEqual(heading.bounding_box()["x"], actions.bounding_box()["x"], delta=1)
        self.shot("list-desktop")
        self.page.set_viewport_size({"width": 360, "height": 800})
        self.no_overflow()
        self.shot("list-mobile")

    def test_a_new_mapping_is_sent_with_its_prefixes(self):
        self.sign_in(PAGE)
        add = self.page.get_by_role("button", name="Add mapping", exact=True)
        expect(add.locator("i.fa-plus[aria-hidden=true]")).to_have_count(1)
        self.assertIn("theme-primary", add.get_attribute("class").split())
        add.click()
        dialog = self.page.locator("dialog[open]")
        expect(dialog).to_be_visible()
        dialog.get_by_label("Internal IPv6 prefix", exact=True).fill("fd00:3::/64")
        dialog.get_by_label("Destination IPv6 prefix", exact=True).fill("2001:db8:3::/64")
        self.shot("editor-desktop")
        with self.page.expect_response(lambda r: r.request.method == "PUT"):
            dialog.get_by_role("button", name="Create mapping", exact=True).click()
        sent = self.server.puts[-1]
        self.assertEqual((sent["command"], sent["body"]["internal"], sent["body"]["external"], sent["body"]["add_top"]),
                         ("createNpt", "fd00:3::/64", "2001:db8:3::/64", False))


if __name__ == "__main__":
    unittest.main()
