"""Dashboard ZFS and Storage widgets in Chromium (1.2 widgets/zfs.js and widgets/storage.js) against a fixture appliance.

Synthetic pool and file system readings in the shape of GET /api/v1/status/zfs and /api/v1/status/storage; the widget catalogue and the
scrub command descriptor come from the real PHP classes.
"""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
import copy
import unittest

from playwright.sync_api import expect
import ui_helpers  # noqa: F401  (installs the form-grid sweep; see ui_helpers.py)

from advanced_fixture import AdvancedBrowserCase
from test_dashboard import CATALOGUE, LAYOUT, Fixture as DashboardFixture

SCRUB = "/api/v1/status/zfs/scrub"


def device(name, state, depth, cksum=0):
    return {"name": name, "state": state, "read_errors": 0, "write_errors": 0, "checksum_errors": cksum, "depth": depth, "note": None}


def pool(health="ONLINE", scrub_state="finished"):
    degraded = health != "ONLINE"
    return {"name": "FreeSense", "size": 6979321856, "allocated": 492603904, "free": 6486717952, "fragmentation": 3, "health": health,
            "capacity_percent": 7.1, "status": "One or more devices could not be opened." if degraded else None, "action": None,
            "scan": "scrub repaired 0B in 00:00:04 with 0 errors on Fri Nov 27 17:45:46 2026",
            "scrub": {"kind": "scrub", "state": scrub_state, "percent": 100.0 if scrub_state == "finished" else 42.0, "errors": 0, "endedAt": 1795801546},
            "errors": "No known data errors", "device_errors": 3 if degraded else 0,
            "devices": [device("FreeSense", health, 0), device("mirror-0", health, 1), device("da0p3", "ONLINE", 2, 3 if degraded else 0),
                        device("da1p2", "UNAVAIL" if degraded else "ONLINE", 2)]}


class Fixture(DashboardFixture):
    def do_GET(self):
        if self.path == "/api/v1/forms" and self.headers.get("Authorization") == "Bearer fixture-key":
            reads = {"systemInfo": {"path": "/api/v1/system/info"}, "systemMetrics": {"path": "/api/v1/status/system"},
                     "zfsStatus": {"path": "/api/v1/status/zfs"}, "storageStatus": {"path": "/api/v1/status/storage"}}
            self.reply(200, {"data": {"operations": self.server.descriptors if self.server.writable else {}, "reads": reads}})
            return
        super().do_GET()

    def read(self, path):
        route = path.split("?")[0]
        if route == "/api/v1/status/zfs":
            if not self.server.state["zfs"]:
                return {"zfs_active": False, "pools": [], "boot_environment": None}
            return {"zfs_active": True, "pools": [copy.deepcopy(self.server.state["pool"])],
                    "boot_environment": {"supported": True, "count": 2, "current": "update-20261127-180535", "pending": False}}
        if route == "/api/v1/status/storage":
            gib = 1 << 30
            return {"disks": [{"device": "FreeSense/ROOT/default", "type": "zfs", "total_bytes": 6 * gib, "used_bytes": gib // 2, "mount": "/"},
                              {"device": "FreeSense/var/log", "type": "zfs", "total_bytes": 6 * gib - gib // 2, "used_bytes": 1 << 20, "mount": "/var/log"},
                              {"device": "/dev/gpt/efiboot0", "type": "msdosfs", "total_bytes": 260 << 20, "used_bytes": 1 << 20, "mount": "/boot/efi"}],
                    "swap": {"total_bytes": gib, "used_bytes": 0}}
        return super().read(path)

    def write(self, command, path, body):
        if command == "scrubZfsPool":
            self.server.state["pool"]["scrub"]["state"] = "running"
            self.ok({"message": "The scrub started."})
            return
        super().write(command, path, body)


def state():
    def row(ident, kind, **extra):
        settings = {key: spec["default"] for key, spec in CATALOGUE[kind].get("settings", {}).items()}
        return {"id": ident * 32, "type": kind, "size": CATALOGUE[kind]["size"], "collapsed": False} | settings | extra
    return {"counter": 1, "reads": 0, "zfs": True, "pool": pool(), "widgets": [row("a", "zfs", size="md"), row("b", "storage")]}


class DashboardStorageBrowserTests(AdvancedBrowserCase):
    handler = Fixture
    enums = ["FreeSense\\Http\\DashboardForm", "FreeSense\\Http\\Update\\ZfsPoolForm"]
    pages = {"/dashboard"}
    commands = {LAYOUT: "saveDashboardLayout", LAYOUT + "/reset": "resetDashboardLayout", SCRUB: "scrubZfsPool"}
    permissions = {"dashboard": True}
    name = "dashboard-storage"

    def setUp(self):
        self.server.state = state()
        self.server.session_extra = {}
        super().setUp()

    def card(self, title):
        return self.page.get_by_role("article", name=title, exact=True)

    def test_zfs_widget_shows_pool_health_scrub_devices_and_boot_environment(self):
        self.sign_in("/dashboard")
        card = self.card("ZFS")
        expect(card.locator("[data-pool=FreeSense]")).to_have_attribute("data-health", "ONLINE")
        expect(card).to_contain_text("6 GiB free")
        expect(card).to_contain_text("3% fragmented")
        expect(card).to_contain_text("0 errors")
        expect(card.locator(".fs-zfs-scan")).to_contain_text("Last scrub:")
        expect(card.locator("tbody tr")).to_have_count(3)
        expect(card.locator(".fs-zfs-be")).to_have_text("Boot environment: update-20261127-180535")
        self.page.screenshot(path=None) if False else None

    def test_degraded_pool_is_flagged_with_the_missing_device(self):
        self.server.state["pool"] = pool("DEGRADED")
        self.sign_in("/dashboard")
        card = self.card("ZFS")
        expect(card.locator("[data-pool=FreeSense]")).to_have_attribute("data-health", "DEGRADED")
        expect(card.locator(".fs-wtag--warn")).to_have_text("DEGRADED")
        expect(card.locator("tr[data-state=UNAVAIL]")).to_contain_text("da1p2")
        expect(card.locator(".fs-zfs-status")).to_have_text("One or more devices could not be opened.")
        expect(card).to_contain_text("3 errors")

    def test_scrub_now_confirms_and_sends_the_pool(self):
        self.sign_in("/dashboard")
        questions = []
        self.page.on("dialog", lambda d: (questions.append(d.message), d.accept()))
        self.card("ZFS").get_by_role("button", name="Scrub now FreeSense").click()
        expect(self.card("ZFS").locator(".fs-zfs-scan")).to_contain_text("Scrub running")
        self.assertEqual(questions, ["Scrub this pool now? The scrub reads every block and slows disk access until it finishes."])
        put = [p for p in self.server.puts if p["command"] == "scrubZfsPool"][-1]
        self.assertEqual((put["path"], put["body"]), (SCRUB, {"pool": "FreeSense"}))
        expect(self.card("ZFS").get_by_role("button", name="Scrub now FreeSense")).to_have_count(0)

    def test_without_the_scrub_grant_there_is_no_scrub_button(self):
        self.server.writable = False
        self.sign_in("/dashboard")
        expect(self.card("ZFS").locator("[data-pool=FreeSense]")).to_be_visible()
        expect(self.card("ZFS").get_by_role("button", name="Scrub now FreeSense")).to_have_count(0)

    def test_ufs_system_says_it_does_not_use_zfs(self):
        self.server.state["zfs"] = False
        self.sign_in("/dashboard")
        expect(self.card("ZFS")).to_contain_text("This system does not use ZFS.")

    def test_storage_widget_lists_distinct_file_systems_and_swap(self):
        self.sign_in("/dashboard")
        card = self.card("Storage")
        expect(card.locator("li")).to_have_count(3)
        expect(card.locator("li").nth(0)).to_contain_text("/")
        expect(card.locator("li").nth(1)).to_contain_text("/boot/efi")
        expect(card.locator("li").nth(2)).to_contain_text("Swap")
        expect(card.locator("[role=progressbar]")).to_have_count(3)


if __name__ == "__main__":
    unittest.main()
