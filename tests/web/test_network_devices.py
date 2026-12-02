"""Interfaces > VLANs, QinQs, LAGGs, Bridges, GIFs, GREs and VXLANs in Chromium against a fixture appliance (synthetic data, real PHP
command descriptors)."""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
import re
import unittest

from playwright.sync_api import expect
import ui_helpers  # noqa: F401  (installs the form-grid sweep; see ui_helpers.py)

from advanced_fixture import EVIDENCE, AdvancedBrowserCase, AdvancedFixture

PORTS = [["em0", "em0 (52:54:00:00:00:01)"], ["em1", "em1 (52:54:00:00:00:02)"]]
TAGS = [["ctag", "C-Tag (0x8100)"], ["stag", "S-Tag (0x88A8)"]]
KINDS = {
    "vlans": {"title": "VLAN Interfaces", "singular": "VLAN", "columns": ["Interface", "VLAN tag", "Priority", "Description"],
              "choices": {"if": PORTS, "tag_type": TAGS},
              "values": {"if": "", "tag_type": "ctag", "tag": "", "pcp": "", "descr": ""},
              "rows": [{"id": "0", "name": "em0.10", "cells": ["em0", "10", "", "Guests"], "uses": ["interface OPT1"]},
                       {"id": "1", "name": "em1.20", "cells": ["em1", "20", "5", "Voice"], "uses": []}]},
    "qinqs": {"title": "QinQ Interfaces", "singular": "QinQ", "columns": ["Interface", "Tag", "QinQ members", "Description"],
              "choices": {"if": PORTS, "tag_type": TAGS},
              "values": {"if": "", "tag_type": "stag", "tag": "", "autogroup": False, "descr": "", "members": [""]},
              "rows": []},
    "laggs": {"title": "LAGG Interfaces", "singular": "LAGG", "columns": ["Members", "Protocol", "Description"], "rows": [],
              "choices": {"members": PORTS, "failovermaster": [["auto", "auto"], *PORTS]},
              "values": {"members": [], "proto": "none", "failovermaster": "auto", "lacptimeout": "slow", "lagghash": "l2,l3,l4", "descr": ""}},
    "bridges": {"title": "Bridge Interfaces", "singular": "bridge", "columns": ["Members", "Description"], "rows": [],
                "choices": {"proto": [["rstp", "RSTP"], ["stp", "STP"]]} | {name: [["lan", "LAN"], ["opt1", "Cameras"]] for name in
                            ("members", "span", "edge", "autoedge", "ptp", "autoptp", "static", "private", "stp")},
                "values": {"members": [], "descr": "", "maxaddr": "", "timeout": "", "span": [], "edge": [], "autoedge": [], "ptp": [], "autoptp": [],
                           "static": [], "private": [], "ip6linklocal": False, "enablestp": False, "proto": "rstp", "stp": [], "maxage": "",
                           "fwdelay": "", "hellotime": "", "priority": "", "holdcnt": "", "ports": []}},
    "gifs": {"title": "GIF Interfaces", "singular": "GIF", "columns": ["Parent", "Tunnel to ...", "Description"], "rows": [],
             "choices": {"if": [["wan", "WAN"], ["lan", "LAN"]]},
             "values": {"if": "", "remote-addr": "", "tunnel-local-addr": "", "tunnel-remote-addr": "", "tunnel-remote-net": "32",
                        "link1": False, "link2": False, "descr": ""}},
    "gres": {"title": "GRE Interfaces", "singular": "GRE", "columns": ["Parent", "Tunnel to ...", "Description"], "rows": [],
             "choices": {"if": [["wan", "WAN"]]},
             "values": {"if": "", "remote-addr": "", "tunnel-local-addr": "", "tunnel-remote-addr": "", "tunnel-remote-net": "32",
                        "tunnel-local-addr6": "", "tunnel-remote-addr6": "", "tunnel-remote-net6": "128", "link1": False, "descr": ""}},
    "vxlans": {"title": "VXLAN Interfaces", "singular": "VXLAN", "columns": ["Parent", "VNI", "Remote / Group", "Description"], "rows": [],
               "choices": {"if": [["lan", "LAN"]]},
               "values": {"if": "", "ipproto": "inet", "mode": "unicast", "vni": "", "remote-addr": "", "mcastgroup": "", "localport": "",
                          "remoteport": "", "ttl": "", "learn": True, "allowrule": False, "descr": ""}},
}


def definition(kind):
    return {"id": f"interfaces-{kind}", "path": f"/interfaces/{kind}", "title": {"vlans": "VLANs", "qinqs": "QinQs"}.get(kind, kind),
            "module": f"/assets/interfaces/{kind}.js", "subPaths": ["/edit", "/edit/{id}"], "menuSection": "Interfaces",
            "menuParent": "Assignments", "tabGroup": "interfaces", "allowed": {"read": True, "edit": True}}


class Fixture(AdvancedFixture):
    def read(self, path):
        match = re.match(r"^/api/v1/interfaces/(\w+)(/edit(?:/(\d+))?)?(?:\?.*)?$", path)
        if not match or match[1] not in KINDS:
            return None
        kind = KINDS[match[1]]
        data = {"revision": self.revision, "title": kind["title"], "singular": kind["singular"]}
        if match[2]:
            values = dict(kind["values"])
            if match[3] is not None:
                row = kind["rows"][int(match[3])]
                values.update({"if": row["cells"][0], "tag": row["cells"][1], "pcp": row["cells"][2], "descr": row["cells"][3]})
            return data | {"id": match[3], "values": values, "choices": kind["choices"], "name": ""}
        return data | {"columns": kind["columns"], "rows": kind["rows"]}

    def write(self, command, path, body):
        if command == "createVlan" and body["tag"] == "10":
            self.fail(422, "validation_failed", "Check the fields.", {"tag": "A VLAN with the tag 10 is already defined on this interface."})
            return
        self.ok({"id": "2", "native": "current", "message": ""})


class NetworkDeviceBrowserTests(AdvancedBrowserCase):
    handler = Fixture
    enums = [f"FreeSense\\Http\\Interfaces\\{word}Form" for word in ("Vlan", "Qinq", "Lagg", "Bridge", "Gif", "Gre", "Vxlan")]
    pages = {"/interfaces/vlans/edit/1"} | {f"/interfaces/{kind}{suffix}" for kind in KINDS for suffix in ("", "/edit")}
    commands = {f"/api/v1/interfaces/{kind}{suffix}": verb + kind[:-1].capitalize() for kind in KINDS
                for suffix, verb in (("", "create"), ("/edit", "edit"), ("/remove", "remove"))}
    name = "network-devices"

    def setUp(self):
        self.server.state = {"counter": 1}
        self.server.session_extra = {"pages": [definition(kind) for kind in KINDS]}
        super().setUp()
        self.page.on("dialog", lambda dialog: dialog.accept())

    def test_vlan_list_add_validate_edit_delete(self):
        self.sign_in("/interfaces/vlans")
        expect(self.page.get_by_role("cell", name="em0.10", exact=True)).to_be_visible()
        expect(self.page.get_by_role("cell", name="interface OPT1", exact=True)).to_be_visible()
        self.page.get_by_label("Search", exact=True).fill("voice")
        expect(self.page.get_by_role("cell", name="em0.10", exact=True)).to_be_hidden()
        self.page.get_by_label("Search", exact=True).fill("")
        self.shot("vlans-list")
        self.page.get_by_role("link", name="Add", exact=True).click()
        expect(self.page.get_by_label("Parent Interface", exact=True)).to_be_visible()
        self.assertEqual(self.page.get_by_label("VLAN Tag Type", exact=True).input_value(), "ctag")
        self.page.get_by_label("Parent Interface", exact=True).select_option("em1")
        self.page.get_by_label("VLAN Tag", exact=True).fill("10")
        self.page.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.get_by_text("already defined on this interface")).to_be_visible()
        self.page.get_by_label("VLAN Tag", exact=True).fill("30")
        self.page.get_by_label("VLAN Priority", exact=True).fill("3")
        self.shot("vlans-edit")
        self.page.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.get_by_role("cell", name="em0.10", exact=True)).to_be_visible()
        body = self.server.puts[-1]["body"]
        self.assertEqual((body["if"], body["tag"], body["pcp"], body["tag_type"]), ("em1", "30", "3", "ctag"))
        self.page.get_by_role("link", name="Edit em1.20", exact=True).click()
        expect(self.page.get_by_label("VLAN Tag", exact=True)).to_have_value("20")
        self.page.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.get_by_role("cell", name="em0.10", exact=True)).to_be_visible()
        self.assertEqual(self.server.puts[-1]["command"], "editVlan")
        self.assertEqual(self.server.puts[-1]["body"]["id"], "1")
        self.page.get_by_role("button", name="Delete em1.20", exact=True).click()
        confirm = self.page.get_by_role("dialog").get_by_role("button", name=re.compile("^(Confirm|Delete|OK)$"))
        if confirm.count():
            confirm.first.click()
        expect(self.page.get_by_role("cell", name="em0.10", exact=True)).to_be_visible()
        self.page.wait_for_function("true")
        self.assertEqual(self.server.puts[-1]["command"], "removeVlan")

    def test_german_labels_and_server_messages(self):
        self.sign_in("/interfaces/vlans")
        expect(self.page.get_by_role("cell", name="em0.10", exact=True)).to_be_visible()
        self.page.evaluate("() => import('/assets/shared/language.js').then(m => m.setLanguage('de_DE'))")
        self.page.locator('a[href="/interfaces/vlans/edit"]').first.click()
        expect(self.page.get_by_label("VLAN-Priorität", exact=True)).to_be_visible()
        self.page.get_by_label("Übergeordnete Schnittstelle", exact=True).select_option("em1")
        self.page.get_by_label("VLAN-Tag", exact=True).fill("10")
        self.page.get_by_role("button", name="Speichern", exact=True).click()
        # A sentence the server built is shown as the server sent it: the real router translates it before it leaves
        # (test_language.py, ServerMessageTranslationTest.php); this fixture server is plain English, and the browser
        # does no pattern matching of its own.
        expect(self.page.get_by_text("A VLAN with the tag 10 is already defined on this interface.")).to_be_visible()
        self.assertEqual(self.page.evaluate("""() => import('/assets/shared/language.js').then(m => [m.serverMessage === m.message,
            m.serverMessage('The device em1.10 is used by interface OPT1. Remove those first.')])"""),
            [True, "The device em1.10 is used by interface OPT1. Remove those first."])

    def test_qinq_members_and_narrow_view(self):
        self.page.set_viewport_size({"width": 360, "height": 800})
        self.sign_in("/interfaces/qinqs/edit")
        expect(self.page.get_by_label("First level tag", exact=True)).to_be_visible()
        self.page.get_by_label("Parent interface", exact=True).select_option("em1")
        self.page.get_by_label("First level tag", exact=True).fill("100")
        self.page.get_by_label("Adds interface to QinQ interface groups", exact=True).check()
        self.page.locator('[data-computed="members"] input').first.fill("200-202")
        self.shot("qinqs-edit-360")
        self.assertLessEqual(self.page.evaluate("document.documentElement.scrollWidth"), 360)
        self.page.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.get_by_text("No entries yet.")).to_be_visible()
        body = self.server.puts[-1]["body"]
        self.assertEqual((body["tag"], body["members"], body["autogroup"]), ("100", ["200-202"], True))

    def check(self, group, label):
        self.page.locator(f'[data-computed="{group}"]').get_by_label(label, exact=True).check()

    def save(self, path):
        self.page.goto(self.url + path)
        expect(self.page.get_by_role("button", name="Save", exact=True)).to_be_enabled()

    def submit(self, command):
        self.page.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.get_by_text("No entries yet.")).to_be_visible()
        self.assertEqual(self.server.puts[-1]["command"], command)
        return self.server.puts[-1]["body"]

    def test_lagg_and_bridge_conditions(self):
        self.sign_in("/interfaces/laggs/edit")
        timeout = self.page.get_by_label("LACP Timeout", exact=True)
        expect(timeout).to_be_hidden()
        self.page.get_by_label("LAGG Protocol", exact=True).select_option("lacp")
        expect(timeout).to_be_visible()
        expect(self.page.get_by_label("Failover Master Interface", exact=True)).to_be_hidden()
        self.check("members", PORTS[1][1])
        self.shot("laggs-edit")
        body = self.submit("createLagg")
        self.assertEqual((body["members"], body["proto"], body["lagghash"]), (["em1"], "lacp", "l2,l3,l4"))
        self.page.goto(self.url + "/interfaces/bridges/edit")
        self.page.get_by_label("API key", exact=True).fill("fixture-key")
        self.page.get_by_role("button", name="Sign in").click()
        priority = self.page.get_by_label("Priority", exact=True)
        expect(self.page.get_by_label("Cache Size", exact=True)).to_be_hidden()
        self.page.locator("summary", has_text="RSTP/STP").click()
        expect(self.page.get_by_label("Enable RSTP/STP", exact=True)).to_be_visible()
        expect(priority).to_be_hidden()
        self.page.get_by_label("Enable RSTP/STP", exact=True).check()
        expect(priority).to_be_visible()
        self.check("members", "LAN")
        self.check("members", "Cameras")
        self.check("stp", "Cameras")
        priority.fill("4096")
        self.shot("bridges-edit")
        body = self.submit("createBridge")
        self.assertEqual((body["members"], body["stp"], body["priority"], body["enablestp"]), (["lan", "opt1"], ["opt1"], "4096", True))

    def test_tunnel_editors(self):
        self.sign_in("/interfaces/vxlans/edit")
        group = self.page.get_by_label("Multicast Group", exact=True)
        expect(group).to_be_hidden()
        self.page.get_by_label("Mode", exact=True).select_option("multicast")
        expect(group).to_be_visible()
        expect(self.page.get_by_label("Remote Address", exact=True)).to_be_hidden()
        self.page.get_by_label("VXLAN Network Identifier", exact=True).fill("42")
        group.fill("239.1.1.1")
        body = self.submit("createVxlan")
        self.assertEqual((body["mode"], body["mcastgroup"], body["learn"]), ("multicast", "239.1.1.1", True))
        for kind, remote in (("gifs", "GIF Remote Address"), ("gres", "Remote Address")):
            self.page.goto(self.url + f"/interfaces/{kind}/edit")
            self.page.get_by_label("API key", exact=True).fill("fixture-key")
            self.page.get_by_role("button", name="Sign in").click()
            self.page.get_by_label(remote, exact=True).fill("203.0.113.10")
            self.shot(f"{kind}-edit")
            self.assertEqual(self.submit("create" + kind[:-1].capitalize())["remote-addr"], "203.0.113.10")


if __name__ == "__main__":
    unittest.main()
