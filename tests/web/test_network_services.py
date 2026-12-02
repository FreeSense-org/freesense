"""UPnP IGD & PCP, IGMP Proxy, SNMP and Packet Capture in Chromium against a fixture appliance (synthetic data, real PHP
command descriptors)."""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
import copy
import os
import unittest
from pathlib import Path
from urllib.parse import urlsplit

from playwright.sync_api import expect
import ui_helpers  # noqa: F401  (installs the form-grid sweep; see ui_helpers.py)

from advanced_fixture import AdvancedBrowserCase, AdvancedFixture

EVIDENCE = Path(os.environ.get("FREESENSE_SHOTS") or Path(__file__).resolve().parents[5] / "test-lab/freesense20-network-services/web")
UPNP, STATUS, IGMP, SNMP, CAPTURE = ("/services/upnp", "/status/upnp", "/services/igmp-proxy", "/services/snmp", "/diagnostics/packet-capture")
PAGES = [("services-upnp", UPNP, "UPnP IGD & PCP", "/assets/services/upnp.js", [], "Services", "upnp"),
         ("status-upnp", STATUS, "UPnP IGD & PCP", "/assets/status/upnp.js", [], "Status", "upnpStatus"),
         ("services-igmp-proxy", IGMP, "IGMP Proxy", "/assets/services/igmp-proxy.js", [], "Services", "igmpProxy"),
         ("services-snmp", SNMP, "SNMP", "/assets/services/snmp.js", [], "Services", "snmp"),
         ("diagnostics-packet-capture", CAPTURE, "Packet Capture", "/assets/diagnostics/packet-capture.js", ["/download", "/output"],
          "Diagnostics", "packetCapture")]
INTERFACES = {"wan": "WAN", "lan": "LAN", "opt1": "IoT"}
CAPTURE_DEFAULTS = {"interface": "", "filter": "custom", "count": 1000, "length": 0, "duration": 600, "size": 64, "promiscuous": True,
                    "viewdetail": "normal", "viewtype": "default", "lookup": False, "tagged_taglevel": ""}
for section in ("untagged", "tagged"):
    CAPTURE_DEFAULTS[section + "_section_match"] = "any"
    for kind in ("tag", "ipaddress", "macaddress", "ethertype", "protocol", "port"):
        if kind == "tag" and section == "untagged":
            continue
        CAPTURE_DEFAULTS[f"{section}_{kind}_match"] = "all" if kind == "ipaddress" else "any"
        CAPTURE_DEFAULTS[f"{section}_{kind}"] = ""


def fresh_state():
    return {"counter": 1, "running": False, "last": None, "entries": [
        {"index": 0, "interface": "WAN", "ifname": "wan", "type": "upstream", "threshold": "", "networks": ["10.0.0.0/8"], "descr": "IPTV"},
        {"index": 1, "interface": "LAN", "ifname": "lan", "type": "downstream", "threshold": "1", "networks": [], "descr": ""}]}


class Fixture(AdvancedFixture):
    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/api/v1" + CAPTURE + "/output":
            self.server.reads.append(self.path)
            self.reply(200, {"data": {"running": self.server.state["running"], "truncated": False,
                                      "output": "10:00:00.000001 IP 192.168.1.10.50000 > 192.0.2.1.53: UDP, length 40\n" * 8}})
            return
        if url.path == "/api/v1" + CAPTURE + "/download":
            body = b"\xd4\xc3\xb2\xa1" + bytes(20)
            self.server.reads.append(self.path)
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Content-Disposition", 'attachment; filename="' + self.server.state["last"]["filename"] + '"')
            self.end_headers()
            self.wfile.write(body)
            return
        if url.query and url.path in self.server.pages:
            self.path = url.path
        super().do_GET()

    def read(self, path):
        s = self.server.state
        if path == "/api/v1" + UPNP:
            return {"revision": self.revision, "installed": True, "running": False, "enable": False, "enable_upnp": False, "enable_natpmp": False,
                    "enable_stun": False, "logpackets": False, "sysuptime": False, "permdefault": False, "ext_iface": "wan", "iface_array": ["lan"],
                    "acl": ["allow 1024-65535 192.168.1.0/24 1024-65535"], "stun_host": "", "stun_port": "", "overridewanip": "", "download": "",
                    "upload": "", "presentationurl": "", "modelnumber": ""}
        if path == "/api/v1" + STATUS:
            maps = [{"interface": "WAN", "protocol": "TCP" if n % 2 else "UDP", "external_port": str(50000 + n), "internal_address": f"192.168.1.{10 + n % 3}",
                     "internal_port": str(3000 + n), "source_address": "any", "source_port": "", "description": f"console session {n}"} for n in range(60)]
            return {"enabled": True, "running": True, "maps": maps, "error": ""}
        if path == "/api/v1" + IGMP:
            return {"revision": self.revision, "enable": True, "igmpxverbose": False, "entries": s["entries"], "installed": True, "running": True,
                    "pending": True}
        if path == "/api/v1" + SNMP:
            return {"revision": self.revision, "installed": True, "running": True, "enable": True, "trapenable": False, "hasCommunity": True,
                    "hasTrapString": False, "rocommunity": "", "trapstring": "", "bindip": ["lan"], "pollport": "161", "syslocation": "Rack 4",
                    "syscontact": "noc@example.net", "trapserver": "", "trapserverport": "162", "ipprotocol": "inet4", "mibii": True,
                    "netgraph": True, "pf": True, "hostres": False, "ucd": True, "regex": True}
        if path == "/api/v1" + CAPTURE:
            return {"running": s["running"], "last": s["last"], "installed": True, "interfaces": {"em0": "WAN (em0)", "em1": "LAN (em1)", "lo0": "Localhost (lo0)"},
                    "defaults": CAPTURE_DEFAULTS, "details": {"normal": "Normal", "medium": "Medium", "high": "High", "full": "Full"},
                    "types": {"default": "Default Type", "carp": "CARP"}, "maxDownloadBytes": 67108864}
        return None

    def write(self, command, path, body):
        s = self.server.state
        last = {"interface": "em1", "filename": "packetcapture-em1-20261129100000.pcap", "started": 1795946400, "stopped": None, "packets": 12,
                "size": 1432, "bytes": 1432, "reason": "", "error": "", "command": "/usr/sbin/tcpdump -n -i em1 -c 1000 -U -w -", "available": False}
        if command == "startPacketCapture":
            s["running"], s["last"] = True, last
        elif command == "stopPacketCapture":
            s["running"], s["last"] = False, last | {"stopped": 1795946460, "reason": "stopped", "available": True}
        elif command == "clearPacketCapture":
            s["last"] = None
        elif command == "deleteIgmpProxyEntry":
            s["entries"] = [e for e in s["entries"] if e["index"] != body["index"]]
        self.ok({"message": "Saved."})


class NetworkServicesBrowserTests(AdvancedBrowserCase):
    handler = Fixture
    enums = ["FreeSense\\Http\\Upnp\\UpnpForm", "FreeSense\\Http\\Upnp\\UpnpMappingsForm", "FreeSense\\Http\\IgmpProxy\\IgmpProxyForm", "FreeSense\\Http\\Snmp\\SnmpForm",
             "FreeSense\\Http\\Diagnostics\\PacketCaptureForm"]
    pages = {page[1] for page in PAGES}
    commands = {"/api/v1" + UPNP: "saveUpnpSettings", "/api/v1" + STATUS + "/delete": "deleteUpnpMappings", "/api/v1" + IGMP: "saveIgmpProxySettings",
                "/api/v1" + IGMP + "/entry": "saveIgmpProxyEntry", "/api/v1" + IGMP + "/delete": "deleteIgmpProxyEntry",
                "/api/v1" + IGMP + "/apply": "applyIgmpProxy", "/api/v1" + SNMP: "saveSnmpSettings",
                "/api/v1" + CAPTURE + "/start": "startPacketCapture", "/api/v1" + CAPTURE + "/stop": "stopPacketCapture",
                "/api/v1" + CAPTURE + "/clear": "clearPacketCapture"}
    permissions = {page[6]: True for page in PAGES}
    name = "network-services"

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.server.session_extra = {"pages": [{"id": i, "path": p, "title": t, "module": m, "subPaths": subs, "menuSection": menu, "menuParent": None,
                                               "tabGroup": None, "allowed": {"read": True, "edit": False}} for i, p, t, m, subs, menu, _ in PAGES]}
        # The fixture's schemas have no configuration, so give the interface choices an appliance would offer.
        d = cls.server.descriptors = copy.deepcopy(cls.descriptors)
        for operation, field in (("saveUpnpSettings", "ext_iface"), ("saveUpnpSettings", "iface_array"), ("saveIgmpProxyEntry", "ifname"),
                                 ("startPacketCapture", "interface")):
            choices = {"em0": "WAN (em0)", "em1": "LAN (em1)"} if field == "interface" else INTERFACES
            spec = d[operation]["fields"][field]
            (spec.get("items") or spec)["choices"] = list(choices)
            d[operation].setdefault("choiceLabels", {})[field] = choices
        EVIDENCE.mkdir(parents=True, exist_ok=True)

    def setUp(self):
        self.server.state = fresh_state()
        super().setUp()
        self.page.on("dialog", lambda dialog: dialog.accept())

    def open(self, path, heading):
        self.sign_in(path)
        expect(self.page.get_by_role("heading", name=heading, exact=True).first).to_be_visible()
        expect(self.page.get_by_role("button", name="Try again")).to_have_count(0)

    def shots(self, name):
        self.page.screenshot(path=EVIDENCE / f"{name}-1280.png", full_page=True)
        self.page.set_viewport_size({"width": 390, "height": 844})
        self.page.screenshot(path=EVIDENCE / f"{name}-390.png", full_page=True)
        self.assertLessEqual(self.page.evaluate("document.documentElement.scrollWidth - document.documentElement.clientWidth"), 0, name)
        self.page.set_viewport_size({"width": 1280, "height": 1000})

    def test_upnp_settings(self):
        self.open(UPNP, "UPnP IGD & PCP")
        self.page.get_by_label("Enable port mapping service", exact=True).check()
        self.page.get_by_label("Allow UPnP IGD Port Mapping", exact=True).check()
        self.shots("upnp")
        self.page.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.locator("#feedback")).to_have_text("Saved.")
        body = self.server.puts[-1]["body"]
        self.assertEqual((body["enable"], body["ext_iface"], body["iface_array"], body["acl"]),
                         (True, "wan", ["lan"], ["allow 1024-65535 192.168.1.0/24 1024-65535"]))

    def test_upnp_status_filters_pages_and_deletes(self):
        self.open(STATUS, "UPnP IGD & PCP")
        rows = self.page.locator("tbody tr")
        expect(rows).to_have_count(50)
        self.page.get_by_role("searchbox", name="Search port maps").fill("session 5")
        expect(rows).to_have_count(11)
        self.page.get_by_role("searchbox", name="Search port maps").fill("")
        self.shots("upnp-status")
        self.page.get_by_role("button", name="Delete all port maps").click()
        expect(self.page.locator("#feedback")).to_have_text("Saved.")
        self.assertEqual(self.server.puts[-1]["command"], "deleteUpnpMappings")

    def test_igmp_proxy_list_editor_and_delete(self):
        self.open(IGMP, "IGMP Proxy")
        expect(self.page.locator("tbody tr")).to_have_count(2)
        expect(self.page.get_by_role("button", name="Apply Changes")).to_be_visible()
        self.shots("igmp")
        self.page.get_by_role("button", name="Add IGMP entry").click()
        dialog = self.page.locator("dialog[open]")
        expect(dialog).to_be_visible()
        self.page.screenshot(path=EVIDENCE / "igmp-dialog.png")
        dialog.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.locator("#feedback")).to_have_text("Saved.")
        self.assertEqual((self.server.puts[-1]["command"], self.server.puts[-1]["body"]["index"]), ("saveIgmpProxyEntry", -1))
        self.page.get_by_role("button", name="Delete IGMP entry LAN").click()
        expect(self.page.locator("tbody tr")).to_have_count(1)

    def test_igmp_proxy_header_switches_and_save_bar(self):
        self.open(IGMP, "IGMP Proxy")
        header = self.page.locator("main [data-page-header]")
        expect(header.locator("[data-status-pill]")).to_have_text("IGMP Proxy: Running")
        expect(self.page.locator("#page-crumb")).to_have_text("Services / IGMP Proxy")
        expect(header.get_by_role("link", name="Help for this page")).to_contain_text("Help")
        save = self.page.get_by_role("button", name="Save", exact=True)
        verbose = self.page.get_by_role("switch", name="Enable verbose logging")
        expect(save).to_be_hidden()
        verbose.focus()
        self.page.keyboard.press("Space")
        expect(verbose).to_be_checked()
        expect(save).to_be_visible()
        self.page.keyboard.press("Space")
        expect(save).to_be_hidden()
        self.assertEqual(self.server.puts, [])
        # The header action sends what Save sends with Enable flipped; an unsaved change travels with it (the question is accepted).
        verbose.check(force=True)
        with ui_helpers.sends(self.page):
            header.get_by_role("button", name="Disable IGMP").click()
        put = self.server.puts[-1]
        self.assertEqual((put["command"], put["body"]["enable"], put["body"]["igmpxverbose"]), ("saveIgmpProxySettings", False, True))
        panel = self.page.locator("details[data-fs-record-panel]")
        panel.locator("summary").focus()
        self.page.keyboard.press("Enter")
        expect(panel).not_to_have_attribute("open", "")
        self.page.keyboard.press("Enter")
        expect(panel).to_have_attribute("open", "")
        name = self.page.get_by_role("columnheader", name="Name")
        name.press("Enter")
        expect(self.page.locator("tbody tr").first).to_contain_text("LAN")

    def test_igmp_proxy_empty_list_offers_add(self):
        self.server.state["entries"] = []
        self.open(IGMP, "IGMP Proxy")
        expect(self.page.get_by_text("No IGMP entries yet.")).to_be_visible()
        expect(self.page.locator("tbody")).to_have_count(0)
        expect(self.page.get_by_role("button", name="Add IGMP entry")).to_have_count(2)
        self.shots("igmp-empty")
        self.page.locator("[data-empty]").get_by_role("button", name="Add IGMP entry").click()
        expect(self.page.locator("dialog[open]")).to_be_visible()

    def test_layout_rules_hold_on_the_service_pages(self):
        """The shared layout rules (layout_check.js): equal gaps between blocks, toolbar controls on one line, text inset in panels,
        only the shared badge. Every new page type adds its pages here."""
        rules = (Path(__file__).parent / "layout_check.js").read_text(encoding="utf-8")
        for path, heading in ((IGMP, "IGMP Proxy"), (SNMP, "SNMP"), (UPNP, "UPnP IGD & PCP")):
            for width in (1280, 360):
                self.page.set_viewport_size({"width": width, "height": 900})
                self.open(path, heading)
                self.page.wait_for_timeout(300)
                self.assertEqual(self.page.evaluate(rules), [], (path, width))

    def test_snmp_keeps_the_community_to_itself(self):
        self.open(SNMP, "SNMP")
        self.shots("snmp")
        self.page.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.locator("#feedback")).to_have_text("Saved.")
        body = self.server.puts[-1]["body"]
        self.assertEqual((body["rocommunity"], body["bindip"], body["pollport"]), ("", ["lan"], "161"))

    def test_packet_capture_start_stop_view_download_clear(self):
        self.open(CAPTURE, "Packet Capture")
        self.shots("capture-options")
        self.page.get_by_role("button", name="Start", exact=True).click()
        expect(self.page.get_by_role("heading", name="Capture running")).to_be_visible()
        self.assertEqual(self.server.puts[-1]["body"]["count"], 1000)
        expect(self.page.locator("pre")).to_contain_text("192.0.2.1.53")
        self.shots("capture-running")
        self.page.get_by_role("button", name="Stop", exact=True).click()
        expect(self.page.get_by_role("heading", name="Last capture")).to_be_visible()
        expect(self.page.get_by_role("button", name="Try again")).to_have_count(0)
        self.page.get_by_role("button", name="View", exact=True).click()
        expect(self.page.locator("pre")).to_contain_text("192.0.2.1.53")
        self.shots("capture-stopped")
        with self.page.expect_download() as info:
            self.page.get_by_role("button", name="Download", exact=True).click()
        self.assertEqual(info.value.suggested_filename, "packetcapture-em1-20261129100000.pcap")
        self.page.get_by_role("button", name="Clear captures").click()
        expect(self.page.get_by_role("heading", name="Last capture")).to_have_count(0)


if __name__ == "__main__":
    unittest.main()
