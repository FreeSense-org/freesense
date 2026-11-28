"""NIC Settings in Chromium against a fixture appliance. All adapters and HTTP data are synthetic.

Run with Python Playwright. The registered command descriptors come from the real PHP classes (PHP 8.6 in Docker),
and the page assets and shell are the staged tree (refactor2.0/freesense + candidate overlay + registration edits).
Screenshots go to test-lab/refactor12-nic-settings/web.
"""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
import copy
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

from playwright.sync_api import expect, sync_playwright
import ui_helpers  # noqa: F401  (installs the form-grid sweep; see ui_helpers.py)
from ui_helpers import workspace_mount
from menu_fixture import with_menu

CANDIDATE = Path(__file__).resolve().parents[3]
EVIDENCE = Path(__file__).resolve().parents[5] / "test-lab/refactor12-nic-settings/web"
PAGE = "/interfaces/nic-settings"
API = "/api/v1" + PAGE
CPUS = 8
REBOOT = " Queue and descriptor changes take effect after a reboot."
SETTINGS = ["checksum", "tso", "lro", "vlan", "wol", "ipsec"]
PROFILES = {
    "firewall": ("Firewall Balanced", "LRO and TSO stay off so the firewall sees every packet as it was sent.",
                 {"checksum": "on", "tso": "off", "lro": "off", "vlan": "on"}),
    "throughput": ("Maximum Throughput", "Every offload on. The most throughput per CPU.",
                   {"checksum": "on", "tso": "on", "lro": "on", "vlan": "on"}),
    "latency": ("Low Latency", "Offloads that batch packets stay off.", {"checksum": "on", "tso": "off", "lro": "off", "vlan": "on"}),
    "capture": ("Packet Capture / Troubleshooting", "Every offload off.", {"checksum": "off", "tso": "off", "lro": "off", "vlan": "off"}),
}
RECOMMENDED = {"fc": "0", "aim": "1", "tx_abdicate": "1"}


def stage(target: Path) -> Path:
    """The admitted tree is the system under test."""
    return Path(__file__).resolve().parents[2]


def descriptors(root: Path) -> dict:
    code = ('require "/check/freesense/src/usr/local/FreeSense/autoload.php"; $o=[]; '
            'foreach (FreeSense\\Http\\Interfaces\\NicSettingsForm::cases() as $c) { $o[$c->value]=$c->schema(); } echo json_encode($o);')
    out = subprocess.run(["docker", "run", "--rm", "--pull=never", "--network", "none", "-v", f"{workspace_mount(root.parent)}:/check:ro", "-w", "/check",
                          "php:8.6.0-cli", "php", "-r", code], check=True, capture_output=True, text=True).stdout
    return json.loads(out)


def choice_map(labels):
    return dict(labels)


def controls(driver, virtual=False):
    if virtual:
        return {"queues": {"label": "Queues", "type": "count", "apply": "boot", "current": "1", "saved": "", "min": 1, "max": CPUS,
                           "help": "Receive and transmit queue pairs. Empty lets the driver choose."}}
    aim = {"0": "Off (fixed interrupt rate)", "1": "On"} | ({"2": "On, low latency"} if driver in {"em", "igb"} else {})
    return {
        "fc": {"label": "Flow control", "type": "choice", "apply": "live", "current": "3", "saved": "",
               "choices": {"0": "Off", "1": "Receive pause only", "2": "Transmit pause only", "3": "Receive and transmit pause"},
               "help": "Pause frames let a busy link stop its sender."},
        "aim": {"label": "Interrupt moderation", "type": "choice", "apply": "live", "current": "1", "saved": "", "choices": aim,
                "help": "Adapts the interrupt rate to the load."},
        "tx_abdicate": {"label": "TX abdicate", "type": "choice", "apply": "live", "current": "0", "saved": "",
                        "choices": {"0": "Off", "1": "On"}, "help": "Hands transmit work to the queue thread."},
        "queues": {"label": "Queues", "type": "count", "apply": "boot", "current": "4", "saved": "", "min": 1, "max": CPUS,
                   "help": "Receive and transmit queue pairs."},
        "rxds": {"label": "Receive descriptors", "type": "size", "apply": "boot", "current": "1024", "saved": "", "min": 64, "max": 16384,
                 "help": "Receive ring size per queue."},
        "txds": {"label": "Transmit descriptors", "type": "size", "apply": "boot", "current": "1024", "saved": "", "min": 64, "max": 16384,
                 "help": "Transmit ring size per queue."},
    }


def adapter(index, device, driver, assignment, assigned, hardware, up=True, media="1000baseT <full-duplex>", virtual=False, jumbo=True,
            supported=("checksum", "tso", "lro", "vlan", "wol"), guarded=False):
    mac = f"52:54:00:00:00:{index:02x}"
    return {
        "id": "nic_" + mac.replace(":", "_"), "device": device, "driver": driver, "assignment": assignment, "assigned": assigned,
        "hardware": hardware, "mac": mac, "link": {"state": "up" if up else "down", "media": media}, "mtu": 1500, "mtuSaved": None,
        "jumbo": jumbo, "settings": {name: "inherit" for name in SETTINGS}, "supportedSettings": list(supported),
        "checksumGuarded": guarded, "virtual": virtual,
        "capabilities": [{"name": "RXCSUM", "enabled": "checksum" in supported}, {"name": "TSO4", "enabled": False},
                         {"name": "VLAN_HWTAGGING", "enabled": True}] if not virtual else [{"name": "RXCSUM", "enabled": False}],
        "tuning": {"controls": controls(driver, virtual), "rxqs": 1 if virtual else 4, "txqs": 1 if virtual else 4,
                   "queueCpus": [0] if virtual else [0, 2, 4, 6], "cpuCount": CPUS, "pci": None if virtual else "8086:100e",
                   "description": "" if virtual else "Intel PRO/1000 (fixture)"},
        "counters": {} if virtual else {"rx_missed": 1204, "rx_no_buffers": 0, "tx_watchdog": 0},
        "hints": ["Virtual adapter: checksum offload stays off unless you turn it on for this adapter; multiqueue changes need a reboot."]
        if virtual else ["Use the Packet Capture profile while validating traffic."],
    }


def fresh_state(many=False):
    adapters = [
        adapter(1, "em0", "em", "LAN", True, "Intel(R) PRO/1000 Network Connection", jumbo=False),
        adapter(2, "igb1", "igb", "WAN", True, "Intel(R) I350 Gigabit Network Connection", supported=("checksum", "tso", "lro", "vlan", "wol", "ipsec")),
        adapter(3, "vtnet0", "vtnet", "OPT1", True, "VirtIO network device", media=None, virtual=True, jumbo=False,
                supported=("checksum", "tso", "vlan"), guarded=True),
        adapter(4, "ix0", "ix", None, False, "Intel(R) X550 10GbE", up=False, media="Unknown"),
    ]
    adapters[1]["settings"]["tso"] = "on"
    adapters[1]["mtuSaved"] = 9000
    adapters[1]["mtu"] = 9000
    adapters[1]["tuning"]["controls"]["queues"]["saved"] = "2"
    for n in range(30 if many else 0):
        adapters.append(adapter(10 + n, f"em{10 + n}", "em", None, False, f"Fixture adapter {n}"))
    return {"adapters": adapters, "profile": {"profile": "firewall", "checksumDefaultOff": True, "checksumDefaultImported": True, "hnAltq": False},
            "counter": 1}


class Fixture(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, status, body, mime="application/json"):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", mime + ("; charset=utf-8" if mime != "application/json" else ""))
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
                         "img-src 'self'; font-src 'self'; form-action 'none'; base-uri 'none'")
        self.end_headers()
        try:
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            pass

    @property
    def revision(self):
        return hashlib.sha256(str(self.server.state["counter"]).encode()).hexdigest()

    def listing(self, record):
        offloads = {}
        defaults = self.defaults(record)
        for name in ["checksum", "tso", "lro", "vlan", "ipsec"]:
            if name == "ipsec" and "ipsec" not in record["supportedSettings"]:
                continue
            supported = name in record["supportedSettings"]
            value = record["settings"][name]
            offloads[name] = {"supported": supported, "on": supported and (defaults[name] if value == "inherit" else value) == "on",
                              "custom": supported and value != "inherit"}
        tuned = any(c["saved"] != "" for c in record["tuning"]["controls"].values())
        return {"id": record["id"], "device": record["device"], "driver": record["driver"], "assignment": record["assignment"] or "Unassigned",
                "assigned": record["assigned"], "hardware": record["hardware"], "mac": record["mac"], "link": record["link"],
                "mtu": record["mtu"], "mtuCustom": record["mtuSaved"] is not None, "offloads": offloads, "tuned": tuned}

    def defaults(self, record):
        base = dict(PROFILES[self.server.state["profile"]["profile"]][2], wol="off", ipsec="off")
        if self.server.state["profile"]["checksumDefaultOff"] or record["checksumGuarded"]:
            base["checksum"] = "off"
        return base

    def detail(self, record):
        controls_ = record["tuning"]["controls"]
        differences = [{"setting": k, "current": controls_[k]["current"], "recommended": v} for k, v in RECOMMENDED.items()
                       if k in controls_ and controls_[k]["current"] != v]
        row = self.listing(record)
        return row | {"revision": self.revision, "settings": record["settings"], "profileDefaults": self.defaults(record),
                      "supportedSettings": record["supportedSettings"], "mtuSaved": record["mtuSaved"], "jumbo": record["jumbo"],
                      "checksumGuarded": record["checksumGuarded"], "capabilities": record["capabilities"], "tuning": record["tuning"],
                      "counters": record["counters"], "differences": differences, "hints": record["hints"]}

    def find(self, ident):
        return next((a for a in self.server.state["adapters"] if a["id"] == ident), None)

    def do_GET(self):
        path = self.path
        if path in (PAGE, PAGE + "/profile", "/overview"):
            self.reply(200, (self.server.stage / "src/usr/local/FreeSense/web/shell.html").read_bytes(), "text/html")
            return
        if path in self.server.assets:
            mime, file = self.server.assets[path]
            self.reply(200, file.read_bytes(), mime)
            return
        if self.headers.get("Authorization") != "Bearer fixture-key":
            self.reply(401, {"error": {"code": "unauthorized", "fields": {"token": "Fixture credential rejected."}}})
            return
        state = self.server.state
        self.server.reads.append(path)
        if path == "/api/v1/session":
            self.reply(200, with_menu({"data": {"authenticated": True, "csrf": "fixture-form-token", "liveStatistics": False,
                                      "permissions": {"interfaces": False, "firewall": False, "nicSettings": True}}}))
        elif path == "/api/v1/forms":
            self.reply(200, {"data": {"operations": self.server.descriptors if self.server.writable else {}}})
        elif path == API:
            self.reply(200, {"data": {"revision": self.revision, "profile": state["profile"]["profile"],
                                      "adapters": sorted((self.listing(a) for a in state["adapters"]), key=lambda r: r["device"])}})
        elif path == API + "/profile":
            p = state["profile"]
            self.reply(200, {"data": {"revision": self.revision, "profile": p["profile"],
                                      "profiles": [{"id": k, "label": v[0], "help": v[1], "offloads": v[2]} for k, v in PROFILES.items()],
                                      "checksumDefaultOff": p["checksumDefaultOff"], "checksumDefaultImported": p["checksumDefaultImported"],
                                      "hnAltq": p["hnAltq"]}})
        elif (match := re.fullmatch(re.escape(API) + r"/adapter/(nic_[a-z0-9]{1,24}(?:_[a-z0-9]{1,24}){0,7})", path)) and self.find(match[1]):
            self.reply(200, {"data": self.detail(self.find(match[1]))})
        else:
            self.reply(404, {"error": {"code": "not_found", "message": "No such network adapter."}})

    def fail(self, status, code, message, fields=None):
        self.reply(status, {"error": {"code": code, "message": message, "fields": fields or {}}})

    def do_PUT(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
        command = self.headers.get("X-FreeSense-Command")
        self.server.puts.append({"command": command, "path": self.path, "csrf": self.headers.get("X-CSRF-Token"),
                                 "type": self.headers.get_content_type(), "body": body})
        if self.headers.get("Authorization") != "Bearer fixture-key" or not self.server.writable:
            self.fail(403, "forbidden", "The credential cannot access this resource.")
            return
        expected = {API + "/adapter": "saveNicAdapter", API + "/recommended": "applyNicRecommended", API + "/profile": "saveNicProfile"}
        if expected.get(self.path) != command:
            self.fail(400, "command_required", "Select the registered management command.")
            return
        if body.get("revision") != self.revision:
            self.fail(409, "revision_conflict", "NIC settings changed. Reload before saving.")
            return
        state = self.server.state
        if command == "saveNicProfile":
            state["profile"].update(profile=body["profile"], hnAltq=body["hnAltq"])
            if not body["checksumDefaultOff"]:
                state["profile"]["checksumDefaultOff"] = False
            state["counter"] += 1
            self.reply(200, {"data": {"message": "The profile was saved and applied to every adapter that inherits it."
                                      + (REBOOT if body["hnAltq"] else ""), "reboot": body["hnAltq"], "revision": self.revision}})
            return
        record = self.find(body["id"])
        if record is None:
            self.fail(422, "invalid_fields", "Check the highlighted fields.", {"id": "Select a listed network adapter."})
            return
        if command == "applyNicRecommended":
            for key, value in RECOMMENDED.items():
                if key in record["tuning"]["controls"]:
                    record["tuning"]["controls"][key].update(saved=value, current=value)
            state["counter"] += 1
            self.reply(200, {"data": {"message": f"The recommended tuning was applied to {record['device']}.", "reboot": False,
                                      "revision": self.revision}})
            return
        errors = {}
        mtu = body["mtu"]
        if mtu != "":
            if not mtu.isdigit() or not 576 <= int(mtu) <= 16384:
                errors["mtu"] = "The MTU must be between 576 and 16384."
            elif int(mtu) > 1500 and not record["jumbo"]:
                errors["mtu"] = "This adapter does not report jumbo MTU capability."
        for key, value in body["tuning"].items():
            spec = record["tuning"]["controls"].get(key)
            if value == "":
                continue
            if spec is None:
                errors["tuning." + key] = "This adapter does not have this setting."
            elif spec["type"] == "count" and not (value.isdigit() and 1 <= int(value) <= CPUS):
                errors["tuning." + key] = f"Enter a number of queues from 1 to {CPUS} (the number of CPUs)."
            elif spec["type"] == "size" and not (value.isdigit() and 64 <= int(value) <= 16384 and int(value) & (int(value) - 1) == 0):
                errors["tuning." + key] = "Enter a power of two from 64 to 16384."
            elif spec["type"] == "choice" and value not in spec["choices"]:
                errors["tuning." + key] = "Choose one of the listed values."
        if errors:
            first = next(iter(errors))
            self.fail(422, "invalid_fields", "Check the highlighted fields.", {first: errors[first]})
            return
        reboot = False
        for key, value in body["tuning"].items():
            spec = record["tuning"]["controls"][key]
            reboot |= spec["apply"] == "boot" and value != spec["saved"]
            spec["saved"] = value
            if spec["apply"] == "live" and value != "":
                spec["current"] = value
        for key, value in body["settings"].items():
            record["settings"][key] = value
        record["mtuSaved"] = int(mtu) if mtu else None
        record["mtu"] = int(mtu) if mtu else 1500
        state["counter"] += 1
        self.reply(200, {"data": {"message": f"Settings for {record['device']} were saved and applied." + (REBOOT if reboot else ""),
                                  "reboot": reboot, "revision": self.revision}})


class NicSettingsBrowserTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = Path(tempfile.mkdtemp(prefix="nic-settings-"))
        cls.stage = stage(cls.temp / "freesense")
        asset_root = cls.stage / "src/usr/local/www/assets"
        cls.assets = {"/assets/" + p.relative_to(asset_root).as_posix(): (("image/svg+xml" if p.suffix == ".svg" else ("text/css" if p.suffix == ".css" else "text/javascript") + "; charset=utf-8"), p)
                      for p in sorted(asset_root.rglob("*")) if p.suffix in {".js", ".css", ".svg"}}
        cls.descriptors = descriptors(cls.stage)
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Fixture)
        cls.server.stage, cls.server.assets, cls.server.descriptors = cls.stage, cls.assets, cls.descriptors
        cls.url = f"http://127.0.0.1:{cls.server.server_port}"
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
        shutil.rmtree(cls.temp, ignore_errors=True)

    def setUp(self):
        self.server.state = fresh_state()
        self.server.writable = True
        self.server.puts = []
        self.server.reads = []
        self.page = self.browser.new_page(viewport={"width": 1280, "height": 900})
        self.page.set_default_timeout(6000)
        self.errors = []
        self.page.on("pageerror", lambda error: self.errors.append(str(error)))
        self.page.on("console", lambda m: self.errors.append(m.text) if m.type == "error" and "Failed to load resource" not in m.text else None)

    def tearDown(self):
        self.page.close()
        self.assertEqual(self.errors, [])

    def open(self, path=PAGE):
        self.page.goto(self.url + path)
        self.page.get_by_label("API key", exact=True).fill("fixture-key")
        self.page.get_by_role("button", name="Sign in").click()
        expect(self.page.get_by_role("heading", name="NIC Settings", exact=True)).to_be_visible()

    def row(self, device):
        return self.page.locator("tbody tr", has=self.page.locator(".nic-mono", has_text=re.compile(rf"^{device}$")))

    def dialog(self):
        return self.page.locator("dialog.nic-dialog[open]")

    def shot(self, name):
        self.page.screenshot(path=EVIDENCE / name, full_page=False)

    # ---- Adapters tab -------------------------------------------------------------------------------------------

    def test_adapter_listing_marks_search_and_filter(self):
        self.open()
        expect(self.page.get_by_role("link", name="Adapters", exact=True)).to_have_attribute("aria-current", "page")
        expect(self.page.locator("tbody tr")).to_have_count(4)
        expect(self.page.get_by_role("columnheader")).to_have_text(["Adapter", "Hardware", "Link", "MTU", "Offloads", "Actions"])
        lan, wan, virtual, unassigned = (self.row(d) for d in ("em0", "igb1", "vtnet0", "ix0"))
        expect(lan).to_contain_text("LAN")
        expect(lan).to_contain_text("Intel(R) PRO/1000 Network Connection")
        expect(lan).to_contain_text("52:54:00:00:00:01")
        expect(lan).to_contain_text("1000baseT full-duplex")
        expect(lan.get_by_text("custom", exact=True)).to_have_count(0)
        # Offload chips carry the full state in text for assistive technology; ipsec only where supported.
        expect(lan.get_by_text("Checksum offload: off", exact=True)).to_have_count(1)  # the imported override is set
        expect(lan.get_by_text("TCP segmentation offload (TSO): off", exact=True)).to_have_count(1)
        expect(lan.get_by_text("Inline IPsec offload (experimental)", exact=False)).to_have_count(0)
        expect(wan.get_by_text("9000")).to_be_visible()
        expect(wan.get_by_text("custom", exact=True)).to_have_count(1)
        expect(wan.get_by_text("tuned", exact=True)).to_be_visible()
        expect(wan.get_by_text("TCP segmentation offload (TSO): on (set on this adapter)", exact=True)).to_have_count(1)
        expect(wan.get_by_text("Inline IPsec offload (experimental): off", exact=True)).to_have_count(1)
        # A guarded virtual adapter shows checksum off; LRO is not supported; no physical media.
        expect(virtual.get_by_text("Checksum offload: off", exact=True)).to_have_count(1)
        expect(virtual.get_by_text("Large receive offload (LRO): not supported", exact=True)).to_have_count(1)
        expect(virtual).to_contain_text("Virtual")
        expect(unassigned).to_contain_text("Down")
        expect(unassigned).to_contain_text("Unassigned")
        expect(self.page.get_by_role("link", name="Profile: Firewall Balanced")).to_have_attribute("href", PAGE + "/profile")
        expect(self.page.get_by_role("button", name="Configure LAN (em0)", exact=True)).to_be_visible()
        expect(self.page.get_by_role("button", name="Details for LAN (em0)", exact=True)).to_be_visible()
        self.shot("adapters.png")
        search = self.page.get_by_label("Search adapters, drivers, MAC addresses…")
        search.fill("i350")
        expect(self.page.locator("tbody tr")).to_have_count(1)
        expect(self.page.get_by_role("status").filter(has_text="1 of 4 adapters")).to_be_visible()
        search.fill("52:54:00:00:00:03")
        expect(self.page.locator("tbody tr")).to_have_count(1)
        search.fill("nothing like this")
        expect(self.page.get_by_text("No matching adapters.")).to_be_visible()
        expect(self.page.locator("table")).to_be_hidden()
        search.fill("")
        self.page.get_by_label("Show adapters").select_option("no")
        expect(self.page.locator("tbody tr")).to_have_count(1)
        expect(self.row("ix0")).to_be_visible()
        self.page.get_by_label("Show adapters").select_option("yes")
        expect(self.page.locator("tbody tr")).to_have_count(3)

    def test_menu_entry_under_interfaces(self):
        self.page.goto(self.url + "/overview")
        self.page.get_by_label("API key", exact=True).fill("fixture-key")
        self.page.get_by_role("button", name="Sign in").click()
        self.page.locator('.shell-group > summary[title="Interfaces"]').click()
        self.page.get_by_role("link", name="NIC Settings", exact=True).click()
        expect(self.page.get_by_role("heading", name="NIC Settings", exact=True)).to_be_visible()
        self.assertEqual(self.page.url, self.url + PAGE)
        expect(self.page.locator('.appliance-menu a[aria-current="page"]')).to_have_text("NIC Settings")
        self.page.get_by_role("link", name="Profile", exact=True).click()
        expect(self.page.get_by_role("heading", name="Default profile")).to_be_visible()
        self.page.go_back()
        expect(self.page.get_by_role("heading", name="Network adapters")).to_be_visible()
        self.page.reload()
        self.page.get_by_label("API key", exact=True).fill("fixture-key")
        self.page.get_by_role("button", name="Sign in").click()
        expect(self.page.get_by_role("heading", name="Network adapters")).to_be_visible()

    def test_paging_keeps_filters(self):
        self.server.state = fresh_state(True)
        self.open()
        expect(self.page.locator("tbody tr")).to_have_count(25)
        expect(self.page.get_by_text("Page 1 of 2")).to_be_visible()
        expect(self.page.get_by_role("button", name="Previous")).to_be_disabled()
        self.page.get_by_role("button", name="Next").click()
        expect(self.page.locator("tbody tr")).to_have_count(9)
        expect(self.page.get_by_role("button", name="Next")).to_be_disabled()
        self.page.get_by_label("Search adapters, drivers, MAC addresses…").fill("vtnet0")
        expect(self.page.locator("tbody tr")).to_have_count(1)
        expect(self.page.get_by_role("group", name="Adapter pages")).to_be_hidden()

    # ---- Configure ----------------------------------------------------------------------------------------------

    def test_configure_guarded_virtual_adapter_and_unsupported_offloads(self):
        self.open()
        self.page.get_by_role("button", name="Configure OPT1 (vtnet0)").click()
        dialog = self.dialog()
        expect(dialog.get_by_role("heading", name="Configure OPT1 (vtnet0)")).to_be_visible()
        expect(dialog).to_have_attribute("aria-labelledby", re.compile("nic-dialog-title"))
        checksum = dialog.get_by_label("Checksum offload")
        self.assertEqual(checksum.locator("option").all_text_contents(), ["Profile default (off)", "On", "Off"])
        expect(dialog.get_by_text("Off by default for this virtual driver")).to_be_visible()
        lro = dialog.get_by_label("Large receive offload (LRO)")
        self.assertEqual(lro.locator("option").all_text_contents(), ["Profile default (n/a)"])
        expect(dialog.get_by_text("Not supported by this adapter.")).to_have_count(2)
        expect(dialog.get_by_label("Wake-on-LAN magic packet").locator("option")).to_have_count(1)
        expect(dialog.get_by_label("Inline IPsec offload (experimental)")).to_have_count(0)
        expect(dialog.get_by_text("This adapter does not support jumbo frames.", exact=False)).to_be_visible()
        expect(dialog.get_by_text("Applying to an active interface can interrupt traffic")).to_be_visible()
        expect(dialog.get_by_label("Queues")).to_be_visible()
        expect(dialog.get_by_label("Flow control")).to_have_count(0)
        checksum.select_option("on")
        with self.page.expect_response(lambda r: r.request.method == "PUT") as sent:
            dialog.get_by_role("button", name="Save and apply").click()
        self.assertEqual(sent.value.status, 200)
        put = self.server.puts[-1]
        self.assertEqual((put["command"], put["path"], put["csrf"], put["type"]), ("saveNicAdapter", API + "/adapter", "fixture-form-token", "application/json"))
        self.assertEqual(put["body"]["id"], "nic_52_54_00_00_00_03")
        self.assertEqual(put["body"]["settings"], {"checksum": "on", "tso": "inherit", "lro": "inherit", "vlan": "inherit", "wol": "inherit"})
        self.assertEqual((put["body"]["mtu"], put["body"]["tuning"]), ("", {"queues": ""}))
        self.assertRegex(put["body"]["revision"], "^[0-9a-f]{64}$")
        expect(self.dialog()).to_have_count(0)
        expect(self.page.locator("#feedback")).to_have_text("Settings for vtnet0 were saved and applied.")
        row = self.row("vtnet0")
        expect(row.get_by_text("Checksum offload: on (set on this adapter)", exact=True)).to_have_count(1)
        expect(self.page.get_by_role("button", name="Configure OPT1 (vtnet0)")).to_be_focused()

    def test_mtu_field_error_keeps_input_and_stale_revision_is_refused(self):
        self.open()
        self.page.get_by_role("button", name="Configure LAN (em0)").click()
        dialog = self.dialog()
        mtu = dialog.get_by_label("MTU", exact=True)
        checksum = dialog.get_by_label("Checksum offload")
        checksum.select_option("off")
        mtu.fill("100")
        dialog.get_by_role("button", name="Save and apply").click()
        error = dialog.locator('[data-error-for="mtu"]')
        expect(error).to_have_text("The MTU must be between 576 and 16384.")
        expect(mtu).to_have_attribute("aria-invalid", "true")
        expect(mtu).to_have_attribute("aria-describedby", re.compile("nic-.*-mtu-error"))
        expect(mtu).to_have_value("100")
        expect(checksum).to_have_value("off")
        expect(dialog).to_be_visible()
        mtu.fill("9000")
        dialog.get_by_role("button", name="Save and apply").click()
        expect(error).to_have_text("This adapter does not report jumbo MTU capability.")
        self.assertEqual(len(self.server.puts), 2)
        # The settings change elsewhere: a stale save is refused and what was typed stays.
        self.server.state["counter"] += 1
        mtu.fill("1400")
        dialog.get_by_role("button", name="Save and apply").click()
        expect(dialog.locator("[data-form-error]")).to_have_text("NIC settings changed. Reload before saving.")
        expect(dialog.get_by_role("button", name="Reload")).to_be_visible()
        expect(mtu).to_have_value("1400")
        self.assertEqual(self.server.puts[-1]["body"]["mtu"], "1400")
        dialog.get_by_role("button", name="Reload").click()
        expect(dialog.get_by_label("MTU", exact=True)).to_have_value("")
        expect(dialog.get_by_role("button", name="Reload")).to_be_hidden()
        dialog.get_by_label("MTU", exact=True).fill("1400")
        dialog.get_by_role("button", name="Save and apply").click()
        expect(self.dialog()).to_have_count(0)
        expect(self.row("em0").get_by_text("custom", exact=True)).to_have_count(1)
        expect(self.row("em0")).to_contain_text("1400")

    def test_tuning_reboot_badges_and_field_errors(self):
        self.open()
        self.page.get_by_role("button", name="Configure LAN (em0)").click()
        dialog = self.dialog()
        expect(dialog.get_by_role("heading", name="Performance")).to_be_visible()
        for label in ("Queues", "Receive descriptors", "Transmit descriptors"):
            expect(dialog.locator("label", has_text=label).get_by_text("After reboot", exact=True)).to_have_count(1)
        for label in ("Flow control", "Interrupt moderation", "TX abdicate"):
            expect(dialog.locator("label", has_text=label).get_by_text("After reboot")).to_have_count(0)
        expect(dialog.get_by_label("Flow control").locator("option").first).to_have_text("Not set (now: Receive and transmit pause)")
        expect(dialog.get_by_label("Queues")).to_have_attribute("placeholder", "driver default (now 4)")
        expect(dialog.get_by_label("Queues")).to_have_attribute("max", str(CPUS))
        dialog.get_by_label("Queues").fill("99")
        dialog.get_by_role("button", name="Save and apply").click()
        expect(dialog.locator('[data-error-for="tuning.queues"]')).to_contain_text("from 1 to 8")
        expect(dialog.get_by_label("Queues")).to_have_attribute("aria-invalid", "true")
        dialog.get_by_label("Queues").fill("2")
        dialog.get_by_label("Receive descriptors").fill("1000")
        dialog.get_by_role("button", name="Save and apply").click()
        expect(dialog.locator('[data-error-for="tuning.rxds"]')).to_have_text("Enter a power of two from 64 to 16384.")
        expect(dialog.locator('[data-error-for="tuning.queues"]')).to_be_empty()
        self.shot("configure.png")
        dialog.get_by_label("Receive descriptors").fill("2048")
        dialog.get_by_label("Flow control").select_option("0")
        dialog.get_by_role("button", name="Save and apply").click()
        expect(self.dialog()).to_have_count(0)
        self.assertEqual(self.server.puts[-1]["body"]["tuning"],
                         {"fc": "0", "aim": "", "tx_abdicate": "", "queues": "2", "rxds": "2048", "txds": ""})
        expect(self.page.locator("#feedback")).to_have_text("Settings for em0 were saved and applied." + REBOOT)
        expect(self.row("em0").get_by_text("tuned", exact=True)).to_be_visible()

    def test_keyboard_operation_of_the_modal(self):
        self.open()
        configure = self.page.get_by_role("button", name="Configure LAN (em0)")
        configure.focus()
        self.page.keyboard.press("Enter")
        dialog = self.dialog()
        expect(dialog).to_be_visible()
        expect(dialog.get_by_label("Checksum offload")).to_be_focused()
        # Tab stays inside the modal (native focus containment) and reaches every control in order.
        order = []
        for _ in range(14):
            order.append(self.page.evaluate("document.activeElement.closest('dialog') ? (document.activeElement.labels?.[0]?.textContent || document.activeElement.textContent).trim() : 'OUTSIDE'"))
            self.page.keyboard.press("Tab")
        self.assertNotIn("OUTSIDE", order)
        self.assertEqual(order[:6], ["Checksum offload", "TCP segmentation offload (TSO)", "Large receive offload (LRO)",
                                     "VLAN hardware acceleration", "Wake-on-LAN magic packet", "MTU"])
        self.assertEqual(order[-2:], ["Cancel", "Save and apply"])
        self.assertEqual(self.page.evaluate("document.activeElement.closest('dialog') !== null || document.activeElement === document.body"), True)
        # Change a select and the MTU from the keyboard alone, then submit with Enter.
        dialog.get_by_label("TCP segmentation offload (TSO)").focus()
        self.page.keyboard.press("ArrowDown")  # opens the list on the current choice
        self.page.keyboard.press("ArrowDown")
        self.page.keyboard.press("Enter")
        expect(dialog.get_by_label("TCP segmentation offload (TSO)")).to_have_value("on")
        dialog.get_by_label("MTU", exact=True).focus()
        self.page.keyboard.type("1492")
        self.page.keyboard.press("Enter")
        expect(self.dialog()).to_have_count(0)
        body = self.server.puts[-1]["body"]
        self.assertEqual((body["settings"]["tso"], body["mtu"]), ("on", "1492"))
        expect(configure).to_be_focused()
        # Escape cancels without a request and returns focus to the opener.
        before = len(self.server.puts)
        self.page.keyboard.press("Enter")
        expect(self.dialog()).to_be_visible()
        self.page.keyboard.press("Escape")
        expect(self.dialog()).to_have_count(0)
        self.assertEqual(len(self.server.puts), before)
        expect(configure).to_be_focused()
        # The details dialog opens and closes the same way.
        details = self.page.get_by_role("button", name="Details for LAN (em0)")
        details.focus()
        self.page.keyboard.press("Space")
        expect(self.dialog().get_by_role("heading", name="LAN (em0)")).to_be_visible()
        self.page.keyboard.press("Escape")
        expect(details).to_be_focused()

    # ---- Details ------------------------------------------------------------------------------------------------

    def test_details_and_apply_recommended(self):
        self.open()
        self.page.get_by_role("button", name="Details for LAN (em0)").click()
        dialog = self.dialog()
        expect(dialog.get_by_role("heading", name="LAN (em0)", exact=True)).to_be_visible()
        for label, value in [("Hardware", "Intel(R) PRO/1000 Network Connection"), ("Driver", "em"), ("MAC address", "52:54:00:00:00:01"),
                             ("Device", "Intel PRO/1000 (fixture) PCI 8086:100e"), ("Queues", "4 receive, 4 transmit on 8 CPUs Receive queues run on CPU 0, 2, 4, 6"),
                             ("Missed (receive FIFO full)", "1,204"), ("No receive buffers", "0")]:
            self.assertEqual(" ".join(dialog.locator("dt", has_text=re.compile(f"^{re.escape(label)}$")).locator("xpath=following-sibling::dd[1]").inner_text().split()), value)
        expect(dialog.get_by_text("Receive queues run on CPU 0, 2, 4, 6")).to_be_visible()
        expect(dialog.get_by_text("RXCSUM", exact=True)).to_be_visible()
        expect(dialog.get_by_role("heading", name="Drops and errors since boot")).to_be_visible()
        expect(dialog.get_by_role("heading", name="Tuning for the Firewall Balanced profile")).to_be_visible()
        table = dialog.locator("table")
        expect(table.get_by_role("row")).to_have_count(3)
        expect(table.get_by_role("row").nth(1)).to_contain_text("Flow control")
        expect(table.get_by_role("row").nth(1)).to_contain_text("Receive and transmit pause")
        expect(table.get_by_role("row").nth(1)).to_contain_text("Off")
        expect(dialog.get_by_text("Use the Packet Capture profile while validating traffic.")).to_be_visible()
        self.shot("details.png")
        with self.page.expect_response(lambda r: r.request.method == "PUT") as sent:
            dialog.get_by_role("button", name="Apply recommended").click()
        self.assertEqual(sent.value.status, 200)
        put = self.server.puts[-1]
        self.assertEqual((put["command"], put["path"]), ("applyNicRecommended", API + "/recommended"))
        self.assertEqual(put["body"]["id"], "nic_52_54_00_00_00_01")
        expect(self.dialog()).to_have_count(0)
        expect(self.page.locator("#feedback")).to_have_text("The recommended tuning was applied to em0.")
        expect(self.row("em0").get_by_text("tuned", exact=True)).to_be_visible()
        self.page.get_by_role("button", name="Details for LAN (em0)").click()
        expect(self.dialog().get_by_text("The adapter already runs with the recommended values.")).to_be_visible()
        expect(self.dialog().get_by_role("button", name="Apply recommended")).to_have_count(0)
        # Configure from Details opens the editor for the same adapter.
        self.dialog().get_by_role("button", name="Configure").click()
        expect(self.dialog().get_by_role("heading", name="Configure LAN (em0)")).to_be_visible()

    def test_virtual_adapter_details_hint_and_unavailable_adapter(self):
        self.open()
        self.page.get_by_role("button", name="Details for OPT1 (vtnet0)").click()
        dialog = self.dialog()
        expect(dialog.get_by_text("Virtual adapter: checksum offload stays off")).to_be_visible()
        expect(dialog.get_by_text("None reported")).to_have_count(0)
        expect(dialog.get_by_role("heading", name="Drops and errors since boot")).to_have_count(0)
        dialog.get_by_role("button", name="Close").click()
        self.server.state["adapters"] = [a for a in self.server.state["adapters"] if a["device"] != "ix0"]
        self.page.get_by_role("button", name="Details for Unassigned (ix0)").click()
        expect(self.dialog().get_by_role("alert")).to_contain_text("No such network adapter.")
        self.dialog().get_by_role("button", name="Close").click()
        expect(self.dialog()).to_have_count(0)

    # ---- Profile ------------------------------------------------------------------------------------------------

    def test_profile_tab_save_with_confirmation(self):
        self.open()
        self.page.get_by_role("link", name="Profile: Firewall Balanced").click()
        self.assertEqual(self.page.url, self.url + PAGE + "/profile")
        expect(self.page.get_by_role("link", name="Profile", exact=True)).to_have_attribute("aria-current", "page")
        group = self.page.get_by_role("radiogroup", name="Default profile")
        expect(group.get_by_role("radio")).to_have_count(4)
        expect(group.get_by_role("radio", name=re.compile("Firewall Balanced"))).to_be_checked()
        expect(group.get_by_text("Recommended", exact=True)).to_have_count(1)
        expect(group.get_by_text("Every offload on.")).to_be_visible()
        expect(group.get_by_text("Checksum offload: on", exact=True)).to_have_count(3)
        keep = self.page.get_by_label("Keep checksum offload off on every adapter")
        expect(keep).to_be_checked()
        altq = self.page.get_by_label("Enable ALTQ traffic shaping on vtnet and hn adapters")
        expect(altq).not_to_be_checked()
        self.shot("profile.png")
        group.get_by_role("radio", name=re.compile("Maximum Throughput")).check()
        keep.uncheck()
        altq.check()
        messages = []
        self.page.once("dialog", lambda d: (messages.append(d.message), d.dismiss()))
        self.page.get_by_role("button", name="Save and apply").click()
        self.page.wait_for_timeout(200)
        self.assertEqual(self.server.puts, [])
        self.assertIn("Apply the profile to every adapter that inherits it?", messages[0])
        self.assertIn("ALTQ change takes effect after a reboot", messages[0])
        self.page.once("dialog", lambda d: d.accept())
        self.page.get_by_role("button", name="Save and apply").click()
        expect(self.page.locator("#feedback")).to_have_text("The profile was saved and applied to every adapter that inherits it." + REBOOT)
        put = self.server.puts[-1]
        self.assertEqual((put["command"], put["path"]), ("saveNicProfile", API + "/profile"))
        self.assertEqual({k: v for k, v in put["body"].items() if k != "revision"},
                         {"profile": "throughput", "checksumDefaultOff": False, "hnAltq": True})
        expect(self.page.get_by_label("Keep checksum offload off on every adapter")).to_have_count(0)
        expect(self.page.get_by_role("radio", name=re.compile("Maximum Throughput"))).to_be_checked()
        expect(self.page.get_by_label("Enable ALTQ traffic shaping on vtnet and hn adapters")).to_be_checked()
        self.page.get_by_role("link", name="Adapters", exact=True).click()
        expect(self.page.get_by_role("link", name="Profile: Maximum Throughput")).to_be_visible()
        expect(self.row("em0").get_by_text("Checksum offload: on", exact=True)).to_have_count(1)

    def test_profile_stale_revision(self):
        self.open(PAGE + "/profile")
        expect(self.page.get_by_role("heading", name="Default profile")).to_be_visible()
        self.server.state["counter"] += 1
        self.page.get_by_role("radio", name=re.compile("Low Latency")).check()
        self.page.once("dialog", lambda d: d.accept())
        self.page.get_by_role("button", name="Save and apply").click()
        expect(self.page.locator('form[aria-label="NIC profile"] [data-form-error]')).to_have_text("NIC settings changed. Reload before saving.")
        expect(self.page.get_by_role("button", name="Reload")).to_be_visible()
        expect(self.page.get_by_role("radio", name=re.compile("Low Latency"))).to_be_checked()
        self.page.get_by_role("button", name="Reload").click()
        expect(self.page.get_by_role("radio", name=re.compile("Firewall Balanced"))).to_be_checked()

    # ---- Read-only key ------------------------------------------------------------------------------------------

    def test_key_without_write_grant_cannot_save(self):
        self.server.writable = False
        self.open()
        self.page.get_by_role("button", name="Configure LAN (em0)").click()
        dialog = self.dialog()
        expect(dialog.get_by_label("Checksum offload")).to_be_disabled()
        expect(dialog.get_by_label("MTU", exact=True)).to_be_disabled()
        expect(dialog.get_by_role("button", name="Save and apply")).to_have_count(0)
        expect(dialog.get_by_text("Your key can view but not change these settings.")).to_be_visible()
        dialog.get_by_role("button", name="Cancel").click()
        self.page.get_by_role("button", name="Details for LAN (em0)").click()
        expect(self.dialog().get_by_role("button", name="Apply recommended")).to_have_count(0)
        self.dialog().get_by_role("button", name="Close").click()
        self.page.get_by_role("link", name="Profile: Firewall Balanced").click()
        expect(self.page.get_by_role("radio", name=re.compile("Firewall Balanced"))).to_be_disabled()
        expect(self.page.get_by_role("button", name="Save and apply")).to_have_count(0)
        self.assertEqual(self.server.puts, [])

    def test_hostile_text_is_inert(self):
        self.server.state["adapters"][0]["hardware"] = "<img src=x onerror=window.pwned=1>"
        self.server.state["adapters"][0]["hints"] = ["<script>window.pwned=1</script>"]
        self.open()
        expect(self.row("em0")).to_contain_text("<img src=x onerror=window.pwned=1>")
        self.page.get_by_role("button", name="Details for LAN (em0)").click()
        expect(self.dialog().get_by_text("<script>window.pwned=1</script>")).to_be_visible()
        self.assertIsNone(self.page.evaluate("window.pwned ?? null"))
        self.assertEqual(self.page.locator("table img, dialog script").count(), 0)


if __name__ == "__main__":
    unittest.main()
