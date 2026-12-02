"""System > Advanced > Performance in Chromium against a fixture appliance (synthetic data, real PHP command descriptors)."""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
import unittest

from playwright.sync_api import expect
import ui_helpers  # noqa: F401  (installs the form-grid sweep; see ui_helpers.py)
from ui_helpers import OPEN_PANELS

from advanced_fixture import AdvancedBrowserCase, AdvancedFixture

PAGE = "/system/advanced/performance"
API = "/api/v1" + PAGE
CRYPTO_ALL = ["", "aesni", "aesni_cryptodev", "ossl", "ossl_cryptodev", "ipsecmb", "ipsecmb_cryptodev", "cryptodev", "none"]


def bare_metal():
    hardware = {"arch": "amd64", "model": "Intel(R) Xeon(R) CPU", "vendor": "intel", "virtual": False, "cpuCount": 2, "hwpstate": "intel",
                "hwpstateDisabled": False, "hwpstateSupported": True, "pkgCtrl": "1", "epp": 50, "modules": {}, "microcode": True, "pti": "0",
                "mds": "inactive", "rss": True, "netisrThreads": 1, "nmbclusters": 500000, "thermalRecommendation": "coretemp"}
    offered = {"crypto_hardware": CRYPTO_ALL, "thermal_hardware": ["", "auto", "coretemp"], "crypto_qat": False, "crypto_ccp": True, "crypto_ccr": False,
               "hwpstate": True, "hwpstate_control_level": True, "hwpstate_epp": True, "pti_disabled": True, "mds_disable": True,
               "microcode_early": True, "netisr_threads": True}
    return hardware, offered


def virtual_machine():
    hardware, offered = bare_metal()
    hardware.update({"virtual": True, "hwpstate": None, "hwpstateSupported": False, "epp": None, "microcode": False, "pti": None, "mds": None,
                     "rss": False, "thermalRecommendation": None})
    offered.update({"crypto_hardware": ["", "aesni", "aesni_cryptodev", "ossl", "ossl_cryptodev", "cryptodev", "none"], "thermal_hardware": [""],
                    "crypto_ccp": False, "hwpstate": False, "hwpstate_control_level": False, "hwpstate_epp": False, "pti_disabled": False,
                    "mds_disable": False, "microcode_early": False})
    return hardware, offered


def fresh_state(machine=bare_metal):
    hardware, offered = machine()
    values = {"netisr_threads": "auto", "nmbclusters": "", "hwpstate": True, "hwpstate_control_level": "", "hwpstate_epp": "", "powerd_enable": False,
              "powerd_ac_mode": "hadp", "powerd_battery_mode": "hadp", "powerd_normal_mode": "hadp", "crypto_hardware": "", "crypto_qat": False,
              "crypto_ccp": False, "crypto_ccr": False, "thermal_hardware": "", "microcode_early": True, "pti_disabled": False, "mds_disable": ""}
    return {"counter": 1, "values": values, "hardware": hardware, "offered": offered, "pending": []}


class Fixture(AdvancedFixture):
    def read(self, path):
        if path != API:
            return None
        s = self.server.state
        return s["values"] | {"revision": self.revision, "hardware": s["hardware"], "offered": s["offered"], "pendingReboot": s["pending"]}

    def write(self, command, path, body):
        s = self.server.state
        errors = {}
        if body["nmbclusters"] and not (body["nmbclusters"].isdigit() and 32768 <= int(body["nmbclusters"]) <= 16777216):
            errors["nmbclusters"] = "Network buffers must be a number from 32768 to 16777216."
        if body["pti_disabled"] and not s["offered"]["pti_disabled"]:
            errors["pti_disabled"] = "This kernel does not use page table isolation."
        if errors:
            self.fail(422, "invalid_fields", "Check the highlighted fields.", errors)
            return
        reboot = []
        if body["nmbclusters"] != s["values"]["nmbclusters"]:
            reboot.append("network")
        s["values"] = {key: body[key] for key in s["values"]}
        s["pending"] = sorted(set(s["pending"]) | set(reboot))
        self.ok({"applied": ["Set hw.mds_disable"], "rebootRequired": reboot,
                 "message": "The performance settings were saved. Some changes apply after a reboot." if reboot else "The performance settings were saved."})


class PerformanceBrowserTests(AdvancedBrowserCase):
    handler = Fixture
    enums = ["FreeSense\\Http\\System\\PerformanceForm"]
    pages = {PAGE}
    commands = {API: "saveAdvancedPerformance"}
    permissions = {"advancedPerformance": True}
    name = "performance"

    def setUp(self):
        self.server.state = fresh_state()
        super().setUp()
        self.page.add_init_script(OPEN_PANELS)

    def open(self):
        self.sign_in(PAGE)
        expect(self.page.locator("#page-title")).to_have_text("Performance")
        expect(self.page.get_by_text("System / Advanced / Performance")).to_be_visible()

    def test_sections_and_fields_of_bare_metal(self):
        self.open()
        expect(self.page.locator("[data-panel-title]")).to_have_text(["Packet Processing", "Network Buffers", "Power Savings - Intel Speed Shift / AMD CPPC",
                                                          "Power Savings - PowerD", "Cryptographic & Thermal Hardware", "Kernel Page Table Isolation",
                                                          "Microarchitectural Data Sampling Mitigation"])
        for label in ["Receive threads", "Buffer clusters", "Speed Shift / CPPC", "Control Level", "Power Preference", "PowerD", "AC Power", "Battery Power",
                      "Unknown Power", "Cryptographic Hardware", "Thermal Sensors", "CPU Microcode", "Kernel PTI", "MDS Mode", "AMD CCP (experimental)"]:
            expect(self.page.get_by_label(label, exact=True)).to_be_visible()
        expect(self.page.get_by_label("Intel QAT (experimental)", exact=True)).to_be_hidden()
        expect(self.page.get_by_label("Chelsio crypto (experimental)", exact=True)).to_be_hidden()
        expect(self.page.get_by_label("Receive threads", exact=True)).to_have_value("auto")
        expect(self.page.get_by_label("Thermal Sensors", exact=True).locator("option")).to_have_text(
            ["None/ACPI", "Automatic (detected from the processor)", "Intel Core* CPU on-die thermal sensor (coretemp)"])
        expect(self.page.get_by_text("This kernel has RSS.")).to_be_visible()
        expect(self.page.get_by_text("Automatic loads coretemp for this processor.", exact=False)).to_be_visible()
        expect(self.page.get_by_text("Applies after a reboot.", exact=False).first).to_be_visible()
        nic_link = self.page.locator('a[href="/interfaces/nic-settings"][data-page]').filter(has_text="Open NIC Settings")
        summary = self.page.locator("summary").filter(has_text="Network Buffers")
        expect(nic_link).to_be_visible()
        summary.click()
        expect(nic_link).to_be_hidden()
        summary.click()
        expect(nic_link).to_be_visible()
        expect(self.page.get_by_text("Warning: forcefully disabling kernel page table isolation", exact=False)).to_be_visible()
        self.shot("bare-metal")

    def test_a_virtual_machine_is_offered_only_what_it_can_do(self):
        self.server.state = fresh_state(virtual_machine)
        self.open()
        expect(self.page.locator("[data-panel-title]:visible")).to_have_text(["Packet Processing", "Network Buffers", "Power Savings - PowerD",
                                                          "Cryptographic & Thermal Hardware"])
        for label in ["Speed Shift / CPPC", "Control Level", "Power Preference", "CPU Microcode", "Kernel PTI", "MDS Mode", "AMD CCP (experimental)"]:
            expect(self.page.get_by_label(label, exact=True)).to_be_hidden()
        expect(self.page.get_by_label("Cryptographic Hardware", exact=True).locator("option[value=ipsecmb]")).to_have_count(0)
        expect(self.page.get_by_label("Cryptographic Hardware", exact=True).locator("option[value=ossl]")).to_have_count(1)
        expect(self.page.get_by_label("Thermal Sensors", exact=True).locator("option")).to_have_text(["None/ACPI"])
        expect(self.page.get_by_text("This kernel does not have RSS", exact=False)).to_be_visible()

    def test_server_error_is_shown_at_the_field_and_nothing_is_saved(self):
        self.open()
        self.page.get_by_label("Buffer clusters", exact=True).fill("100")
        self.page.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.locator('[data-error-for="nmbclusters"]')).to_have_text("Network buffers must be a number from 32768 to 16777216.")
        expect(self.page.get_by_label("Buffer clusters", exact=True)).to_have_value("100")
        self.assertEqual(self.server.state["values"]["nmbclusters"], "")

    def test_save_sends_the_form_and_reports_the_reboot(self):
        self.open()
        self.page.get_by_label("Buffer clusters", exact=True).fill("262144")
        self.page.get_by_label("PowerD", exact=True).check()
        self.page.get_by_label("AC Power", exact=True).select_option("adp")
        self.page.get_by_label("Cryptographic Hardware", exact=True).select_option("ossl_cryptodev")
        self.page.get_by_label("MDS Mode", exact=True).select_option("2")
        self.page.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.get_by_text("Some changes apply after a reboot.", exact=False).first).to_be_visible()
        expect(self.page.get_by_text("Reboot needed for: packet processing or network buffers.")).to_be_visible()
        body = self.server.puts[-1]["body"]
        self.assertEqual(self.server.puts[-1]["command"], "saveAdvancedPerformance")
        self.assertEqual((body["nmbclusters"], body["powerd_enable"], body["powerd_ac_mode"], body["crypto_hardware"], body["mds_disable"]),
                         ("262144", True, "adp", "ossl_cryptodev", "2"))
        self.assertEqual(self.server.state["values"]["nmbclusters"], "262144")
        # The page renders again from the stored values and keeps the pending notice.
        expect(self.page.get_by_label("Buffer clusters", exact=True)).to_have_value("262144")
        expect(self.page.get_by_label("PowerD", exact=True)).to_be_checked()
        expect(self.page.locator("[data-reboot-pending]")).to_contain_text("packet processing or network buffers")

    def test_read_only_key_gets_no_form(self):
        self.server.writable = False
        self.sign_in(PAGE)
        expect(self.page.get_by_text("Your key does not allow changing the performance settings.")).to_be_visible()
        expect(self.page.get_by_role("button", name="Save", exact=True)).to_have_count(0)

    def test_menu_entry_under_system_advanced(self):
        self.sign_in("/overview")
        self.page.locator('.shell-group > summary[title="System"]').click()
        self.page.get_by_role("link", name="Advanced", exact=True).click()
        expect(self.page.locator("#page-title")).to_have_text("Performance")
        self.assertEqual(self.page.url, self.url + PAGE)


if __name__ == "__main__":
    unittest.main()
