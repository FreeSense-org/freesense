"""System > Advanced > Firewall & NAT in Chromium against a fixture appliance (synthetic data, real PHP command descriptor)."""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
import unittest

from playwright.sync_api import expect
import ui_helpers  # noqa: F401  (installs the form-grid sweep; see ui_helpers.py)

from advanced_fixture import AdvancedBrowserCase, AdvancedFixture

PAGE = "/system/advanced/firewall"
API = "/api/v1" + PAGE
TIMEOUTS = ["tcpfirst", "tcpopening", "tcpestablished", "tcpclosing", "tcpfinwait", "tcpclosed", "tcptsdiff", "sctpfirst", "sctpopening",
            "sctpestablished", "sctpclosing", "sctpclosed", "udpfirst", "udpsingle", "udpmultiple", "icmpfirst", "icmperror", "otherfirst",
            "othersingle", "othermultiple"]
DEFAULTS = {name + "timeout": "30" for name in TIMEOUTS} | {"tcpfirsttimeout": "120", "maximumstates": "204000", "maximumtableentries": "200000",
                                                           "maximumfrags": "5000", "adaptivestart": "122400", "adaptiveend": "244800"}


def fresh_state():
    values = {"scrubnodf": False, "scrubrnid": False, "disablescrub": False, "optimization": "normal", "adaptivestart": "", "adaptiveend": "",
              "maximumstates": "", "maximumtableentries": "", "maximumfrags": "", "syncookies": "never", "syncookies_start": "", "syncookies_end": "",
              "disablefilter": False, "confirm_disablefilter": False, "aliasesresolveinterval": "", "checkaliasesurlcert": True,
              "statepolicy": "if-bound", "disablereplyto": False, "bypassstaticroutes": False, "no_apipa_block": False, "bogonsinterval": "monthly", "maxmss_enable": False, "maxmss": "", "natreflection": "disable",
              "disable_auto_floating_states": False, "disablevpnrules": False, "disablenegate": False,
              "enablebinatreflection": False, "enablenatreflectionhelper": False}
    values |= {name + "timeout": "" for name in TIMEOUTS}
    return {"counter": 1, "values": values}


class Fixture(AdvancedFixture):
    def read(self, path):
        if path != API:
            return None
        return self.server.state["values"] | {"revision": self.revision, "defaults": DEFAULTS}

    def write(self, command, path, body):
        s = self.server.state
        if body["disablefilter"] and not body["confirm_disablefilter"] and not s["values"]["disablefilter"]:
            self.fail(422, "invalid_fields", "Check the highlighted fields.", {"confirm_disablefilter": "Confirm that you understand that all packet filtering and NAT stop."})
            return
        if (body["adaptivestart"] == "") != (body["adaptiveend"] == ""):
            self.fail(422, "invalid_fields", "Check the highlighted fields.", {"adaptiveend": "The adaptive timeout values must be set together."})
            return
        s["values"] = {k: v for k, v in body.items() if k not in {"revision", "confirm_disablefilter"}} | {"confirm_disablefilter": False}
        self.ok({"message": "saved"})


class FirewallOptionsBrowserTests(AdvancedBrowserCase):
    handler = Fixture
    enums = ["FreeSense\\Http\\Firewall\\PfOptionsForm"]
    pages = {PAGE}
    commands = {API: "saveFirewallOptions"}
    permissions = {"advancedFirewall": True}
    name = "firewall-options"

    def setUp(self):
        self.server.state = fresh_state()
        super().setUp()

    def open(self):
        self.sign_in(PAGE)
        expect(self.page.locator("#page-title")).to_have_text("Firewall & NAT")

    def expand_all(self):
        expect(self.page.locator("form summary")).to_have_count(9)
        for index in range(self.page.locator("form details").count()):
            details = self.page.locator("form details").nth(index)
            if details.get_attribute("open") is None:
                details.locator("summary").first.click()

    def test_sections_labels_defaults_and_values(self):
        self.open()
        expect(self.page.get_by_text("System / Advanced / Firewall & NAT")).to_be_visible()
        expect(self.page.locator("form summary")).to_have_text(["Packet Processing", "Network Address Translation", "State Table", "SYN Cookies", "Aliases",
                                                                  "Advanced Options", "Bogon Networks", "Disable the firewall", "State Timeouts (seconds - blank for default)"])
        # Only the first panel is open; the NAT panel stays closed while nothing in it is on.
        expect(self.page.locator("form details[open]")).to_have_count(1)
        expect(self.page.get_by_label("Disable Firewall Scrub", exact=True)).to_be_visible()
        expect(self.page.get_by_label("Firewall Maximum States", exact=True)).to_be_hidden()
        self.expand_all()
        for label in ["Clear invalid DF bits instead of dropping the packets", "Insert a stronger ID into IP header of packets passing through the filter",
                      "Disable Firewall Scrub", "Firewall Optimization Options", "Adaptive start", "Adaptive end", "Firewall Maximum States",
                      "Firewall Maximum Table Entries", "Firewall Maximum Fragment Entries", "SYN cookies", "Aliases Hostnames Resolve Interval",
                      "Verify HTTPS certificates when downloading alias URLs", "Firewall State Policy", "Disable reply-to on WAN rules",
                      "Enable MSS clamping on VPN traffic", "Maximum MSS", "NAT Reflection mode for port forwards", "Enable NAT Reflection for 1:1 NAT",
                      "Enable automatic outbound NAT for Reflection", "TCP first", "TCP FIN wait", "SCTP established", "UDP multiple", "ICMP error", "Other single"]:
            expect(self.page.get_by_label(label, exact=True)).to_be_visible()
        expect(self.page.get_by_label("Firewall Optimization Options", exact=True)).to_have_value("normal")
        expect(self.page.get_by_label("Verify HTTPS certificates when downloading alias URLs", exact=True)).to_be_checked()
        # An empty field shows the system default as its placeholder.
        expect(self.page.get_by_label("Firewall Maximum States", exact=True)).to_have_attribute("placeholder", "204000")
        expect(self.page.get_by_label("TCP first", exact=True)).to_have_attribute("placeholder", "120")
        expect(self.page.get_by_label("Firewall Maximum States", exact=True)).to_have_value("")
        self.assertEqual(self.page.locator("[name$=timeout], [data-computed$=timeout]").count(), 21)  # 20 state timeouts and Reflection Timeout
        self.shot("form")

    def test_save_sends_one_command_and_reloads(self):
        self.open()
        self.expand_all()
        self.page.get_by_label("Firewall Optimization Options", exact=True).select_option("aggressive")
        self.page.get_by_label("Firewall Maximum States", exact=True).fill("50000")
        self.page.get_by_label("TCP first", exact=True).fill("100")
        self.page.get_by_label("Clear invalid DF bits instead of dropping the packets", exact=True).check()
        self.page.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.locator("#feedback")).to_contain_text("Firewall options saved")
        self.assertEqual(len(self.server.puts), 1)
        put = self.server.puts[0]
        self.assertEqual((put["command"], put["path"], put["csrf"]), ("saveFirewallOptions", API, "fixture-form-token"))
        self.assertEqual((put["body"]["optimization"], put["body"]["maximumstates"], put["body"]["tcpfirsttimeout"], put["body"]["scrubnodf"]),
                         ("aggressive", "50000", "100", True))
        self.assertEqual(put["body"]["maximumfrags"], "")
        expect(self.page.get_by_label("Firewall Maximum States", exact=True)).to_have_value("50000")
        expect(self.page.get_by_label("Firewall Optimization Options", exact=True)).to_have_value("aggressive")

    def test_reflection_state_policy_and_mss_are_sent(self):
        self.open()
        self.expand_all()
        self.page.get_by_label("NAT Reflection mode for port forwards", exact=True).select_option("purenat")
        self.page.get_by_label("Enable NAT Reflection for 1:1 NAT", exact=True).check()
        self.page.get_by_label("Enable automatic outbound NAT for Reflection", exact=True).check()
        self.page.get_by_label("Firewall State Policy", exact=True).select_option("floating")
        self.page.get_by_label("Disable reply-to on WAN rules", exact=True).check()
        self.page.get_by_label("Enable MSS clamping on VPN traffic", exact=True).check()
        self.page.get_by_label("Maximum MSS", exact=True).fill("1300")
        self.page.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.locator("#feedback")).to_contain_text("Firewall options saved")
        body = self.server.puts[0]["body"]
        self.assertEqual((body["natreflection"], body["enablebinatreflection"], body["enablenatreflectionhelper"], body["statepolicy"], body["disablereplyto"],
                          body["maxmss_enable"], body["maxmss"]), ("purenat", True, True, "floating", True, True, "1300"))
        expect(self.page.locator("form details[open]")).not_to_have_count(0)
        expect(self.page.get_by_label("NAT Reflection mode for port forwards", exact=True)).to_have_value("purenat")

    def test_client_checks_the_mss_range(self):
        self.open()
        self.page.get_by_label("Maximum MSS", exact=True).fill("500")
        self.page.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.locator("[data-error-for='maxmss']")).not_to_be_empty()
        self.assertEqual(self.server.puts, [])

    def test_client_checks_numbers_before_sending(self):
        self.open()
        self.expand_all()
        self.page.get_by_label("Firewall Maximum Fragment Entries", exact=True).fill("12x")
        self.page.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.locator("[data-error-for='maximumfrags']")).not_to_be_empty()
        self.assertEqual(self.server.puts, [])

    def test_server_field_error_stays_beside_the_field(self):
        self.open()
        self.expand_all()
        self.page.get_by_label("Adaptive start", exact=True).fill("1000")
        self.page.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.locator("[data-error-for='adaptiveend']")).to_contain_text("must be set together")
        expect(self.page.get_by_label("Adaptive start", exact=True)).to_have_value("1000")

    def test_disabling_the_firewall_needs_the_confirmation(self):
        self.open()
        expect(self.page.get_by_label("Disable all packet filtering", exact=True)).to_be_hidden()
        self.page.locator("form summary", has_text="Disable the firewall").click()
        expect(self.page.get_by_label("Disable all packet filtering", exact=True)).to_be_visible()
        self.page.locator("form summary", has_text="Disable the firewall").click()
        self.page.locator("form summary", has_text="Disable the firewall").click()
        self.page.get_by_label("Disable all packet filtering", exact=True).check()
        self.page.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.locator("[data-error-for='confirm_disablefilter']")).to_contain_text("Confirm that you understand")
        self.assertEqual(self.server.puts[0]["body"]["confirm_disablefilter"], False)
        self.assertFalse(self.server.state["values"]["disablefilter"])
        self.page.get_by_label("I understand that all packet filtering and NAT stop while the firewall is disabled", exact=True).check()
        self.page.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.locator("#feedback")).to_contain_text("Firewall options saved")
        self.assertTrue(self.server.state["values"]["disablefilter"])

    def test_read_only_key_gets_no_form(self):
        self.server.writable = False
        self.open()
        expect(self.page.get_by_text("Your key does not allow changing the firewall options.")).to_be_visible()
        expect(self.page.get_by_role("button", name="Save", exact=True)).to_have_count(0)


if __name__ == "__main__":
    unittest.main()
