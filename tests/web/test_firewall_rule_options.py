"""Advanced rule options and port forward associations in Chromium against a fixture appliance (synthetic data)."""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
import unittest

from playwright.sync_api import expect
import ui_helpers  # noqa: F401  (installs the form-grid sweep; see ui_helpers.py)

from advanced_fixture import AdvancedBrowserCase, AdvancedFixture

RULES = [{"id": "a" * 32, "enabled": True, "action": "pass", "protocol": "tcp", "source": "network:lan", "destination": "any", "description": "Web"}]


class Fixture(AdvancedFixture):
    def read(self, path):
        if path == "/api/v1/firewall/rules":
            return {"revision": self.revision, "rules": RULES, "editable_roles": None, "outbound_nat": None,
                    "separator_revision": self.revision, "separators": [{"id": "d" * 32, "tab": "lan", "color": "warning", "text": "Servers", "position": 0}],
                    "automatic": {"lan": [{"kind": "antilockout", "ports": [443, 80]}]},
                    "counters": {"a" * 32: {"evaluations": 9, "packets": 12, "bytes": 1536, "states": 2, "state_creations": 3}}}
        if path == "/api/v1/firewall/nat/port-forwards":
            return {"revision": self.revision, "forwards": [{"id": "c" * 32, "enabled": True, "protocol": "udp", "public_port": 123, "interface": "lan",
                    "destination": "address:lan", "destination_not": True, "no_redirect": True, "filter": "rules"}]}
        return None

    def write(self, command, path, body):
        self.ok({"id": "b" * 32, "rules": RULES})


class RuleOptionBrowserTests(AdvancedBrowserCase):
    handler = Fixture
    enums = ["FreeSense\\Http\\Firewall\\FirewallForm", "FreeSense\\Http\\Firewall\\PortForwardForm", "FreeSense\\Http\\ApplyChangesForm",
             "FreeSense\\Http\\Firewall\\RuleSeparatorForm"]
    pages = {"/firewall", "/firewall?if=lan", "/firewall/nat/port-forwards"}
    commands = {"/api/v1/firewall/rules": "saveRules", "/api/v1/firewall/nat/port-forwards": "createPortForward",
                "/api/v1/firewall/rules/separators": "createRuleSeparator", "/api/v1/firewall/rules/states": "killRuleStates"}
    name = "rule-options"
    permissions = {"firewall": True, "portForwards": True, "portForwardEditor": True}

    def setUp(self):
        self.server.state = {"counter": 1}
        self.server.descriptors["saveRules"]["fields"]["rules"].update({"ingressRoles": ["lan", "opt1"], "aliasNames": [], "portAliasNames": [],
                                                               "ingressPassRoles": {"inet": ["lan", "opt1"], "inet6": ["lan", "opt1"]}})
        self.server.descriptors["createRuleSeparator"]["currentRevision"] = "0" * 64
        self.server.descriptors["createPortForward"]["currentRevision"] = "0" * 64
        self.server.descriptors["killRuleStates"] = {"method": "PUT", "path": "/api/v1/firewall/rules/states", "encoding": "json",
                                                     "fields": {"id": {"type": "string", "format": "identifier128", "maxBytes": 32, "required": True}},
                                                     "maxRequestBytes": 1024}
        super().setUp()

    def saved(self, command):
        return [put["body"] for put in self.server.puts if put["command"] == command][-1]

    def test_advanced_rule_options_follow_action_and_protocol(self):
        self.sign_in("/firewall")
        self.page.get_by_role("button", name="Edit rule 1", exact=True).click()
        dialog = self.page.get_by_role("dialog")
        dialog.get_by_text("Advanced Options", exact=True).click()
        dialog.get_by_label("Maximum state entries", exact=True).fill("100")
        dialog.get_by_label("Allow IP options", exact=True).check()
        dialog.get_by_label("Source operating system", exact=True).fill("Linux")
        dialog.get_by_label("State type", exact=True).select_option("sloppy")
        self.shot("rule-editor")
        dialog.get_by_label("Action", exact=True).select_option("block")
        expect(dialog.get_by_label("Maximum state entries", exact=True)).to_be_hidden()
        expect(dialog.get_by_label("Source operating system", exact=True)).to_be_visible()
        dialog.get_by_label("Action", exact=True).select_option("pass")
        dialog.get_by_role("button", name="Save rule", exact=True).click()
        expect(self.page.get_by_role("dialog")).to_have_count(0)
        rule = self.saved("saveRules")["rules"][0]
        self.assertEqual((rule["max_states"], rule["allow_options"], rule["os"], rule["state_type"]), (100, True, "Linux", "sloppy"))
        for absent in ("no_sync", "max_src_nodes", "tcp_flags", "dscp"):
            self.assertNotIn(absent, rule)

    def test_rule_tab_extras_limits_separators_and_copy(self):
        self.sign_in("/firewall?if=lan")
        expect(self.page.get_by_text("Anti-Lockout Rule")).to_be_visible()
        expect(self.page.get_by_text("Servers", exact=True)).to_be_visible()
        expect(self.page.locator("[data-rule-states]")).to_have_text("2/1.5 KiB")
        self.shot("rule-tab")
        self.page.get_by_role("button", name="Add rule to the top", exact=True).click()
        dialog = self.page.get_by_role("dialog")
        dialog.get_by_label("Protocol", exact=True).select_option("tcp")
        dialog.get_by_label("Source", exact=True).fill("any")
        dialog.get_by_label("Destination", exact=True).fill("any")
        dialog.get_by_text("Advanced Options", exact=True).click()
        dialog.get_by_label("Maximum new connections per source", exact=True).fill("15")
        dialog.get_by_label("Per how many seconds", exact=True).fill("5")
        dialog.get_by_label("State policy", exact=True).select_option("floating")
        dialog.get_by_label("No XMLRPC sync", exact=True).check()
        self.shot("rule-editor-limits")
        dialog.get_by_label("State type", exact=True).select_option("none")
        expect(dialog.get_by_label("Maximum new connections per source", exact=True)).to_be_hidden()
        dialog.get_by_label("State type", exact=True).select_option("synproxy")
        dialog.get_by_role("button", name="Save rule", exact=True).click()
        expect(self.page.get_by_role("dialog")).to_have_count(0)
        rule = self.saved("saveRules")["rules"][0]
        self.assertEqual((rule["max_src_conn_rate"], rule["max_src_conn_rate_seconds"], rule["state_policy"], rule["state_type"], rule["no_config_sync"]),
                         (15, 5, "floating", "synproxy", True))
        self.page.get_by_role("checkbox", name="Select rule 1", exact=True).check()
        self.page.get_by_role("button", name="Copy selected", exact=True).click()
        dialog = self.page.get_by_role("dialog")
        dialog.get_by_label("Destination interface", exact=True).select_option("opt1")
        dialog.get_by_label("Convert interface definitions", exact=True).check()
        self.shot("rule-copy")
        dialog.get_by_role("button", name="Paste", exact=True).click()
        expect(self.page.get_by_role("dialog")).to_have_count(0)
        copy = self.saved("saveRules")["rules"][-1]
        self.assertEqual((copy["interface"], copy["source"], "id" in copy), ("opt1", "network:opt1", False))
        self.page.get_by_role("button", name="Add separator", exact=True).click()
        dialog = self.page.get_by_role("dialog")
        dialog.get_by_label("Separator", exact=True).fill("Printers")
        dialog.get_by_role("button", name="Save separator", exact=True).click()
        expect(self.page.get_by_role("dialog")).to_have_count(0)
        self.assertEqual((self.saved("createRuleSeparator")["tab"], self.saved("createRuleSeparator")["position"]), ("lan", 1))
        self.page.set_viewport_size({"width": 390, "height": 844})
        self.assertLessEqual(self.page.evaluate("() => document.documentElement.scrollWidth - document.documentElement.clientWidth"), 1)
        self.shot("rule-tab-narrow")

    def test_translation_only_forward(self):
        self.sign_in("/firewall/nat/port-forwards")
        expect(self.page.get_by_role("cell").filter(has_text="! address:lan")).to_be_visible()
        expect(self.page.get_by_text("Firewall rules decide").first).to_be_visible()
        self.page.get_by_role("button", name="Add forward", exact=True).click()
        dialog = self.page.get_by_role("dialog")
        dialog.get_by_label("Filter rule association", exact=True).select_option("rules")
        dialog.get_by_label("Include First WAN port", exact=True).check()
        dialog.get_by_label("First WAN port", exact=True).fill("53")
        dialog.get_by_label("Include First target port", exact=True).check()
        dialog.get_by_label("First target port", exact=True).fill("53")
        dialog.get_by_label("Redirect target address", exact=True).fill("127.0.0.1")
        dialog.get_by_label("Other destination", exact=True).fill("address:lan")
        dialog.get_by_label("Invert destination", exact=True).check()
        self.shot("forward-editor")
        self.page.set_viewport_size({"width": 390, "height": 844})
        self.assertLessEqual(dialog.evaluate("node => node.scrollWidth - node.clientWidth"), 1)
        self.shot("forward-editor-narrow")
        dialog.get_by_role("button", name="Create forward", exact=True).click()
        expect(self.page.get_by_role("dialog")).to_have_count(0)
        body = self.saved("createPortForward")
        self.assertEqual((body["filter"], body["destination"], body["destination_not"], body["target"], body["no_redirect"]),
                         ("rules", "address:lan", True, "127.0.0.1", False))


if __name__ == "__main__":
    unittest.main()
