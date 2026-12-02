"""VPN > IPsec (Tunnels, Mobile Clients, Pre-Shared Keys, Advanced Settings) and Status > IPsec in Chromium against a fixture appliance.

Descriptors come from the real PHP command enums; page data has the shape of Http/Ipsec/IpsecPage and Http/Ipsec/IpsecStatusPage. All synthetic.
"""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
import copy
import unittest

from playwright.sync_api import expect
import ui_helpers  # noqa: F401  (installs the form-grid sweep; see ui_helpers.py)
from ui_helpers import sends

from advanced_fixture import AdvancedBrowserCase, AdvancedFixture

TUNNELS = "/vpn/ipsec"
MOBILE = "/vpn/ipsec/mobile"
KEYS = "/vpn/ipsec/keys"
ADVANCED = "/vpn/ipsec/advanced"
STATUS = "/status/ipsec"
API = "/api/v1"

P1_VALUES = {"descr": "Site A", "disabled": False, "iketype": "ikev2", "mode": "main", "protocol": "inet", "interface": "wan", "remotegw": "198.51.100.2",
             "authentication_method": "pre_shared_key", "pskey": "", "certref": "", "pkcs11certref": "", "pkcs11pin": "", "caref": "", "myid_type": "myaddress",
             "myid_data": "", "peerid_type": "peeraddress", "peerid_data": "",
             "encryption": [{"algorithm": "aes", "keylen": "256", "hash": "sha256", "prf": "sha256", "dhgroup": "14"}], "prfselect_enable": False,
             "lifetime": "28800", "rekey_time": "", "reauth_time": "", "rand_time": "", "startaction": "", "closeaction": "", "dpd_enable": True,
             "dpd_delay": "10", "dpd_maxfail": "5", "nat_traversal": "on", "mobike": "off", "ikeport": "", "nattport": "", "gw_duplicates": False,
             "splitconn": False, "tfc_enable": False, "tfc_bytes": ""}
P2_VALUES = {"descr": "LAN to A", "disabled": False, "mode": "tunnel", "localid_type": "lan", "localid_address": "", "localid_netbits": "",
             "natlocalid_type": "none", "natlocalid_address": "", "natlocalid_netbits": "", "remoteid_type": "network", "remoteid_address": "10.20.0.0",
             "remoteid_netbits": "16", "proto": "esp", "ealgos": [{"algorithm": "aes", "keylen": "auto"}], "halgos": ["hmac_sha256"], "pfsgroup": "14",
             "lifetime": "3600", "rekey_time": "", "rand_time": "", "pinghost": "", "keepalive": False}
AUTH = {"cert": "Mutual Certificate", "pre_shared_key": "Mutual PSK"}
MOBILE_VALUES = {"enable": True, "user_source": ["Local Database"], "group_source": False, "auth_groups": [], "radiusaccounting": False, "pool_enable": True,
                 "pool_address": "10.7.200.0", "pool_netbits": "24", "pool_enable_v6": False, "pool_address_v6": "", "pool_netbits_v6": "120",
                 "radius_ip_priority_enable": False, "net_list_enable": True, "dns_domain_enable": False, "dns_domain": "", "dns_split_enable": False,
                 "dns_split": "", "dns_server_enable": False, "dns_server1": "", "dns_server2": "", "dns_server3": "", "dns_server4": "",
                 "save_passwd_enable": False, "wins_server_enable": False, "wins_server1": "", "wins_server2": "", "pfs_group_enable": False, "pfs_group": "0",
                 "login_banner_enable": False, "login_banner": "", "radius_advanced": False, "radius_retransmit_base": "", "radius_retransmit_timeout": "",
                 "radius_retransmit_tries": "", "radius_sockets": ""}
LEVELS = {k: "1" for k in ("dmn", "mgr", "ike", "chd", "job", "cfg", "knl", "net", "asn", "enc", "imc", "imv", "pts", "tls", "esp", "lib")}
ADVANCED_VALUES = {"uniqueids": "replace", "filtermode": "enc", "port": "", "port_nat_t": "", "dns_interval": "", "enableinterfacesuse": False,
                   "makebeforebreak": False, "maxexchange": "", "ikev2_retransmit_enable": False, "ikev2_retransmit_tries": "", "ikev2_retransmit_timeout": "",
                   "ikev2_retransmit_base": "", "ikev2_retransmit_jitter": "", "ikev2_retransmit_limit": "", "compression": False, "async_crypto": False,
                   "strictcrlpolicy": False, "pkcs11support": False, "unityplugin": False, "acceptunencryptedmainmode": False, "autoexcludelanaddress": True,
                   "ipsecbypass": False, "bypassrules": [], "logging": LEVELS}


def fresh_state():
    return {"counter": 1, "pending": True, "rows": [
        {"ikeid": "1", "disabled": False, "mobile": False, "descr": "Site A", "iketype": "IKEv2", "interface": "wan", "remoteGateway": "198.51.100.2",
         "protocol": "IPv4", "mode": "", "authentication": "Mutual PSK", "proposal": "AES (256 bits) SHA256 DH 14", "connection": "con1",
         "phase2": [{"uniqid": "5f1a00000001", "reqid": "1", "disabled": False, "mode": "Tunnel IPv4", "modeValue": "tunnel", "descr": "LAN to A",
                     "local": "LAN subnet", "remote": "10.20.0.0/16", "protocol": "ESP", "proposal": "AES (auto); SHA256; PFS 14", "vtiAssigned": False},
                    {"uniqid": "5f1a00000005", "reqid": "5", "disabled": False, "mode": "Routed (VTI)", "modeValue": "vti", "descr": "Routed",
                     "local": "10.99.0.1", "remote": "10.99.0.2", "protocol": "ESP", "proposal": "AES (128 bits)", "vtiAssigned": True}]},
        {"ikeid": "2", "disabled": True, "mobile": False, "descr": "Branch B", "iketype": "IKEv1", "interface": "wan", "remoteGateway": "peer.example.test",
         "protocol": "IPv4", "mode": "Aggressive", "authentication": "Mutual Certificate", "proposal": "AES (128 bits) SHA1 DH 2", "connection": "con2", "phase2": []}],
        "keys": [{"id": "0", "ident": "roadwarrior@example.test", "type": "EAP", "identType": "email", "poolAddress": "10.7.201.0", "poolNetbits": "28",
                  "dnsAddress": "192.0.2.12"}]}


STATUS_DATA = {"running": True, "installed": True, "enabled": True, "summary": {"up": 1, "connecting": 0, "down": 1, "waiting": 0, "children": 1}, "rows": [
    {"kind": "sa", "status": "connected", "state": "ESTABLISHED", "conid": "con1", "uniqueid": "4", "ikeid": "1", "descr": "Site A", "established": 3725,
     "version": "2", "role": "Initiator", "local": {"id": "192.0.2.1", "host": "192.0.2.1:4500", "nat": False, "spi": "aa"},
     "remote": {"id": "198.51.100.2", "user": "", "host": "198.51.100.2:4500", "nat": False, "spi": "bb", "vips": []}, "rekey": 25000, "reauth": 0,
     "algorithms": ["AES_CBC (256)", "HMAC_SHA2_256_128", "MODP_2048"],
     "children": [{"state": "INSTALLED", "name": "con1", "uniqueid": "9", "descr": "Multiple", "uniqid": "", "local": ["192.168.1.0/24"], "remote": ["10.20.0.0/16"],
                   "spiIn": "c1", "spiOut": "c2", "rekey": 3000, "life": 3600, "install": 60, "algorithms": ["AES_GCM_16 (128)"], "ipcomp": "",
                   "bytesIn": 840, "bytesOut": 504, "packetsIn": 6, "packetsOut": 6}],
     "down": [{"conid": "con1", "descr": "Spare", "uniqid": "5f1a00000009", "local": "192.168.2.0/24", "remote": "10.22.0.0/16"}]},
    {"kind": "config", "status": "down", "conid": "con2", "ikeid": "2", "descr": "Branch B", "mobile": False, "version": "IKEv1",
     "local": {"id": "fw.example.test", "host": "192.0.2.1"}, "remote": {"id": "CN=peer.example.test", "host": "peer.example.test"}, "children": [], "down": []}]}


class Fixture(AdvancedFixture):
    def read(self, path):
        s = self.server.state
        base = {"revision": self.revision, "pending": s["pending"], "installed": True, "labels": {}}
        if path.startswith(API + TUNNELS + "?") or path == API + TUNNELS:
            return base | {"rows": copy.deepcopy(s["rows"]), "mobileEnabled": True, "hasMobilePhase1": False}
        if path.startswith(API + TUNNELS + "/phase1/edit"):
            mobile = "mobile=1" in path
            return base | {"values": dict(P1_VALUES) if "/edit/1" in path else dict(P1_VALUES, descr="", remotegw="", authentication_method="xauth_psk_server" if mobile else "pre_shared_key"),
                           "ikeid": "1" if "/edit/1" in path else "", "mobile": mobile, "pskSet": "/edit/1" in path,
                           "authMethods": {"xauth_psk_server": "Mutual PSK + Xauth", "eap-mschapv2": "EAP-MSChapv2"} if mobile else AUTH,
                           "interfaces": {"wan": "WAN", "lan": "LAN"}}
        if path.startswith(API + TUNNELS + "/phase2/edit"):
            edit = "/edit/5f1a00000001" in path
            return base | {"values": dict(P2_VALUES) if edit else dict(P2_VALUES, descr="", remoteid_address=""), "uniqid": "5f1a00000001" if edit else "",
                           "ikeid": "1", "mobile": False, "phase1": "Site A",
                           "localTypes": {"address": "Address", "network": "Network", "wan": "WAN subnet", "lan": "LAN subnet"}}
        if path == API + MOBILE:
            return base | {"values": dict(MOBILE_VALUES), "sources": {"Local Database": "Local Database"}, "groups": {}, "hasMobilePhase1": True}
        if path == API + KEYS:
            return base | {"rows": copy.deepcopy(s["keys"]), "users": ["alice"]}
        if path == API + ADVANCED:
            return base | {"values": copy.deepcopy(ADVANCED_VALUES), "labels": {"loglevel": {"-1": "Silent", "0": "Audit", "1": "Control", "2": "Diag", "3": "Raw", "4": "Highest"}}}
        if path.startswith(API + STATUS + "/leases"):
            return {"running": True, "installed": True, "enabled": True, "mobile": True, "pools": [{"name": "mobile-pool-v4", "base": "10.7.200.0", "online": 1,
                    "offline": 0, "size": 254, "leases": [{"host": "10.7.200.1", "status": "online", "id": "roadwarrior"}]}]}
        if path.startswith(API + STATUS + "/sad"):
            return {"running": True, "installed": True, "enabled": True, "rows": [{"src": "192.0.2.1", "dst": "198.51.100.2", "proto": "esp", "spi": "ce33e4bc",
                    "reqid": "00000001", "ealgo": "aes-gcm-16", "data": "840"}]}
        if path.startswith(API + STATUS + "/spd"):
            return {"running": True, "installed": True, "enabled": True, "rows": [{"srcid": "192.168.1.0/24", "dstid": "10.20.0.0/16", "dir": "out", "proto": "esp",
                    "src": "192.0.2.1", "dst": "198.51.100.2", "level": "unique", "reqid": "1", "scope": "global"}]}
        if path == API + STATUS:
            return copy.deepcopy(STATUS_DATA)
        return None

    def write(self, command, path, body):
        s = self.server.state
        if command == "saveIpsecPhase1":
            if body.get("remotegw") == "bad host":
                self.fail(422, "invalid_fields", "Check the IPsec settings.", {"remotegw": "A valid remote gateway address or host name must be specified."})
                return
            s["pending"] = True
            self.ok({"ikeid": body.get("ikeid") or "3", "message": "Phase 1 saved. Apply the changes to activate them."})
        elif command == "saveIpsecPhase2":
            self.ok({"uniqid": body.get("uniqid") or "5f1a0000000a", "message": "Phase 2 saved. Apply the changes to activate them."})
        elif command == "ipsecTunnelAction":
            if body["action"] == "toggle-phase1":
                for row in s["rows"]:
                    if row["ikeid"] == body["target"]:
                        row["disabled"] = not row["disabled"]
            self.ok({"message": "Saved configuration changes for IPsec tunnels. Apply the changes to activate them."})
        elif command == "applyIpsec":
            s["pending"] = False
            self.ok({"state": "running", "tunnels": 1, "notes": [], "firewall": "applied", "message": "IPsec changes applied."})
        elif command in ("saveIpsecMobile", "saveIpsecKey", "removeIpsecKey", "saveIpsecSettings"):
            self.ok({"message": "Saved."})
        elif command == "deleteIpsecSa":
            self.ok({"message": "Security association deleted."})
        elif command == "controlIpsec":
            self.ok({"message": "Disconnect requested." if body["action"] == "disconnect" else "Connect requested."})


def page(page_id, path, title, module, tab, parent="IPsec", section="VPN", sub=None):
    return {"id": page_id, "path": path, "title": title, "module": module, "subPaths": sub or [], "menuSection": section, "menuParent": parent,
            "tabGroup": tab, "allowed": {"read": True, "edit": True}}


class IpsecBrowserTests(AdvancedBrowserCase):
    handler = Fixture
    enums = ["FreeSense\\Http\\Ipsec\\IpsecTunnelForm", "FreeSense\\Http\\Ipsec\\IpsecSettingsForm", "FreeSense\\Http\\Ipsec\\IpsecControlForm"]
    pages = {TUNNELS, MOBILE, KEYS, ADVANCED, STATUS, STATUS + "/leases", STATUS + "/sad", STATUS + "/spd", TUNNELS + "/phase1/edit/1"}
    commands = {API + TUNNELS + "/phase1": "saveIpsecPhase1", API + TUNNELS + "/phase2": "saveIpsecPhase2", API + TUNNELS + "/action": "ipsecTunnelAction",
                API + TUNNELS + "/apply": "applyIpsec", API + MOBILE: "saveIpsecMobile", API + KEYS + "/save": "saveIpsecKey", API + KEYS + "/remove": "removeIpsecKey",
                API + ADVANCED: "saveIpsecSettings", API + STATUS + "/control": "controlIpsec", API + STATUS + "/sad/delete": "deleteIpsecSa"}
    permissions = {}
    name = "ipsec"

    def setUp(self):
        self.server.state = fresh_state()
        self.server.session_extra = {"pages": [
            page("vpn-ipsec-tunnels", TUNNELS, "Tunnels", "/assets/vpn/ipsec-tunnels.js", "vpn-ipsec", sub=["/phase1/edit", "/phase1/edit/{id}", "/phase2/edit", "/phase2/edit/{id}"]),
            page("vpn-ipsec-mobile", MOBILE, "Mobile Clients", "/assets/vpn/ipsec-mobile.js", "vpn-ipsec"),
            page("vpn-ipsec-keys", KEYS, "Pre-Shared Keys", "/assets/vpn/ipsec-keys.js", "vpn-ipsec", sub=["/edit", "/edit/{id}"]),
            page("vpn-ipsec-settings", ADVANCED, "Advanced Settings", "/assets/vpn/ipsec-settings.js", "vpn-ipsec"),
            page("status-ipsec", STATUS, "Overview", "/assets/status/ipsec.js", "status-ipsec", section="Status"),
            page("status-ipsec-leases", STATUS + "/leases", "Leases", "/assets/status/ipsec-leases.js", "status-ipsec", section="Status"),
            page("status-ipsec-sad", STATUS + "/sad", "SADs", "/assets/status/ipsec-sad.js", "status-ipsec", section="Status"),
            page("status-ipsec-spd", STATUS + "/spd", "SPDs", "/assets/status/ipsec-spd.js", "status-ipsec", section="Status")]}
        super().setUp()

    def dialog(self):
        return self.page.locator("dialog[open]")

    def test_tunnel_list_with_nested_phase2_rows(self):
        self.sign_in(TUNNELS)
        expect(self.page.locator("thead th")).to_have_text(["Status", "Tunnel", "Remote gateway / networks", "Authentication / protocol", "Proposal", "Actions"])
        expect(self.page.locator("tbody tr")).to_have_count(2)
        self.page.get_by_role("button", name="2 phase 2").click()
        expect(self.page.locator("tbody tr")).to_have_count(4)
        expect(self.page.get_by_role("row", name="LAN to A")).to_contain_text("LAN subnet → 10.20.0.0/16")
        expect(self.page.get_by_role("row", name="Routed").get_by_role("button", name="Delete")).to_be_disabled()
        self.page.get_by_label("Search tunnels").fill("branch")
        expect(self.page.locator("tbody tr")).to_have_count(1)
        self.assertIn("q=branch", self.page.url)
        self.shot("tunnels")

    def test_apply_banner_applies(self):
        self.sign_in(TUNNELS)
        expect(self.page.get_by_text("The IPsec tunnel configuration has been changed.")).to_be_visible()
        self.page.get_by_role("button", name="Apply Changes").click()
        expect(self.page.locator(".fs-toast[data-kind=success] [data-text]")).to_have_attribute("data-text", "IPsec changes applied.")
        self.assertEqual(self.server.puts[-1]["command"], "applyIpsec")

    def test_phase1_editor_tabs_conditions_and_save(self):
        self.sign_in(TUNNELS)
        self.page.get_by_role("button", name="Edit phase 1 Site A").click()
        dialog = self.dialog()
        expect(dialog.get_by_role("heading", name="Edit Phase 1: Site A")).to_be_visible()
        for name in ("General", "Authentication", "Proposal", "Expiration", "Advanced"):
            expect(dialog.get_by_role("link", name=name, exact=True)).to_be_visible()
        expect(dialog.get_by_label("Remote gateway", exact=True)).to_have_value("198.51.100.2")
        dialog.get_by_role("link", name="Authentication", exact=True).click()
        psk = dialog.get_by_label("Pre-shared key", exact=True)
        expect(psk).to_have_value("")
        expect(psk).to_have_attribute("placeholder", "A key is stored; leave empty to keep it")
        expect(dialog.get_by_label("Negotiation mode", exact=True)).to_be_hidden()
        dialog.get_by_label("Authentication method", exact=True).select_option("cert")
        expect(psk).to_be_hidden()
        expect(dialog.get_by_label("My certificate", exact=True)).to_be_visible()
        dialog.get_by_label("Authentication method", exact=True).select_option("pre_shared_key")
        dialog.get_by_role("link", name="General", exact=True).click()
        dialog.get_by_label("Description", exact=True).fill("Site A main")
        self.shot("phase1-editor")
        dialog.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.locator(".fs-toast[data-kind=success] [data-text]")).to_have_attribute("data-text", "Phase 1 saved. Apply the changes to activate them.")
        body = self.server.puts[-1]["body"]
        self.assertEqual((body["ikeid"], body["descr"], body["pskey"], body["remotegw"]), ("1", "Site A main", "", "198.51.100.2"))
        self.assertEqual(body["encryption"][0]["algorithm"], "aes")

    def test_each_editor_tab_shows_its_own_panel(self):
        self.sign_in(TUNNELS)
        self.page.get_by_role("button", name="Edit phase 1 Site A").click()
        dialog = self.dialog()
        panels = {"General": "General Information", "Authentication": "Phase 1 Proposal (Authentication)",
                  "Proposal": "Phase 1 Proposal (Encryption Algorithm)", "Expiration": "Expiration and Replacement", "Advanced": "Advanced Options"}
        for tab, title in panels.items():
            dialog.get_by_role("link", name=tab, exact=True).click()
            expect(dialog.get_by_role("link", name=tab, exact=True)).to_have_attribute("aria-current", "page")
            visible = dialog.locator("[data-form-panel]:visible [data-panel-title]")
            expect(visible).to_have_text([title])
            for other in panels:
                if other != tab:
                    expect(dialog.get_by_role("link", name=other, exact=True)).not_to_have_attribute("aria-current", "page")
            self.shot("phase1-tab-" + tab.lower())

    def test_phase1_error_opens_its_tab(self):
        self.sign_in(TUNNELS)
        self.page.get_by_role("button", name="Edit phase 1 Site A").click()
        dialog = self.dialog()
        dialog.get_by_label("Remote gateway", exact=True).fill("bad host")
        dialog.get_by_role("button", name="Save", exact=True).click()
        expect(dialog.get_by_text("A valid remote gateway address or host name must be specified.")).to_be_visible()

    def test_phase1_direct_link_opens_the_editor(self):
        self.sign_in(TUNNELS + "/phase1/edit/1")
        expect(self.dialog().get_by_role("heading", name="Edit Phase 1: Site A")).to_be_visible()

    def test_phase2_add_from_row_action(self):
        self.sign_in(TUNNELS)
        self.page.get_by_role("button", name="Add phase 2 to Site A").click()
        dialog = self.dialog()
        expect(dialog.get_by_role("heading", name="Add Phase 2 (Site A)")).to_be_visible()
        dialog.get_by_label("Description", exact=True).fill("Second")
        dialog.get_by_role("link", name="Networks", exact=True).click()
        expect(dialog.get_by_label("Local address", exact=True)).to_be_hidden()
        dialog.get_by_label("Remote address", exact=True).fill("10.30.0.0")
        dialog.get_by_label("Remote mask", exact=True).fill("24")
        dialog.get_by_role("link", name="General", exact=True).click()
        dialog.get_by_label("Mode", exact=True).select_option("transport")
        dialog.get_by_role("link", name="Networks", exact=True).click()
        expect(dialog.get_by_label("Local network", exact=True)).to_be_hidden()
        dialog.get_by_role("link", name="General", exact=True).click()
        dialog.get_by_label("Mode", exact=True).select_option("tunnel")
        self.shot("phase2-editor")
        dialog.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.locator(".fs-toast[data-kind=success] [data-text]")).to_have_attribute("data-text", "Phase 2 saved. Apply the changes to activate them.")
        body = self.server.puts[-1]["body"]
        self.assertEqual((body["ikeid"], body["uniqid"], body["descr"], body["remoteid_address"]), ("1", "", "Second", "10.30.0.0"))

    def test_toggle_phase1(self):
        self.sign_in(TUNNELS)
        with sends(self.page):
            self.page.get_by_role("row", name="Site A").get_by_role("button", name="Disable").click()
        put = self.server.puts[-1]
        self.assertEqual((put["command"], put["body"]["action"], put["body"]["target"]), ("ipsecTunnelAction", "toggle-phase1", "1"))

    def test_mobile_clients_conditional_rows(self):
        self.sign_in(MOBILE)
        expect(self.page.locator("#content").get_by_role("heading", name="Mobile Clients", exact=True)).to_be_visible()
        expect(self.page.get_by_label("Network", exact=True)).to_have_value("10.7.200.0")
        self.page.get_by_text("DNS", exact=True).first.click()
        expect(self.page.get_by_label("Default domain", exact=True)).to_be_hidden()
        self.page.get_by_label("DNS Default Domain", exact=True).check()
        expect(self.page.get_by_label("Default domain", exact=True)).to_be_visible()
        self.page.get_by_label("Default domain", exact=True).fill("example.test")
        self.shot("mobile")
        with sends(self.page):
            self.page.get_by_role("button", name="Save", exact=True).click()
        body = self.server.puts[-1]["body"]
        self.assertEqual((body["dns_domain_enable"], body["dns_domain"], body["user_source"]), (True, "example.test", ["Local Database"]))

    def test_keys_list_masks_and_editor(self):
        self.sign_in(KEYS)
        expect(self.page.locator("thead th")).to_have_text(["Identifier", "Type", "Pre-shared key", "EAP options", "Actions"])
        expect(self.page.get_by_role("row", name="roadwarrior@example.test")).to_contain_text("••••••")
        expect(self.page.get_by_role("row", name="alice")).to_contain_text("Edited in the User Manager")
        add = self.page.get_by_role("button", name="Add", exact=True)
        expect(add.locator("i.fa-plus[aria-hidden=true]")).to_have_count(1)
        self.assertIn("theme-primary", add.get_attribute("class").split())
        add.click()
        dialog = self.dialog()
        expect(dialog.get_by_label("Virtual Address Pool", exact=True)).to_be_hidden()
        dialog.get_by_label("Secret type", exact=True).select_option("EAP")
        expect(dialog.get_by_label("Virtual Address Pool", exact=True)).to_be_visible()
        dialog.get_by_label("Identifier", exact=True).fill("carol")
        dialog.get_by_label("Pre-Shared Key", exact=True).fill("carol-secret")
        self.shot("keys")
        with sends(self.page):
            dialog.get_by_role("button", name="Save", exact=True).click()
        body = self.server.puts[-1]["body"]
        self.assertEqual((body["ident"], body["type"], body["psk"], body["id"]), ("carol", "EAP", "carol-secret", ""))

    def test_advanced_settings_save(self):
        self.sign_in(ADVANCED)
        expect(self.page.get_by_label("IPsec Filter Mode", exact=True)).to_have_value("enc")
        self.page.get_by_label("Configure Unique IDs as", exact=True).select_option("keep")
        self.shot("advanced")
        with sends(self.page):
            self.page.get_by_role("button", name="Save", exact=True).click()
        body = self.server.puts[-1]["body"]
        self.assertEqual((body["uniqueids"], body["autoexcludelanaddress"], body["logging"]["ike"]), ("keep", True, "1"))

    def test_status_overview_nested_and_disconnect(self):
        self.sign_in(STATUS)
        expect(self.page.locator("thead th")).to_have_text(["Status", "Tunnel", "Local", "Remote", "Role", "Timers", "Algorithms", "Actions"])
        expect(self.page.get_by_role("row", name="Site A")).to_contain_text("Connected")
        expect(self.page.get_by_role("row", name="Branch B")).to_contain_text("Disconnected")
        self.page.get_by_role("button", name="1 child SAs, 1 down").click()
        expect(self.page.get_by_role("row", name="Spare")).to_contain_text("10.22.0.0/16")
        self.shot("status")
        self.page.on("dialog", lambda d: d.accept())
        self.page.get_by_role("row", name="Site A").first.get_by_role("button", name="Disconnect", exact=True).click()
        confirm = self.page.locator("dialog[open]")
        if confirm.count():
            confirm.get_by_role("button", name="Disconnect").last.click()
        expect(self.page.get_by_text("Disconnect requested.")).to_be_visible()
        body = self.server.puts[-1]["body"]
        self.assertEqual((body["action"], body["type"], body["conid"], body["uniqueid"]), ("disconnect", "ike", "con1", "4"))

    def test_narrow_viewport_has_no_page_overflow(self):
        self.page.set_viewport_size({"width": 360, "height": 800})
        for path, name in ((TUNNELS, "tunnels-360"), (MOBILE, "mobile-360"), (STATUS, "status-360")):
            self.sign_in(path)
            self.page.locator("tbody tr, form [data-form-actions]").first.wait_for(state="attached")
            width = self.page.evaluate("() => document.documentElement.scrollWidth")
            self.assertLessEqual(width, 360, f"{path} overflows at 360 px ({width})")
            self.shot(name)

    def test_status_tabs_leases_sad_spd(self):
        self.sign_in(STATUS + "/leases")
        expect(self.page.get_by_role("row", name="roadwarrior")).to_contain_text("10.7.200.1")
        self.sign_in(STATUS + "/sad")
        expect(self.page.get_by_role("row", name="ce33e4bc")).to_contain_text("aes-gcm-16")
        self.page.on("dialog", lambda d: d.accept())
        self.page.get_by_role("button", name="Delete SA 0xce33e4bc").click()
        confirm = self.page.locator("dialog[open]")
        if confirm.count():
            confirm.get_by_role("button", name="Delete").last.click()
        expect(self.page.get_by_text("Security association deleted.")).to_be_visible()
        body = self.server.puts[-1]["body"]
        self.assertEqual((body["src"], body["dst"], body["proto"], body["spi"]), ("192.0.2.1", "198.51.100.2", "esp", "0xce33e4bc"))
        self.sign_in(STATUS + "/spd")
        expect(self.page.get_by_role("row", name="10.20.0.0/16")).to_contain_text("Outbound")
        self.shot("spd")


if __name__ == "__main__":
    unittest.main()
