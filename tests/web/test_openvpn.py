"""VPN > OpenVPN (Servers, Clients, Client Specific Overrides) and Status > OpenVPN in Chromium against a fixture appliance.

Descriptors come from the real PHP command enums; page data has the shape of Http/OpenVpn/OpenVpnPage and Http/OpenVpn/OpenVpnStatusPage. All synthetic.
"""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
import unittest

from playwright.sync_api import expect
import ui_helpers  # noqa: F401  (installs the form-grid sweep; see ui_helpers.py)

from advanced_fixture import AdvancedBrowserCase, AdvancedFixture

SERVERS = "/vpn/openvpn/servers"
CLIENTS = "/vpn/openvpn/clients"
CSC = "/vpn/openvpn/csc"
STATUS = "/status/openvpn"
API = "/api/v1"
CIPHERS = ["AES-128-GCM", "AES-256-CBC", "AES-256-GCM", "CHACHA20-POLY1305"]

LABELS = {
    "modes": {"p2p_tls": "Peer to Peer ( SSL/TLS )", "p2p_shared_key": "Peer to Peer ( Shared Key )", "server_tls": "Remote Access ( SSL/TLS )",
              "server_user": "Remote Access ( User Auth )", "server_tls_user": "Remote Access ( SSL/TLS + User Auth )"},
    "clientModes": {"p2p_tls": "Peer to Peer ( SSL/TLS )", "p2p_shared_key": "Peer to Peer ( Shared Key )"},
    "protocols": {"UDP4": "UDP on IPv4 only", "UDP6": "UDP on IPv6 only", "TCP4": "TCP on IPv4 only", "TCP6": "TCP on IPv6 only",
                  "UDP": "UDP IPv4 and IPv6 on all interfaces (multihome)", "TCP": "TCP IPv4 and IPv6 on all interfaces (multihome)"},
    "devModes": {"tun": "tun - Layer 3 Tunnel Mode", "tap": "tap - Layer 2 Tap Mode"},
    "topologies": {"subnet": "Subnet -- One IP address per client in a common subnet", "net30": "net30 -- Isolated /30 network per client"},
    "tlsModes": {"auth": "TLS Authentication", "crypt": "TLS Encryption and Authentication"},
    "keyDirections": {"default": "Use default direction", "0": "Direction 0", "1": "Direction 1", "2": "Both directions"},
    "dhLengths": {"2048": "2048 bit", "3072": "3072 bit", "4096": "4096 bit", "6144": "6144 bit", "8192": "8192 bit", "none": "ECDH Only"},
    "certDepths": {"": "Do Not Check", "1": "One (Client+Server)", "2": "Two (Client+Intermediate+Server)"},
    "allowCompression": {"asym": "Asymmetric", "no": "Refuse any non-stub compression (Most secure)", "yes": "Compress packets"},
    "compression": {"": "Disable Compression [Omit Preference]", "lz4-v2": "LZ4 Compression v2 [compress lz4-v2]"},
    "pingMethods": {"keepalive": "keepalive -- Use keepalive helper to define ping configuration", "ping": "ping -- Define ping/ping-exit/ping-restart manually"},
    "pingActions": {"ping_restart": "ping-restart -- Restart OpenVPN after timeout", "ping_exit": "ping-exit -- Exit OpenVPN after timeout"},
    "serverExitNotify": {"none": "Disabled", "1": "Reconnect to this server / Retry once", "2": "Reconnect to next server / Retry twice"},
    "clientExitNotify": {"none": "Disabled", "1": "Retry 1x", "2": "Retry 2x"},
    "verbosity": {str(n): str(n) for n in range(12)}, "createGw": {"both": "Both", "v4only": "IPv4 only", "v6only": "IPv6 only"},
    "buffers": {"": "Default", "65536": "64 KiB"}, "netbiosTypes": {"0": "none", "1": "b-node", "2": "p-node", "4": "m-node", "8": "h-node"},
    "proxyAuth": {"none": "none", "basic": "basic", "ntlm": "ntlm"},
    "resetOptions": {"default": "Keep all server options (default)", "push_reset": "Reset all options", "remove_specified": "Remove specified options"},
    "removeOptions": {"remove_route": "Local Routes & Gateways", "remove_dnsservers": "DNS Servers"},
    "overridePingActions": {"default": "Default", "ping_restart": "ping-restart -- Restart OpenVPN after timeout", "ping_exit": "ping-exit -- Exit OpenVPN after timeout"},
}
OPTIONS = {"interfaces": {"wan": "WAN", "lan": "LAN", "wan|198.51.100.9": "198.51.100.9 (VIP)", "lo0": "Localhost", "any": "any"},
           "bridges": {"none": "none", "wan": "WAN", "lan": "LAN"}, "authorities": {"65a1b2c3d4e5f": "Lab CA"},
           "certificates": {"65a1b2c3d4e60": {"label": "vpn-server (CA: Lab CA)", "server": True}, "65a1b2c3d4e61": {"label": "branch (CA: Lab CA)", "server": False}},
           "revocations": {"65a1b2c3d4e62": "Lab CRL (CA: Lab CA)"}, "authServers": {"Local Database": "Local Database", "Corp RADIUS": "Corp RADIUS"},
           "tlsServers": {"1": "OpenVPN Server 1: Remote access"}, "roles": {"wan": "WAN", "lan": "LAN"},
           "ciphers": {name: name for name in CIPHERS} | {"none": "None (No Encryption)"},
           "digests": {"SHA256": "SHA256", "SHA512": "SHA512", "none": "None (No Authentication)"}, "curves": {"none": "Use Default", "prime256v1": "prime256v1"}}
SERVER = {"description": "Remote access", "disable": False, "mode": "server_tls_user", "authmode": ["Local Database"], "protocol": "UDP4", "dev_mode": "tun",
          "interface": "wan", "local_port": "1194", "tlsauth_enable": True, "autotls_enable": False, "has_tls_key": True, "tls_type": "auth", "tlsauth_keydir": "default",
          "caref": "65a1b2c3d4e5f", "crlref": "", "ocspcheck": False, "ocspurl": "", "certref": "65a1b2c3d4e60", "dh_length": "2048", "ecdh_curve": "none",
          "data_ciphers": ["AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305"], "data_ciphers_fallback": "AES-256-CBC", "digest": "SHA256", "cert_depth": "1",
          "strictusercn": False, "remote_cert_tls": True, "tunnel_network": "10.8.0.0/24", "local_network": "192.168.1.0/24", "topology": "subnet",
          "allow_compression": "no", "compression": "", "dns_domain_enable": True, "dns_domain": "vpn.example", "dns_server_enable": True, "dns_server1": "192.168.1.1",
          "username_as_common_name": True, "exit_notify": "1", "inactive_seconds": "300", "ping_method": "keepalive", "keepalive_interval": "10",
          "keepalive_timeout": "60", "create_gw": "both", "verbosity_level": "1", "custom_options": ""}
CLIENT = {"description": "Head office", "disable": False, "mode": "p2p_tls", "protocol": "UDP4", "dev_mode": "tun", "interface": "wan", "local_port": "",
          "server_addr": "203.0.113.9", "server_port": "1194", "proxy_authtype": "none", "caref": "65a1b2c3d4e5f", "certref": "65a1b2c3d4e61", "crlref": "",
          "tlsauth_enable": True, "has_tls_key": True, "tls_type": "auth", "tlsauth_keydir": "default", "auth_user": "branch", "has_auth_pass": True,
          "data_ciphers": ["AES-256-GCM"], "data_ciphers_fallback": "AES-256-CBC", "digest": "SHA256", "tunnel_network": "10.9.0.0/30",
          "remote_network": "192.168.50.0/24", "topology": "subnet", "allow_compression": "no", "compression": "", "exit_notify": "1", "ping_method": "keepalive",
          "create_gw": "both", "verbosity_level": "3"}
OVERRIDE = {"description": "Alice laptop", "disable": False, "common_name": "alice", "block": False, "server_list": [], "override_options": "default",
            "remove_options": [], "keep_minimal": False, "tunnel_network": "10.8.0.50/24", "local_network": "192.168.2.0/24", "ping_action": "default"}


def fresh_state():
    return {"counter": 1, "servers": [{"vpnid": 1, "assigned": False, "values": dict(SERVER)},
                                      {"vpnid": 3, "assigned": True, "values": dict(SERVER, description="Branch shared key", mode="p2p_shared_key", protocol="TCP",
                                                                                     local_port="1195", tunnel_network="10.10.0.0/30")}],
            "clients": [{"vpnid": 2, "assigned": False, "values": dict(CLIENT)}], "csc": [{"id": 0, "values": dict(OVERRIDE)}]}


class Fixture(AdvancedFixture):
    def read(self, path):
        s = self.server.state
        base = {"revision": self.revision, "options": OPTIONS, "labels": LABELS}
        if path == API + SERVERS:
            return base | {"rows": s["servers"], "defaults": {"mode": "p2p_tls", "protocol": "UDP4", "dev_mode": "tun", "interface": "wan", "local_port": "1196",
                                                              "data_ciphers": ["AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305"], "data_ciphers_fallback": "AES-256-CBC",
                                                              "digest": "SHA256", "dh_length": "2048", "tlsauth_enable": True, "autotls_enable": True,
                                                              "autokey_enable": True, "tls_type": "auth", "tlsauth_keydir": "default", "cert_depth": "1",
                                                              "topology": "subnet", "allow_compression": "no", "compression": "", "exit_notify": "1",
                                                              "create_gw": "both", "verbosity_level": "1", "ping_method": "keepalive", "remote_cert_tls": True,
                                                              "inactive_seconds": "300", "username_as_common_name": True}}
        if path == API + CLIENTS:
            return base | {"rows": s["clients"], "defaults": {"mode": "p2p_tls", "protocol": "UDP4", "dev_mode": "tun", "interface": "wan", "server_port": "1194",
                                                              "data_ciphers": ["AES-256-GCM"], "data_ciphers_fallback": "AES-256-CBC", "digest": "SHA256",
                                                              "tlsauth_enable": True, "autotls_enable": True, "autokey_enable": True, "tls_type": "auth",
                                                              "tlsauth_keydir": "default", "topology": "subnet", "proxy_authtype": "none", "exit_notify": "1",
                                                              "create_gw": "both", "verbosity_level": "1", "ping_method": "keepalive", "allow_compression": "no"}}
        if path == API + CSC:
            return base | {"rows": s["csc"], "defaults": {"override_options": "default", "ping_action": "default", "netbios_ntype": "0"}}
        if path == API + STATUS:
            return {"time": 1795000000, "servers": [{"vpnid": 1, "instance": "server1", "mode": "server_tls_user", "port": "1194", "name": "Remote access UDP4:1194",
                                                       "running": True, "clients": [{"common_name": "alice", "remote_host": "198.51.100.7:51000", "virtual_addr": "10.8.0.2",
                                                                                     "virtual_addr6": "", "bytes_recv": "1200", "bytes_sent": "3400",
                                                                                     "connect_time": "2026-11-27 18:00:00", "connect_time_unix": "1795000000",
                                                                                     "user_name": "alice", "client_id": "4", "peer_id": "0", "cipher": "AES-256-GCM"}],
                                                       "routes": [{"virtual_addr": "10.8.0.2", "common_name": "alice", "remote_host": "198.51.100.7:51000",
                                                                   "last_time": "2026-11-27 18:00:01"}]}],
                    "peers": [], "clients": [{"vpnid": 2, "instance": "client2", "port": "", "name": "Head office UDP4",
                                              "link": {"state": "CONNECTED", "status": "Connected (Success)", "connect_time_unix": "1795000000",
                                                       "virtual_addr": "10.9.0.2", "remote_host": "203.0.113.9", "remote_port": "1194",
                                                       "local_host": "198.51.100.2", "local_port": "40000", "bytes_recv": "99", "bytes_sent": "77"}}]}
        return None

    def write(self, command, path, body):
        s = self.server.state
        if command == "saveOpenVpnServer":
            if body["local_port"] == "1195":
                self.fail(422, "invalid_fields", "Check the highlighted fields.", {"local_port": "The specified 'Local port' is in use. Please select another value"})
                return
            vpnid = int(body["vpnid"] or 4)
            values = {k: v for k, v in body.items() if k not in {"revision", "vpnid", "tls", "shared_key"}}
            s["servers"] = [r for r in s["servers"] if r["vpnid"] != vpnid] + [{"vpnid": vpnid, "assigned": False, "values": values}]
            self.ok({"vpnid": vpnid, "instance": f"server{vpnid}", "message": "OpenVPN server added." if not body["vpnid"] else "OpenVPN server updated.",
                     "service": {"state": "running", "pid": 4242}})
        elif command == "removeOpenVpnServer":
            s["servers"] = [r for r in s["servers"] if str(r["vpnid"]) != body["vpnid"]]
            self.ok({"message": "Server successfully deleted."})
        elif command == "saveOpenVpnClient":
            self.ok({"vpnid": 2, "instance": "client2", "message": "OpenVPN client updated.", "service": {"state": "running", "pid": 4243}})
        elif command == "saveOpenVpnOverride":
            self.ok({"id": 0, "message": "Client specific override updated.", "service": {"state": "applied"}})
        elif command == "killOpenVpnClient":
            self.ok({"message": "Client disconnected."})
        elif command == "restartOpenVpnInstance":
            self.ok({"message": "OpenVPN instance restarted."})


def page(page_id, path, title, module, read, tab="vpn-openvpn"):
    return {"id": page_id, "path": path, "title": title, "module": module, "subPaths": [], "menuSection": "VPN", "menuParent": "OpenVPN",
            "tabGroup": tab, "allowed": {"read": True, "edit": True}}


class OpenVpnBrowserTests(AdvancedBrowserCase):
    handler = Fixture
    enums = ["FreeSense\\Http\\OpenVpn\\OpenVpnServerForm", "FreeSense\\Http\\OpenVpn\\OpenVpnClientForm", "FreeSense\\Http\\OpenVpn\\OpenVpnOverrideForm", "FreeSense\\Http\\OpenVpn\\OpenVpnStatusForm"]
    pages = {SERVERS, CLIENTS, CSC, STATUS}
    commands = {API + SERVERS: "saveOpenVpnServer", API + SERVERS + "/remove": "removeOpenVpnServer", API + CLIENTS: "saveOpenVpnClient",
                API + CLIENTS + "/remove": "removeOpenVpnClient", API + CSC: "saveOpenVpnOverride", API + CSC + "/remove": "removeOpenVpnOverride",
                API + STATUS + "/kill": "killOpenVpnClient", API + STATUS + "/restart": "restartOpenVpnInstance"}
    permissions = {"openvpnServers": True}
    name = "openvpn"

    def setUp(self):
        self.server.state = fresh_state()
        self.server.session_extra = {"pages": [page("vpn-openvpn-servers", SERVERS, "Servers", "/assets/vpn/openvpn-servers.js", True),
                                               page("vpn-openvpn-clients", CLIENTS, "Clients", "/assets/vpn/openvpn-clients.js", True),
                                               page("vpn-openvpn-csc", CSC, "Client Specific Overrides", "/assets/vpn/openvpn-csc.js", True),
                                               page("status-openvpn", STATUS, "OpenVPN", "/assets/status/openvpn.js", True, None)]}
        super().setUp()

    def open(self, path):
        self.sign_in(path)
        expect(self.page.locator("table").first).to_be_visible()

    def dialog(self):
        return self.page.locator("dialog[open]")

    def test_servers_list(self):
        self.open(SERVERS)
        expect(self.page.locator("thead th")).to_have_text(["Interface", "Protocol / Port", "Tunnel Network", "Mode", "Crypto", "Description", "Actions"])
        expect(self.page.locator("tbody tr")).to_have_count(2)
        expect(self.page.get_by_role("row", name="Remote access")).to_contain_text("10.8.0.0/24")
        expect(self.page.get_by_role("button", name="Delete Branch shared key")).to_be_disabled()
        expect(self.page.get_by_role("button", name="Delete Remote access")).to_be_enabled()
        self.page.get_by_label("Search OpenVPN Servers").fill("branch")
        expect(self.page.locator("tbody tr")).to_have_count(1)
        self.assertIn("q=branch", self.page.url)
        self.shot("servers")

    def test_server_editor_keeps_keys_away_and_saves(self):
        self.open(SERVERS)
        self.page.get_by_role("button", name="Edit Remote access").click()
        dialog = self.dialog()
        expect(dialog.get_by_role("heading", name="Edit Remote access")).to_be_visible()
        self.shot("server-editor")
        for title in ("General", "Endpoint", "Cryptographic settings", "Certificate checks", "Tunnel settings", "Client settings",
                      "DNS, NTP and NetBIOS for clients", "Ping and keepalive", "Advanced"):
            expect(dialog.get_by_text(title, exact=True).first).to_be_attached()
        expect(dialog.locator("textarea[name=tls]")).to_have_value("")
        expect(dialog.locator("textarea[name=tls]")).to_have_attribute("placeholder", "Stored key kept when empty")
        expect(dialog.get_by_label("Strict user-CN matching")).to_be_attached()
        dialog.get_by_label("Server mode").select_option("p2p_tls")
        expect(dialog.locator("[data-multiselect][data-computed=authmode]")).to_be_hidden()
        dialog.get_by_label("Server mode").select_option("server_tls_user")
        dialog.get_by_label("Description", exact=True).fill("Remote access 2")
        dialog.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.locator(".fs-toast[data-kind=success] [data-text]")).to_have_attribute("data-text", "OpenVPN server updated.")
        put = self.server.puts[-1]
        self.assertEqual(put["command"], "saveOpenVpnServer")
        self.assertEqual((put["body"]["vpnid"], put["body"]["description"], put["body"]["tls"], put["body"]["authmode"]), ("1", "Remote access 2", "", ["Local Database"]))
        self.assertEqual(put["body"]["data_ciphers"], ["AES-128-GCM", "AES-256-GCM", "CHACHA20-POLY1305"])

    def test_server_error_is_shown_next_to_the_field(self):
        self.open(SERVERS)
        self.page.get_by_role("button", name="Add", exact=True).click()
        dialog = self.dialog()
        dialog.get_by_label("Local port").fill("1195")
        dialog.get_by_role("button", name="Save", exact=True).click()
        expect(dialog.locator("[data-error-for=local_port]")).to_contain_text("in use")

    def test_clients_password_is_never_shown(self):
        self.open(CLIENTS)
        expect(self.page.get_by_role("row", name="Head office")).to_contain_text("203.0.113.9:1194")
        self.page.get_by_role("button", name="Edit Head office").click()
        dialog = self.dialog()
        expect(dialog.locator("input[name=auth_pass], [data-computed=auth_pass]")).to_have_count(1)
        expect(dialog.locator("input[type=password]").first).to_have_value("")
        dialog.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.locator(".fs-toast[data-kind=success] [data-text]")).to_have_attribute("data-text", "OpenVPN client updated.")
        self.assertNotIn("auth_pass", self.server.puts[-1]["body"])

    def test_overrides_reset_options(self):
        self.open(CSC)
        expect(self.page.get_by_role("row", name="alice")).to_contain_text("Alice laptop")
        self.page.get_by_role("button", name="Edit Alice laptop").click()
        dialog = self.dialog()
        dialog.locator("summary", has_text="Server options").click()
        expect(dialog.locator("[data-multiselect][data-computed=remove_options]")).to_be_hidden()
        dialog.get_by_label("Reset Server Options").select_option("remove_specified")
        expect(dialog.locator("[data-multiselect][data-computed=remove_options]")).to_be_visible()
        dialog.get_by_label("DNS Servers", exact=True).first.check()
        dialog.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.locator(".fs-toast[data-kind=success] [data-text]")).to_have_attribute("data-text", "Client specific override updated.")
        body = self.server.puts[-1]["body"]
        self.assertEqual((body["id"], body["override_options"], body["common_name"]), ("0", "remove_specified", "alice"))

    def test_status_and_disconnect(self):
        self.open(STATUS)
        expect(self.page.get_by_role("heading", name="Remote access UDP4:1194")).to_be_visible()
        expect(self.page.get_by_role("row", name="alice")).to_contain_text("10.8.0.2")
        expect(self.page.get_by_text("Connected (Success)")).to_be_visible()
        self.page.on("dialog", lambda d: d.accept())
        self.page.get_by_role("button", name="Disconnect alice").click()
        confirm = self.page.locator("dialog[open]").get_by_role("button", name="Confirm")
        if confirm.count():
            confirm.click()
        expect(self.page.locator(".fs-toast[data-kind=success] [data-text]")).to_have_attribute("data-text", "Client disconnected.")
        body = self.server.puts[-1]["body"]
        self.assertEqual((self.server.puts[-1]["command"], body["instance"], body["client_id"]), ("killOpenVpnClient", "server1", "4"))
        self.shot("status")

    def test_no_overflow(self):
        for path in (SERVERS, CLIENTS, CSC, STATUS):
            self.open(path)
            for width in (360, 1280):
                self.page.set_viewport_size({"width": width, "height": 900})
                # The page content (the shared tab strip is the shell's, reported to bootstrap) stays within the viewport.
                right = self.page.evaluate("""() => Math.max(0, ...[...document.querySelectorAll('main *')].filter(e => !e.closest('.nav-tabs, [data-table-wrap], dialog'))
                    .map(e => e.getBoundingClientRect().right))""")
                self.assertLessEqual(right, width + 1, f"horizontal overflow at {width} on {path}")
            self.page.set_viewport_size({"width": 1280, "height": 1000})


if __name__ == "__main__":
    unittest.main()
