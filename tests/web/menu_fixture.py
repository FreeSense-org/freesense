# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
"""The session `navigation` payload for the browser fixtures' fake appliances.

The real payload is NavigationDefinition::navigation() (PHP): {menu, tabs}. menu-catalog.json and tab-groups.json are the catalogues
exported from it (tests/MenuCatalogTest.php fails when the menu export is stale); this module resolves them for a permission set the same way.
"""
import json
from pathlib import Path

CATALOG = json.loads((Path(__file__).with_name("menu-catalog.json")).read_text(encoding="utf-8"))
TAB_GROUPS = json.loads((Path(__file__).with_name("tab-groups.json")).read_text(encoding="utf-8"))
DEFAULT_CONDITIONS = ("dhcp-enabled", "dhcpv6-enabled", "assignable-interfaces")


def navigation(permissions, conditions=DEFAULT_CONDITIONS, interfaces=(), registered=(), packages=()):
    def held(flag):
        return flag == "always" or permissions.get(flag) is True

    pages = {page["id"]: page for page in registered}
    result = []
    for section in CATALOG:
        groups = []
        for group in section["groups"]:
            items = list(group["items"])
            if group.get("generated"):
                items = [{"id": "interfaces-" + entry["id"], "label": entry["label"], "icon": "fa-ethernet", "pageId": "interface-settings",
                          "pagePath": "/interfaces/settings?if=" + entry["id"], "targets": []} for entry in interfaces]
            if section["id"] == "services" and group["id"] == "other":
                items += [{"id": "package-" + page["id"], "label": page["title"], "icon": "fa-puzzle-piece", "pageId": None,
                           "targets": [["/packages/" + page["id"], "packages", None]]} for page in packages]
            out = []
            for item in items:
                if item.get("condition") and item["condition"] not in conditions:
                    continue
                external = bool(item.get("external"))
                if item.get("action"):
                    out.append({"id": item["id"], "label": item["label"], "path": None, "icon": item["icon"], "ported": True,
                                "allowed": {"read": True, "edit": False}, "external": False, "hint": None, "action": item["action"]})
                    continue
                ported = external or bool(item["targets"]) or item.get("pageId") is not None
                path = item.get("path") if external else None
                read, edit = external, False
                if ported and not external:
                    candidates = [(target, held(flag), edit_flag is not None and held(edit_flag)) for target, flag, edit_flag in item["targets"]]
                    page = pages.get(item.get("pageId"))
                    if page:
                        candidates.append((item.get("pagePath", page["path"]), True, page["allowed"]["edit"]))
                    path = candidates[0][0] if candidates else None
                    for target, may, may_edit in candidates:
                        if may:
                            path = path if read else target
                            read, edit = True, edit or may_edit
                entry = {"id": item["id"], "label": item["label"], "path": path, "icon": item["icon"], "ported": ported,
                         "allowed": {"read": read, "edit": edit}, "external": external, "hint": None if ported else "Not ported yet"}
                if item.get("related"):
                    entry["related"] = item["related"]
                out.append(entry)
            if out or group.get("generated"):
                groups.append({"id": group["id"], "label": group["label"], "icon": group["icon"], "items": out})
        result.append({"id": section["id"], "label": section["label"], "icon": section["icon"], "groups": groups})
    return result


def tabs(permissions, conditions=DEFAULT_CONDITIONS, interfaces=(), registered=()):
    """The `tabs` payload: every tab group the permissions allow, generated groups expanded from the interface facts."""
    pages = {page["id"]: page for page in registered}
    result = {}
    for group in TAB_GROUPS.values():
        if group.get("condition") and group["condition"] not in conditions:
            continue
        items = []
        for item in group["items"]:
            if item.get("notPorted"):
                items.append({"label": item["label"], "path": None, "ported": False, "hint": "Not ported yet"})
            elif item.get("pageId"):
                if item["pageId"] in pages:
                    entry = {"label": item["label"], "path": pages[item["pageId"]]["path"], "ported": True}
                    items.append(entry | ({"related": item["related"]} if item.get("related") else {}) | ({"icon": item["icon"]} if item.get("icon") else {}))
            elif permissions.get(item["grant"]) is True:
                entry = {"label": item["label"], "path": item["path"], "ported": True}
                items.append(entry | ({"related": item["related"]} if item.get("related") else {}))
        kind = group.get("generated")
        for interface in interfaces if kind else ():
            keep = {"rules": True, "static": interface.get("ipv4") == "static" and interface.get("prefix4", 0) < 31
                    and interface["id"] != "wan" and not interface.get("unserved"),
                    "ipv6-ra": interface.get("ipv6") in ("static", "track6", "none"),
                    "wireless": bool(interface.get("wireless"))}[kind]
            if not keep:
                continue
            held = "template" in group and permissions.get(group.get("grant")) is True
            if "template" in group and not held and group.get("portedFor") is None:
                continue
            if held and interface["id"] in group.get("portedFor", [interface["id"]]):
                path = group["template"].replace("{id}", interface["id"])
                related = [path + page for page in group.get("subPages", [])]
                items.append({"label": interface["label"], "path": path, "ported": True} | ({"related": related} if related else {}))
            else:
                items.append({"label": interface["label"], "path": None, "ported": False, "hint": "Not ported yet"})
        if items:
            result[group["id"]] = {"id": group["id"], "label": group["label"], "items": items} | ({"parent": group["parent"]} if group.get("parent") else {})
    return result


# The catalogue pages (lib/Http/Pages/*) as the session lists them: id, path, title, module, subPaths, read flag, edit flag.
CATALOGUE = [
    ("general-setup", "/system/general", "General Setup", "/assets/system/general-setup.js", [], "generalSetup", None),
    ("firewall-aliases-all", "/firewall/aliases/all", "All Aliases", "/assets/firewall/aliases-all.js", [], "aliases", None),
    ("setup-guide", "/system/setup-guide", "Setup Guide", "/assets/system/setup-guide.js", [], "setupGuide", None),
    ("system-advanced-network", "/system/advanced/network", "Networking", "/assets/system/advanced-network.js", [], "advancedNetwork", None),
    ("system-advanced-performance", "/system/advanced/performance", "Performance", "/assets/system/performance.js", [], "advancedPerformance", None),
    ("system-advanced-misc", "/system/advanced/miscellaneous", "Miscellaneous", "/assets/system/misc.js", [], "gatewayLoadBalancing", None),
    ("system-advanced-firewall", "/system/advanced/firewall", "Firewall & NAT", "/assets/system/firewall-options.js", [], "advancedFirewall", None),
    ("system-advanced-tunables","/system/advanced/tunables", "System Tunables", "/assets/system/tunables.js", [], "systemTunables", None),
    ("system-advanced-notifications", "/system/advanced/notifications", "Notifications", "/assets/system/notifications.js", [],
     "advancedNotifications", None),
    ("system-advanced-admin", "/system/advanced/admin", "Admin Access", "/assets/system/admin-access.js", [], "adminAccess", None),
    ("system-boot-environments", "/system/boot-environments", "Boot Environments", "/assets/system/boot-environments.js", [], "bootEnvironments", None),
    ("system-boot-environment-settings", "/system/boot-environments/settings", "Settings", "/assets/system/boot-environment-settings.js", [], "bootEnvironments", None),
    ("system-packages-installed", "/system/packages", "Installed Packages", "/assets/system/packages-installed.js", [], "packagesInstalled", None),
    ("system-packages-available", "/system/packages/available", "Available Packages", "/assets/system/packages-available.js", [], "packagesAvailable", None),
    ("system-packages-repositories", "/system/packages/repositories", "Repositories", "/assets/system/packages-repositories.js", [], "packageRepositories", None),
    ("system-packages-install", "/system/packages/install", "Install", "/assets/system/packages-install.js", [], "packageInstall", None),
    ("system-high-availability", "/system/high-availability", "High Availability Sync", "/assets/system/high-availability.js", [], "highAvailability", None),
    ("system-update", "/system/update", "System Update", "/assets/system/system-update.js", [], "systemUpdate", None),
    ("system-update-settings", "/system/update/settings", "Update Settings", "/assets/system/update-settings.js", [], "updateSettings", None),
    ("system-usermanager-settings", "/system/user-manager/settings", "Settings", "/assets/system/auth-settings.js", [], "userManagerSettings", None),
    ("system-authservers", "/system/user-manager/authservers", "Authentication Servers", "/assets/system/auth-servers.js", [], "authServers", None),
    ("system-certificate-authorities", "/system/certificates/authorities", "Authorities", "/assets/system/certificate-authorities.js", [],
     "certificateAuthorities", None),
    ("system-certificate-list", "/system/certificates/certificates", "Certificates", "/assets/system/certificates.js", [], "certificates", None),
    ("system-certificate-revocation", "/system/certificates/revocation", "Revocation", "/assets/system/certificate-revocation.js", [],
     "certificateRevocation", None),
    ("system-certificate-renew", "/system/certificates/renew", "Renew", "/assets/system/certificate-renew.js", ["/ca/{id}", "/cert/{id}"],
     "certificateRenewal", "certificateRenewalReview"),
    ("system-restapi-settings", "/system/rest-api/settings", "Settings", "/assets/system/rest-api-settings.js", [], "restApi", None),
    ("system-restapi-listeners", "/system/rest-api/listeners", "Listeners", "/assets/system/rest-api-listeners.js", [], "restApi", None),
    ("system-restapi-guide", "/system/rest-api/guide", "Guide", "/assets/system/rest-api-guide.js", [], "restApi", None),
    ("system-restapi-explorer", "/system/rest-api/explorer", "API Explorer", "/assets/system/rest-api-explorer.js", [], "restApi", None),
    ("diagnostics-crash-reporter", "/diagnostics/crash-reporter", "Crash Reporter", "/assets/diagnostics/crash-reporter.js", ["/file/{id}"],
     "crashReporter", None),
    ("firewall-schedules", "/firewall/schedules", "Schedules", "/assets/firewall/schedules.js", [], "schedules", None),
    ("virtual-ips", "/firewall/virtual-ips", "Virtual IPs", "/assets/firewall/virtual-ips.js", ["/edit", "/edit/{id}"], "virtualIps",
     "virtualIpEditor"),
    ("interface-assignments", "/interfaces/assignments", "Interface Assignments", "/assets/interfaces/assignments.js", [], "assignments", None),
    ("interfaces-vlans", "/interfaces/vlans", "VLANs", "/assets/interfaces/vlans.js", ["/edit", "/edit/{id}"], "vlans", None),
    ("interfaces-bridges", "/interfaces/bridges", "Bridges", "/assets/interfaces/bridges.js", ["/edit", "/edit/{id}"], "bridges", None),
    ("interfaces-laggs", "/interfaces/laggs", "LAGGs", "/assets/interfaces/laggs.js", ["/edit", "/edit/{id}"], "laggs", None),
    ("interfaces-wireless", "/interfaces/wireless", "Wireless", "/assets/interfaces/wireless.js", ["/edit", "/edit/{id}"], "wireless", None),
    ("interfaces-qinqs", "/interfaces/qinqs", "QinQs", "/assets/interfaces/qinqs.js", ["/edit", "/edit/{id}"], "qinqs", None),
    ("interfaces-ppps", "/interfaces/ppps", "PPPs", "/assets/interfaces/ppps.js", ["/edit", "/edit/{id}"], "ppps", None),
    ("interfaces-gres", "/interfaces/gres", "GREs", "/assets/interfaces/gres.js", ["/edit", "/edit/{id}"], "gres", None),
    ("interfaces-gifs", "/interfaces/gifs", "GIFs", "/assets/interfaces/gifs.js", ["/edit", "/edit/{id}"], "gifs", None),
    ("interfaces-vxlans", "/interfaces/vxlans", "VXLANs", "/assets/interfaces/vxlans.js", ["/edit", "/edit/{id}"], "vxlans", None),
    ("interface-settings", "/interfaces/settings", "Interfaces", "/assets/interfaces/interface.js", [], "wan", None),
    ("diagnostics-backup", "/diagnostics/backup", "Backup & Restore", "/assets/diagnostics/backup.js", [], "backup", None),
    ("diagnostics-backup-remote", "/diagnostics/backup/remote", "Remote Backup", "/assets/diagnostics/backup-remote.js", [], "backup", None),
    ("dns-host-overrides", "/services/dns/host-overrides", "Host Overrides", "/assets/services/dns-hosts.js", ["/edit", "/edit/{id}"],
     "resolver", "dnsHostEditor"),
]


TAB_GROUP_OF = {**{page: "system-advanced" for page in ("system-advanced-network", "system-advanced-performance", "system-advanced-misc",
                                                         "system-advanced-firewall", "system-advanced-tunables", "system-advanced-notifications",
                                                         "system-advanced-admin")},
                **{page: "system-certificates" for page in ("system-certificate-authorities", "system-certificate-list", "system-certificate-revocation",
                                                           "system-certificate-renew")},
                "system-update-settings": "system-update", "system-update": "system-update", "system-boot-environments": "system-bootenv", "system-boot-environment-settings": "system-bootenv",
                **{page: "system-packages" for page in ("system-packages-installed", "system-packages-available", "system-packages-repositories", "system-packages-install")},
                "system-high-availability": "system-high-availability",
                "system-usermanager-settings": "system-usermanager", "system-authservers": "system-usermanager", **{page: "system-restapi" for page in ("system-restapi-settings", "system-restapi-listeners",
                                                                                    "system-restapi-guide", "system-restapi-explorer")},
                "interface-assignments": "interfaces", "dns-host-overrides": "services-dnsresolver",
                "diagnostics-backup": "diagnostics-backup", "diagnostics-backup-remote": "diagnostics-backup",
                **{"interfaces-" + name: "interfaces" for name in ("vlans", "bridges", "laggs", "wireless", "qinqs", "ppps", "gres", "gifs", "vxlans")}}


def catalogue_pages(permissions):
    """The session `pages` records of the catalogue pages the permission flags allow (what PageCatalog::navigationFor lists)."""
    return [{"id": page_id, "path": path, "title": title, "module": module, "subPaths": sub_paths, "menuSection": "System", "menuParent": None,
             "tabGroup": TAB_GROUP_OF.get(page_id),
             "allowed": {"read": True, "edit": edit is not None and permissions.get(edit) is True}}
            for page_id, path, title, module, sub_paths, read, edit in CATALOGUE if permissions.get(read) is True]


def with_menu(reply, **facts):
    """Add the navigation and catalogue payloads to a fixture's session reply ({"data": {"permissions": ...}})."""
    data = reply["data"]
    pages = data.get("pages") or catalogue_pages(data["permissions"])
    facts.setdefault("registered", pages)
    data["navigation"] = {"menu": navigation(data["permissions"], **facts),
                          "tabs": tabs(data["permissions"], conditions=facts.get("conditions", DEFAULT_CONDITIONS), interfaces=facts.get("interfaces", ()),
                                       registered=facts["registered"])}
    if pages:
        data["pages"] = pages
    return reply
