"""Diagnostics > Backup & Restore and Remote Backup in Chromium against a fixture appliance (synthetic data, real PHP
command descriptors)."""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
import base64
import os
import unittest
from pathlib import Path

from playwright.sync_api import expect
import ui_helpers  # noqa: F401  (installs the form-grid sweep; see ui_helpers.py)

from advanced_fixture import AdvancedBrowserCase, AdvancedFixture

EVIDENCE = Path(os.environ.get("FREESENSE_SHOTS") or Path(__file__).resolve().parents[5] / "test-lab/freesense20-backup/web")
BACKUP, REMOTE = "/diagnostics/backup", "/diagnostics/backup/remote"
PAGES = [("diagnostics-backup", BACKUP, "Backup & Restore", "/assets/diagnostics/backup.js", "backup"),
         ("diagnostics-backup-remote", REMOTE, "Remote Backup", "/assets/diagnostics/backup-remote.js", "backupRemote")]
AREAS = [{"value": "aliases", "label": "Aliases", "extra": False}, {"value": "dhcpd", "label": "DHCP Server", "extra": True},
         {"value": "system", "label": "System", "extra": False}]


def target(identifier, descr, kind, **values):
    row = {"id": identifier, "type": kind, "descr": descr, "retention": 30, "enable": True, "include_sshkeys": False, "include_extra": False,
           "s3_path_style": False, "has_s3_secret_key": kind == "s3", "has_dav_password": False, "fingerprint": "", "sftp_pubkey": "",
           "last_success": "", "last_file": "", "last_error": "", "attempted": False}
    for field in ("s3_endpoint", "s3_region", "s3_bucket", "s3_prefix", "s3_access_key", "dav_url", "dav_username", "sftp_host", "sftp_port",
                  "sftp_username", "sftp_path", "sftp_hostkey"):
        row[field] = ""
    return row | values


class Fixture(AdvancedFixture):
    def read(self, path):
        if path == "/api/v1" + BACKUP:
            return {"present": AREAS, "areas": AREAS + [{"value": "vlans", "label": "VLANS", "extra": False}]}
        if path == "/api/v1" + REMOTE:
            return {"settings": {"enable": True, "hasPassphrase": True, "frequency": "daily", "weekday": 0, "hour": 2, "minute": 17,
                                 "onchange": False, "notify_success": False},
                    "areas": AREAS,
                    "targets": [target("a1", "Office object storage", "s3", s3_endpoint="https://s3.example.org", s3_region="auto",
                                       s3_bucket="backups", last_success="2026-11-28 02:17",
                                       last_file="fw.home.arpa-20261128-021700-0a1b2c3d.xml", attempted=True),
                                target("b2", "NAS", "webdav", dav_url="https://nas.example.org/dav/", last_error="HTTP 401", attempted=True)]}
        return None

    def do_PUT(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        command = self.headers.get("X-FreeSense-Command")
        self.server.puts.append({"command": command, "body": raw.decode("utf-8", "replace")})
        if command == "downloadConfigurationBackup":
            self.reply(200, {"data": {"name": "config-fw.home.arpa-20261129100000.xml", "data": base64.b64encode(b"<freesense/>").decode()}})
        elif command == "restoreConfigurationBackup":
            self.reply(200, {"data": {"message": "Restored. The firewall is rebooting; the settings are in effect when it is back.",
                                      "rebooting": True, "warnings": ["OPT1 uses the port em9."]}})
        elif command == "listRemoteBackups":
            self.reply(200, {"data": {"names": ["fw.home.arpa-20261128-021700-0a1b2c3d.xml"]}})
        else:
            self.reply(200, {"data": {"message": "Saved."}})


class BackupBrowserTests(AdvancedBrowserCase):
    handler = Fixture
    enums = ["FreeSense\\Http\\Backup\\BackupForm", "FreeSense\\Http\\Backup\\RemoteBackupForm"]
    pages = {BACKUP, REMOTE}
    permissions = {"backup": True, "configurationHistory": True, "configurationImport": True}

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.server.session_extra = {"pages": [{"id": i, "path": p, "title": t, "module": m, "subPaths": [], "menuSection": "Diagnostics",
                                               "menuParent": None, "tabGroup": "diagnostics-backup", "allowed": {"read": True, "edit": False}}
                                              for i, p, t, m, _ in PAGES]}
        EVIDENCE.mkdir(parents=True, exist_ok=True)

    def setUp(self):
        self.server.state = {"counter": 1}
        super().setUp()
        self.page.on("dialog", lambda dialog: dialog.accept())

    def shots(self, name):
        self.page.screenshot(path=EVIDENCE / f"{name}-1280.png", full_page=True)
        self.page.set_viewport_size({"width": 390, "height": 844})
        self.assertLessEqual(self.page.evaluate("document.documentElement.scrollWidth - document.documentElement.clientWidth"), 0, name)
        self.page.screenshot(path=EVIDENCE / f"{name}-390.png", full_page=True)
        self.page.set_viewport_size({"width": 1280, "height": 1000})

    def test_download_options_follow_the_area_and_the_file_is_saved(self):
        self.sign_in(BACKUP)
        area = self.page.get_by_label("Backup area", exact=True)
        expect(area).to_be_visible()
        expect(self.page.get_by_label("Skip packages", exact=True)).to_be_visible()
        expect(self.page.get_by_label("Password", exact=True).first).to_be_hidden()
        self.shots("backup")
        area.select_option("aliases")
        expect(self.page.get_by_label("Skip packages", exact=True)).to_be_hidden()
        expect(self.page.get_by_label("Include extra data", exact=True)).to_be_hidden()
        area.select_option("dhcpd")
        expect(self.page.get_by_label("Include extra data", exact=True)).to_be_visible()
        with self.page.expect_download() as download:
            self.page.get_by_role("button", name="Download configuration as XML").click()
        self.assertEqual(download.value.suggested_filename, "config-fw.home.arpa-20261129100000.xml")
        sent = self.server.puts[-1]
        self.assertEqual(sent["command"], "downloadConfigurationBackup")
        self.assertIn('"backuparea":"dhcpd"', sent["body"])
        self.assertIn('"backupssh":false', sent["body"])

    def test_restore_confirms_and_reports(self):
        self.sign_in(BACKUP)
        self.page.get_by_label("Configuration file", exact=True).set_input_files(
            files=[{"name": "config.xml", "mimeType": "text/xml", "buffer": b"<freesense format='2.0'/>"}])
        self.page.get_by_role("button", name="Restore Configuration").click()
        expect(self.page.get_by_text("The firewall is rebooting")).to_be_visible()
        expect(self.page.get_by_text("OPT1 uses the port em9.")).to_be_visible()
        body = self.server.puts[-1]["body"]
        self.assertIn('name="reboot"\r\n\r\ntrue', body)

    def test_remote_targets_editor_and_browse(self):
        self.sign_in(REMOTE)
        expect(self.page.get_by_text("Office object storage")).to_be_visible()
        expect(self.page.get_by_text("HTTP 401")).to_be_visible()
        self.shots("remote")
        self.page.locator("[data-toolbar]").get_by_role("button", name="Add target").click()
        dialog = self.page.locator("dialog[open]")
        expect(dialog.get_by_label("Endpoint URL", exact=True)).to_be_visible()
        expect(dialog.get_by_label("Folder URL", exact=True)).to_be_hidden()
        dialog.get_by_label("Storage type", exact=True).select_option("sftp")
        expect(dialog.get_by_role("button", name="Fetch host key")).to_be_visible()
        expect(dialog.get_by_label("Endpoint URL", exact=True)).to_be_hidden()
        self.page.screenshot(path=EVIDENCE / "remote-target-dialog.png")
        self.page.keyboard.press("Escape")
        self.page.get_by_role("button", name="Browse and restore backups on NAS").click()
        expect(self.page.locator("dialog[open]").get_by_text("0a1b2c3d.xml")).to_be_visible()
        self.page.screenshot(path=EVIDENCE / "remote-browse.png")


if __name__ == "__main__":
    unittest.main()
