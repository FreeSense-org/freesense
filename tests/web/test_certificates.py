"""System > Certificates (Authorities, Certificates, Revocation, Renew) in Chromium against a fixture appliance.

The command descriptors come from the real PHP classes; every record is synthetic and carries no key or certificate text.
"""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
import unittest

from playwright.sync_api import expect
from ui_helpers import pick

from advanced_fixture import AdvancedBrowserCase, AdvancedFixture

BASE = "/system/certificates"
API = "/api/v1" + BASE
ROOT = "aaaaaaaaaaaaa"
LEAF = "bbbbbbbbbbbbb"
PENDING = "ccccccccccccc"
LIST = "ddddddddddddd"
DAY = 86400
NOW = 1_800_000_000


def authority(refid, descr, internal=True, **extra):
    return {"refid": refid, "descr": descr, "internal": internal, "intermediate": False, "issuer": "self-signed", "certificates": 1,
            "subject": "CN=" + descr, "serialNumber": "01", "validFrom": NOW - DAY, "validUntil": NOW + 3000 * DAY, "expired": False,
            "keyType": "ECDSA 256", "digest": "sha256", "trust": False, "randomserial": False, "serial": 2, "inUse": []} | extra


def certificate(refid, descr, **extra):
    return {"refid": refid, "descr": descr, "pending": False, "issuer": "Lab Root", "caref": ROOT, "subject": "CN=" + descr, "altNames": ["DNS:" + descr],
            "serialNumber": "0A", "validFrom": NOW - DAY, "validUntil": NOW + 300 * DAY, "expired": False, "purpose": "server", "isCa": False, "hasKey": True,
            "keyType": "ECDSA 256", "digest": "sha256", "autorenew": False, "revoked": False, "inUse": []} | extra


class Fixture(AdvancedFixture):
    def read(self, path):
        s = self.server.state
        if path == API + "/authorities":
            signers = [{"refid": r["refid"], "descr": r["descr"]} for r in s["authorities"] if r["internal"]]
            return {"revision": self.revision, "rows": s["authorities"], "signers": signers, "methods": ["internal", "intermediate", "existing"], "maxDays": 7300,
                    "options": self.options()}
        if path == API + "/certificates":
            return {"revision": self.revision, "rows": s["certificates"], "signers": [{"refid": ROOT, "descr": "Lab Root"}],
                    "pending": [{"refid": r["refid"], "descr": r["descr"]} for r in s["certificates"] if r["pending"]],
                    "methods": ["import", "internal", "external", "sign"], "maxDays": 3650, "options": self.options()}
        if path == API + "/revocation":
            return {"revision": self.revision, "rows": [{"refid": ROOT, "descr": "Lab Root", "internal": True, "crls": s["crls"],
                                                          "candidates": [{"refid": LEAF, "descr": "web.lab.test", "serial": "0A"}]}],
                    "reasons": [{"value": "-1", "label": "No Status (default)"}, {"value": "1", "label": "Key Compromise"}],
                    "methods": ["internal", "existing"], "maxDays": 3650}
        if path == API + "/renew":
            return {"revision": self.revision, "maxDays": {"ca": 3650, "cert": 398}, "rows": [
                {"type": "ca", "refid": ROOT, "descr": "Lab Root", "issuer": "self-signed", "validUntil": NOW + 3000 * DAY, "expired": False, "renewable": True},
                {"type": "cert", "refid": LEAF, "descr": "web.lab.test", "issuer": "Lab Root", "validUntil": NOW + 10 * DAY, "expired": False, "renewable": True}]}
        if path == API + "/renew/cert/" + LEAF:
            return {"revision": self.revision, "descr": "web.lab.test", "subject": "CN=web.lab.test", "serial": "0A", "subjectKeyId": "AB:CD", "purpose": "server",
                    "issuer": "CN=Lab Root", "canRenew": True, "reason": "", "rows": [
                        {"property": "Key", "current": "RSA 1024", "secure": "RSA 2048", "changes": True},
                        {"property": "Digest algorithm", "current": "sha256", "secure": "sha256", "changes": False},
                        {"property": "Lifetime (days)", "current": "900", "secure": "398", "changes": True}]}
        return None

    @staticmethod
    def options():
        return {"keyTypes": ["RSA", "ECDSA"], "keyLengths": ["2048", "3072", "4096", "7680"], "curves": ["prime256v1", "secp384r1", "secp521r1"],
                "digests": ["sha256", "sha384", "sha512"], "certificateTypes": ["server", "user", "ca"], "altNameTypes": ["DNS", "IP", "URI", "email"]}

    def write(self, command, path, body):
        s = self.server.state
        if command in ("createCertificateAuthority", "createCertificate") and body.get("cert") == "bad":
            self.fail(422, "invalid_fields", "Check the highlighted fields.", {"cert": "Enter a certificate in X.509 PEM format."})
            return
        if command == "createCertificateAuthority":
            s["authorities"].append(authority("eeeeeeeeeeeee", body["descr"]))
        elif command == "removeCertificateAuthority":
            s["authorities"] = [r for r in s["authorities"] if r["refid"] != body["id"]]
        elif command == "exportCertificateAuthority":
            self.ok({"filename": "Lab-Root." + ("key" if body["part"] == "key" else "crt"), "content": "synthetic export"})
            return
        elif command == "exportCertificate":
            self.ok({"filename": "web.p12", "content": "c3ludGhldGlj", "encoding": "base64"})
            return
        elif command == "createCertificate":
            s["certificates"].append(certificate("fffffffffffff", body["descr"]))
        elif command == "reinstateCertificate":
            s["crls"][0]["revoked"] = []
        self.ok({"refid": body.get("id", "eeeeeeeeeeeee")})


class CertificatesBrowserTests(AdvancedBrowserCase):
    handler = Fixture
    enums = ["FreeSense\\Http\\Certificates\\AuthorityForm", "FreeSense\\Http\\Certificates\\CertificateForm", "FreeSense\\Http\\Certificates\\CrlForm", "FreeSense\\Http\\Certificates\\RenewForm"]
    pages = {BASE + "/authorities", BASE + "/certificates", BASE + "/revocation", BASE + "/renew", BASE + "/renew/cert/" + LEAF}
    commands = {API + "/authorities": "createCertificateAuthority", API + "/authorities/remove": "removeCertificateAuthority",
                API + "/authorities/export": "exportCertificateAuthority", API + "/authorities/edit": "editCertificateAuthority",
                API + "/certificates": "createCertificate", API + "/certificates/export": "exportCertificate", API + "/certificates/edit": "editCertificate",
                API + "/certificates/remove": "removeCertificate", API + "/revocation": "createCertificateRevocationList",
                API + "/revocation/reinstate": "reinstateCertificate", API + "/revocation/revoke": "revokeCertificates", API + "/renew/run": "renewCertificate"}
    permissions = {"certificateAuthorities": True, "certificates": True, "certificateRevocation": True, "certificateRenewal": True,
                   "certificateRenewalReview": True}
    name = "certificates"

    def setUp(self):
        self.server.state = {"counter": 1, "authorities": [authority(ROOT, "Lab Root", inUse=["Web server"]), authority("ggggggggggggg", "Partner CA", internal=False,
                                                                                                                 issuer="external", expired=True)],
                             "certificates": [certificate(LEAF, "web.lab.test", inUse=["Web server"]), certificate("hhhhhhhhhhhhh", "old.lab.test", expired=True),
                                              certificate(PENDING, "Request", pending=True, subject="Request", altNames=[], validUntil=None, validFrom=None, purpose="")],
                             "crls": [{"refid": LIST, "descr": "Lab CRL", "method": "internal", "lifetime": 30, "serial": 3, "inUse": [],
                                       "revoked": [{"refid": LEAF, "descr": "web.lab.test", "serial": "0A", "time": NOW, "reason": 1}]}]}
        super().setUp()

    def open(self, path, heading):
        self.sign_in(path)
        expect(self.page.get_by_role("heading", name=heading, exact=True)).to_be_visible()

    # ---- Authorities
    def test_authorities_list_and_tabs(self):
        self.open(BASE + "/authorities", "Authorities")
        rows = self.page.locator("tbody tr")
        expect(rows).to_have_count(2)
        expect(rows.first).to_contain_text("Lab Root")
        expect(rows.first).to_contain_text("In use (1)")
        expect(self.page.locator("[data-tabs]").get_by_role("link")).to_have_count(4)
        for name in ("Authorities", "Certificates", "Revocation", "Renew"):
            expect(self.page.locator("[data-tabs]").get_by_role("link", name=name, exact=True)).to_be_visible()
        self.page.get_by_role("button", name="Expired (1)").click()
        expect(rows).to_have_count(1)
        expect(rows.first).to_contain_text("Partner CA")
        self.assertIn("filter=expired", self.page.url)
        self.page.get_by_role("button", name="All (2)").click()
        self.page.get_by_label("Search authorities").fill("nothing like this")
        expect(self.page.locator("[data-empty]")).to_contain_text("No match")
        self.page.get_by_role("button", name="Clear filters").click()
        expect(rows).to_have_count(2)
        self.shot("authorities")

    def test_dialog_matrix_fits_the_window(self):
        for mode in ("light", "dark"):
            for width, height, tag in ((1280, 800, "desktop"), (390, 800, "mobile")):
                self.page.set_viewport_size({"width": width, "height": height})
                self.open(BASE + "/authorities", "Authorities")
                self.page.evaluate("m => { document.documentElement.dataset.mode = m; }", mode)
                self.page.locator("[data-toolbar]").get_by_role("button", name="Add", exact=True).click()
                dialog = self.page.locator("dialog[open]")
                expect(dialog).to_be_visible()
                box = dialog.bounding_box()
                self.assertGreaterEqual(box["x"], -1, (mode, tag))
                self.assertLessEqual(box["x"] + box["width"], width + 1, (mode, tag))
                self.assertLessEqual(self.page.evaluate("document.documentElement.scrollWidth"), width + 1, (mode, tag))
                self.shot("dialog-%s-%s" % (mode, tag))
                self.page.keyboard.press("Escape")

    def test_create_dialog_shows_the_panels_of_the_chosen_method(self):
        self.open(BASE + "/authorities", "Authorities")
        self.page.locator("[data-toolbar]").get_by_role("button", name="Add", exact=True).click()
        dialog = self.page.locator("dialog[open]")
        expect(dialog.get_by_role("heading", name="Add Certificate Authority")).to_be_visible()
        expect(dialog.get_by_text("Key and lifetime")).to_be_visible()
        expect(dialog.get_by_text("Existing Certificate Authority", exact=True)).to_be_hidden()
        pick(dialog.get_by_label("Method", exact=True), "existing")
        expect(dialog.get_by_text("Existing Certificate Authority", exact=True)).to_be_visible()
        expect(dialog.get_by_text("Key and lifetime")).to_be_hidden()
        # A hidden field is not sent.
        dialog.get_by_label("Descriptive name", exact=True).fill("Imported")
        dialog.get_by_label("Certificate data", exact=True).fill("bad")
        dialog.get_by_role("button", name="Save", exact=True).click()
        expect(dialog.locator("[data-error-for=cert]")).to_have_text("Enter a certificate in X.509 PEM format.")
        body = self.server.puts[-1]["body"]
        self.assertEqual((body["method"], body["descr"], body["cert"]), ("existing", "Imported", "bad"))
        self.assertFalse({"dn_commonname", "keytype", "lifetime", "caref"} & set(body))
        dialog.get_by_label("Certificate data", exact=True).fill("synthetic")
        dialog.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.locator("tbody tr")).to_have_count(3)
        self.assertEqual(self.server.puts[-1]["command"], "createCertificateAuthority")

    def test_internal_authority_sends_the_key_and_subject_rows(self):
        self.open(BASE + "/authorities", "Authorities")
        self.page.locator("[data-toolbar]").get_by_role("button", name="Add", exact=True).click()
        dialog = self.page.locator("dialog[open]")
        dialog.get_by_label("Descriptive name", exact=True).fill("New root")
        pick(dialog.get_by_label("Key type", exact=True), "ECDSA")
        expect(dialog.get_by_label("Elliptic Curve Name", exact=True)).to_be_visible()
        expect(dialog.get_by_label("Key length", exact=True)).to_be_hidden()
        dialog.get_by_label("Common Name", exact=True).filter(visible=True).fill("New root")
        dialog.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.locator("tbody tr")).to_have_count(3)
        body = self.server.puts[-1]["body"]
        self.assertEqual((body["method"], body["keytype"], body["ecname"], body["lifetime"], body["dn_commonname"]), ("internal", "ECDSA", "prime256v1", 3650, "New root"))
        self.assertNotIn("keylen", body)

    def test_client_validation_uses_the_registered_descriptor(self):
        self.open(BASE + "/authorities", "Authorities")
        self.page.locator("[data-toolbar]").get_by_role("button", name="Add", exact=True).click()
        dialog = self.page.locator("dialog[open]")
        dialog.get_by_label("Lifetime (days)", exact=True).fill("99999")
        dialog.get_by_label("Descriptive name", exact=True).fill("x")
        dialog.get_by_role("button", name="Save", exact=True).click()
        expect(dialog.locator("[data-error-for=lifetime]")).not_to_be_empty()
        self.assertEqual(self.server.puts, [])

    def test_delete_asks_first_and_names_the_object(self):
        self.open(BASE + "/authorities", "Authorities")
        self.page.get_by_role("button", name="Delete Partner CA").click()
        dialog = self.page.locator("dialog[open]")
        expect(dialog.get_by_role("heading", name="Delete Partner CA")).to_be_visible()
        dialog.get_by_role("button", name="Cancel").click()
        self.assertEqual(self.server.puts, [])
        self.page.get_by_role("button", name="Delete Partner CA").click()
        self.page.locator("dialog[open]").get_by_role("button", name="Delete authority").click()
        expect(self.page.locator("tbody tr")).to_have_count(1)
        put = self.server.puts[-1]
        self.assertEqual((put["command"], put["body"]["id"]), ("removeCertificateAuthority", "ggggggggggggg"))

    def test_export_downloads_a_file(self):
        self.open(BASE + "/authorities", "Authorities")
        self.page.get_by_role("button", name="Export Lab Root").click()
        dialog = self.page.locator("dialog[open]")
        pick(dialog.get_by_label("Export", exact=True), "key")
        with self.page.expect_download() as info:
            dialog.get_by_role("button", name="Download").click()
        self.assertEqual(info.value.suggested_filename, "Lab-Root.key")
        self.assertEqual(self.server.puts[-1]["body"], {"id": ROOT, "part": "key"})

    def test_read_only_credential_sees_no_actions(self):
        self.server.writable = False
        self.open(BASE + "/authorities", "Authorities")
        expect(self.page.get_by_role("button", name="Add", exact=True)).to_have_count(0)
        expect(self.page.get_by_role("button", name="Delete Lab Root")).to_have_count(0)
        expect(self.page.get_by_role("button", name="Edit Lab Root")).to_have_count(0)

    # ---- Certificates
    def test_certificate_list_filters_and_actions(self):
        self.open(BASE + "/certificates", "Certificates")
        rows = self.page.locator("tbody tr")
        expect(rows).to_have_count(3)
        expect(self.page.get_by_text("Request pending")).to_be_visible()
        self.page.get_by_role("button", name="Pending (1)").click()
        expect(rows).to_have_count(1)
        expect(self.page.get_by_role("button", name="Complete request Request")).to_be_visible()
        expect(self.page.get_by_role("button", name="Renew Request")).to_have_count(0)
        self.page.get_by_role("button", name="Expired (1)").click()
        expect(rows).to_have_count(1)
        expect(rows.first).to_contain_text("old.lab.test")

    def test_internal_certificate_with_alternative_names(self):
        self.open(BASE + "/certificates", "Certificates")
        self.page.locator("[data-toolbar]").get_by_role("button", name="Add", exact=True).click()
        dialog = self.page.locator("dialog[open]")
        expect(dialog.get_by_text("Issuer and key", exact=True)).to_be_visible()
        expect(dialog.get_by_text("Import", exact=True)).to_be_hidden()
        dialog.get_by_label("Descriptive name", exact=True).fill("new.lab.test")
        dialog.get_by_label("Common Name", exact=True).filter(visible=True).fill("new.lab.test")
        dialog.evaluate("d => d.querySelectorAll('details').forEach(panel => { panel.open = true; })")  # no Expand all inside a modal
        dialog.get_by_role("button", name="Add alternative name").click()
        dialog.get_by_label("Value").first.fill("new.lab.test")
        dialog.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.locator("tbody tr")).to_have_count(4)
        body = self.server.puts[-1]["body"]
        self.assertEqual((body["method"], body["caref"], body["type"], body["lifetime"]), ("internal", ROOT, "user", 398))
        self.assertEqual(body["altnames"], [{"type": "DNS", "value": "new.lab.test"}])
        self.assertFalse({"cert", "csrpaste", "csr_dn_commonname", "pkcs12"} & set(body))

    def test_import_by_pkcs12_offers_file_and_password(self):
        self.open(BASE + "/certificates", "Certificates")
        self.page.locator("[data-toolbar]").get_by_role("button", name="Add", exact=True).click()
        dialog = self.page.locator("dialog[open]")
        pick(dialog.get_by_label("Method", exact=True), "import")
        expect(dialog.get_by_label("Certificate data", exact=True)).to_be_visible()
        pick(dialog.get_by_label("Certificate Type", exact=True).first, "pkcs12")
        expect(dialog.get_by_label("PKCS #12 certificate password")).to_be_visible()
        expect(dialog.get_by_label("Certificate data", exact=True)).to_be_hidden()

    def test_export_pkcs12_asks_for_a_password(self):
        self.open(BASE + "/certificates", "Certificates")
        self.page.get_by_role("button", name="Export web.lab.test").click()
        dialog = self.page.locator("dialog[open]")
        expect(dialog.get_by_label("Export Password")).to_be_hidden()
        pick(dialog.get_by_label("Export", exact=True), "p12")
        dialog.get_by_label("Export Password").fill("correct horse")
        with self.page.expect_download() as info:
            dialog.get_by_role("button", name="Download").click()
        self.assertEqual(info.value.suggested_filename, "web.p12")
        self.assertEqual(self.server.puts[-1]["body"], {"id": LEAF, "part": "p12", "exportpass": "correct horse"})

    # ---- Revocation
    def test_revocation_list_and_reinstate(self):
        self.open(BASE + "/revocation", "Revocation")
        expect(self.page.locator("tbody tr")).to_have_count(1)
        expect(self.page.locator("tbody tr")).to_contain_text("Lab CRL")
        self.page.get_by_role("button", name="Revoked certificates in Lab CRL").click()
        dialog = self.page.locator("dialog[open]")
        expect(dialog.locator("tbody tr")).to_have_count(1)
        expect(dialog.locator("tbody tr")).to_contain_text("Key Compromise")
        dialog.get_by_role("button", name="Reinstate web.lab.test").click()
        expect(self.page.locator("dialog[open]")).to_have_count(0)
        self.assertEqual(self.server.puts[-1]["command"], "reinstateCertificate")
        self.assertEqual(self.server.puts[-1]["body"]["serial"], "0A")

    def test_revoke_by_serial(self):
        self.open(BASE + "/revocation", "Revocation")
        self.page.get_by_role("button", name="Revoked certificates in Lab CRL").click()
        dialog = self.page.locator("dialog[open]")
        pick(dialog.get_by_label("Reason", exact=True), "1")
        dialog.get_by_label("Revoke by Serial", exact=True).fill("77 78")
        dialog.get_by_role("button", name="Add", exact=True).click()
        expect(self.page.locator("dialog[open]")).to_have_count(0)
        body = self.server.puts[-1]["body"]
        self.assertEqual((self.server.puts[-1]["command"], body["crlreason"], body["revokeserial"], body["id"]), ("revokeCertificates", "1", "77 78", LIST))

    # ---- Renew
    def test_renew_review_and_run(self):
        self.open(BASE + "/renew", "Renew")
        rows = self.page.locator("tbody tr")
        expect(rows).to_have_count(2)
        self.page.get_by_role("button", name="Renew web.lab.test").click()
        dialog = self.page.locator("dialog[open]")
        expect(dialog.get_by_text("CN=web.lab.test").first).to_be_visible()
        expect(dialog.locator("tbody tr")).to_have_count(3)
        expect(dialog.get_by_label("Reuse Key", exact=True)).to_be_checked()
        dialog.get_by_label("Strict Security", exact=True).check()
        dialog.get_by_role("button", name="Renew/Reissue").click()
        expect(self.page.locator("dialog[open]")).to_have_count(0)
        put = self.server.puts[-1]
        self.assertEqual((put["command"], put["body"]["type"], put["body"]["refid"], put["body"]["reusekey"], put["body"]["strictsecurity"], put["body"]["reuseserial"]),
                         ("renewCertificate", "cert", LEAF, True, True, False))

    def test_renew_deep_link_opens_the_review(self):
        self.open(BASE + "/renew/cert/" + LEAF, "Renew")
        expect(self.page.locator("dialog[open]").get_by_role("heading", name="Renew or Reissue: web.lab.test")).to_be_visible()

    # ---- Cross-cutting
    def test_german_and_no_overflow(self):
        self.open(BASE + "/certificates", "Certificates")
        self.page.evaluate("import('/assets/shared/language.js').then(m => m.setLanguage('de_DE'))")
        self.page.get_by_role("button", name="Refresh").click()
        expect(self.page.get_by_role("button", name="Hinzufügen", exact=True)).to_be_visible()
        self.page.get_by_role("button", name="Hinzufügen", exact=True).click()
        expect(self.page.locator("dialog[open]").get_by_role("heading", name="Zertifikat hinzufügen")).to_be_visible()
        self.page.keyboard.press("Escape")
        for width in (1280, 360):
            self.page.set_viewport_size({"width": width, "height": 800})
            # The page lays itself out again after the resize and the language change.
            self.page.wait_for_function("width => document.documentElement.scrollWidth <= width", arg=width, timeout=6000)
        self.assertLessEqual(self.page.evaluate("document.documentElement.scrollHeight"), 1600)

    def test_buttons_and_dialogs_are_named(self):
        self.open(BASE + "/authorities", "Authorities")
        unnamed = self.page.evaluate("[...document.querySelectorAll('#content button')].filter(b => !(b.textContent.trim() || b.getAttribute('aria-label'))).length")
        self.assertEqual(unnamed, 0)
        self.page.locator("[data-toolbar]").get_by_role("button", name="Add", exact=True).click()
        expect(self.page.locator("dialog[open]")).to_have_attribute("aria-labelledby", __import__("re").compile("cert-dialog-title-"))
        self.page.keyboard.press("Escape")
        expect(self.page.locator("dialog[open]")).to_have_count(0)


if __name__ == "__main__":
    unittest.main()
