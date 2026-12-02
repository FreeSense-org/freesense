"""The language bundle endpoint for fixture appliances: GET /api/v1/language[?lang=<code>] from the staged catalogue files.

The real router answers it in test_language.py. Fixtures that start no PHP serve the same body shape from the shipped
JSON files, so a page that sets German sees the same text as on an appliance.
"""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
import json
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

LANG = Path(__file__).resolve().parents[2] / "src/usr/local/share/FreeSense/lang/core"
# Optional Packages ship their own files; the appliance merges them below core, and so does this fixture.
PACKAGES = Path(__file__).resolve().parents[3] / "freesense-packages"
ENGLISH = {"code": "en_US", "tag": "en-US", "name": "English", "native": "English", "plural": "one_other", "version": 1}
PATH = "/api/v1/language"


def is_bundle(path: str) -> bool:
    return urlsplit(path).path == PATH


def bundle(path: str) -> dict:
    """The `{data: {meta, messages}}` body for a request path; English (no file) is empty."""
    code = (parse_qs(urlsplit(path).query).get("lang") or [""])[0]
    file = LANG / (code + ".json") if code.replace("_", "").isalpha() and "/" not in code else None
    if file is not None and file.is_file():
        catalogue = json.loads(file.read_text(encoding="utf-8"))
        meta = catalogue.pop("_meta")
        for extra in sorted(PACKAGES.glob(f"*/FreeSense-pkg-*/files/usr/local/share/FreeSense/lang/*/{code}.json")):
            for key, value in json.loads(extra.read_text(encoding="utf-8")).items():
                if key != "_meta":
                    catalogue.setdefault(key, value)
        return {"data": {"meta": meta, "messages": catalogue}}
    return {"data": {"meta": ENGLISH, "messages": {}}}
