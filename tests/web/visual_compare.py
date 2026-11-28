"""Visual comparison of the 2.0 shell with the Development 1.2 reference (informational, not part of the default suite).

Run from freesense/:  python tests/web/visual_compare.py

Old side: static pages built from the pinned 1.2 sources (login markup, login.css, logo, old chrome CSS) kept outside the repository in
test-lab/refactor13-ui/old-reference/ (override with FS_OLD_REFERENCE). New side: the staged shell served by the General Setup browser
fixture (tests/web/test_general_setup.py, PHP 8.6 in Docker for the form descriptors). All data is synthetic.
Output: test-lab/freesense20-ui/compare/*.png and index.html (old and new side by side). Prints a mean absolute pixel difference
for the login pairs; it is a guide only.
"""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
import html
import os
import sys
from http.server import ThreadingHTTPServer
from pathlib import Path
from threading import Thread

from playwright.sync_api import sync_playwright

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import test_general_setup as gs  # noqa: E402

ROOT = HERE.parents[1]
LAB = ROOT.parents[2] / "test-lab/freesense20-ui"
OUT = LAB / "compare"
# The old-side pages were built before the rename and stay where they are.
OLD = Path(os.environ.get("FS_OLD_REFERENCE", ROOT.parents[2] / "test-lab/refactor13-ui/old-reference"))
SIZES = {"1440": (1440, 900), "390": (390, 844)}


def serve() -> tuple[ThreadingHTTPServer, str]:
    asset_root = ROOT / "src/usr/local/www/assets"
    server = ThreadingHTTPServer(("127.0.0.1", 0), gs.Fixture)
    server.assets = {"/assets/" + p.relative_to(asset_root).as_posix(): (
        {".css": "text/css", ".js": "text/javascript", ".woff2": "font/woff2", ".svg": "image/svg+xml"}[p.suffix] + "; charset=utf-8", p)
        for p in sorted(asset_root.rglob("*")) if p.suffix in {".js", ".css", ".woff2", ".svg"}}
    server.state, server.counter, server.writable, server.visible = gs.initial(), 1, True, True
    server.apply_fails, server.delay, server.puts = False, 0, []
    server.descriptors = gs.descriptors()["multi"]
    Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_port}"


def sign_in(page, url: str, path: str) -> None:
    page.goto(url + path)
    page.get_by_label("API key", exact=True).fill("fixture-key")
    page.get_by_role("button", name="Sign in").click()
    page.wait_for_timeout(900)


def shot(page, name: str, shots: list) -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    page.screenshot(path=OUT / f"{name}.png", full_page=False)
    shots.append(name)


def open_menu(page, side: bool) -> None:
    """Open the first dropdown section (top) or expand every section (side); tolerant of the shell still changing."""
    page.evaluate("(s) => { document.documentElement.dataset.nav = s ? 'side' : 'top'; }", side)
    page.wait_for_timeout(200)
    summaries = page.locator(".appliance-menu summary, nav summary, [data-menu-section] > button")
    try:
        for i in range(summaries.count() if side else min(1, summaries.count())):
            summaries.nth(i).click(timeout=1500)
    except Exception as error:  # the menu markup is not final; still take the picture
        print("menu open skipped:", str(error).splitlines()[0])
    page.wait_for_timeout(250)


def diff_score(old: Path, new: Path) -> float:
    from PIL import Image, ImageChops, ImageStat
    a = Image.open(old).convert("L")
    b = Image.open(new).convert("L").resize(a.size)
    return ImageStat.Stat(ImageChops.difference(a, b)).mean[0]


def contact_sheet(pairs: list[tuple[str, str | None, str | None]]) -> None:
    rows = []
    for title, old, new in pairs:
        cell = lambda n: f'<td><img src="{html.escape(n)}.png" alt="{html.escape(n)}"><br>{html.escape(n)}</td>' if n else "<td>-</td>"
        rows.append(f"<tr><th colspan=2>{html.escape(title)}</th></tr><tr>{cell(old)}{cell(new)}</tr>")
    (OUT / "index.html").write_text(
        "<!DOCTYPE html><meta charset=utf-8><title>FreeSense 2.0 UI compare</title>"
        "<style>body{font:14px sans-serif;background:#222;color:#eee}td{vertical-align:top;padding:6px}img{max-width:46vw;border:1px solid #555}"
        "th{text-align:left;padding-top:20px}</style><h1>Old (1.2) left, new (2.0) right</h1><table>" + "".join(rows) + "</table>", encoding="utf-8")


def main() -> None:
    if not (OLD / "index.html").is_file():
        sys.exit(f"Old reference not found at {OLD}; build it (see planning/webui-look.md) or set FS_OLD_REFERENCE.")
    server, url = serve()
    pairs, scores = [], {}
    channel = os.environ.get("FREESENSE_BROWSER_CHANNEL", "chrome" if os.name == "nt" else None)
    with sync_playwright() as engine:
        browser = engine.chromium.launch(channel=channel)
        for key, (width, height) in SIZES.items():
            shots: list = []
            page = browser.new_page(viewport={"width": width, "height": height})
            page.goto((OLD / "index.html").as_uri())
            shot(page, f"login-old-{key}", shots)
            page.goto(url + "/overview")
            page.wait_for_timeout(700)
            shot(page, f"login-new-{key}", shots)
            page.close()
            scores[key] = diff_score(OUT / f"login-old-{key}.png", OUT / f"login-new-{key}.png")
            pairs.append((f"Login {width}x{height}", f"login-old-{key}", f"login-new-{key}"))
        for mode, scheme in (("dark", "dark"), ("light", "light")):
            page = browser.new_page(viewport={"width": 1440, "height": 900}, color_scheme=scheme)
            sign_in(page, url, "/overview")
            for nav, side in (("top", False), ("side", True)):
                open_menu(page, side)
                shot(page, f"menu-new-{nav}-{mode}", [])
                pairs.append((f"Menu {nav}, {mode}", None, f"menu-new-{nav}-{mode}"))
            page.close()
        old_page = browser.new_page(viewport={"width": 1440, "height": 900})
        old_page.goto((OLD / "chrome.html").as_uri())
        old_page.wait_for_timeout(400)
        shot(old_page, "general-old", [])
        old_page.close()
        page = browser.new_page(viewport={"width": 1440, "height": 900}, color_scheme="dark")
        sign_in(page, url, gs.PAGE)
        page.wait_for_timeout(500)
        shot(page, "general-new", [])
        page.close()
        pairs.append(("System / General Setup (old: chrome tokens page)", "general-old", "general-new"))
        browser.close()
    server.shutdown()
    server.server_close()
    contact_sheet(pairs)
    for key, score in scores.items():
        print(f"login {key}: mean abs pixel difference {score:.2f} / 255 (informational)")
    print("Contact sheet:", OUT / "index.html")


if __name__ == "__main__":
    main()
