"""Screenshot matrix of the shell (informational, not part of the default suite).

Run from freesense/:  python tests/web/screen_matrix.py --out <dir>
Views: Dashboard, the widget menu, the Add widget drawer, the widget settings modal, a settings page (Update Settings), a toast on it,
a list page (System Tunables) and Account > Appearance. Each in the top and side layout, dark and light, the six accents and 1440 and
390 px wide: 2 x 2 x 6 x 2 = 48 looks per view. The fixtures are the browser tests' own (synthetic data; Docker PHP 8.6 for the form
descriptors and the Account router). The tree the script sits in is the one served, so a copy of the tree with other assets (for
example the Bootstrap 5.3.8 rollback) gives the "before" set. `compare` writes a mean pixel difference per pair and an index page.
"""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
import argparse
import html
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

ACCENTS = ["coral", "blue", "teal", "green", "violet", "amber"]
WIDTHS = {1440: 900, 390: 844}


def looks():
    for nav in ("top", "side"):
        for mode in ("dark", "light"):
            for accent in ACCENTS:
                for width in WIDTHS:
                    yield nav, mode, accent, width


def apply(page, nav, mode, accent, width):
    page.set_viewport_size({"width": width, "height": WIDTHS[width]})
    page.evaluate("""([nav, mode, accent]) => { const root = document.documentElement.dataset;
        root.nav = nav; root.mode = mode; root.bsTheme = mode; root.accent = accent; window.scrollTo(0, 0); }""", [nav, mode, accent])
    page.wait_for_timeout(120)


def escape(page):
    page.keyboard.press("Escape")
    page.wait_for_timeout(150)


def case(cls):
    cls.setUpClass()
    item = cls("setUp")
    item.setUp()
    return item


def finish(cls, item):
    item.page.context.close()
    cls.tearDownClass()


def run(out: Path, only: set[str]):
    from playwright.sync_api import expect
    out.mkdir(parents=True, exist_ok=True)
    shots = 0

    def shot(page, view, look):
        nonlocal shots
        nav, mode, accent, width = look
        page.screenshot(path=out / f"{view}-{nav}-{mode}-{accent}-{width}.png")
        shots += 1

    if not only or "dashboard" in only:
        import test_dashboard as t
        item = case(t.DashboardBrowserTests)
        item.open()
        page = item.page
        page.wait_for_timeout(600)
        for look in looks():
            apply(page, *look)
            shot(page, "dashboard", look)
            item.menu("Interfaces")
            expect(item.card("Interfaces").get_by_role("menu")).to_be_visible()
            page.wait_for_timeout(200)
            shot(page, "menu", look)
            item.card("Interfaces").get_by_role("menuitem", name="Settings…").click()
            expect(page.get_by_role("dialog", name="Interfaces settings")).to_be_visible()
            page.wait_for_timeout(250)
            shot(page, "modal", look)
            escape(page)
            page.get_by_role("button", name="Add widget", exact=True).click()
            expect(page.get_by_role("dialog", name="Add widget")).to_be_visible()
            page.wait_for_timeout(250)
            shot(page, "drawer", look)
            escape(page)
        finish(t.DashboardBrowserTests, item)

    if not only or "settings" in only:
        import test_update_settings as t
        item = case(t.UpdateSettingsBrowserTests)
        item.open()
        page = item.page
        toast = page.evaluate("import('/assets/shared/notify.js').then(() => true, () => false)")
        for look in looks():
            apply(page, *look)
            page.evaluate("document.querySelectorAll('.fs-toast').forEach(t => t.remove())")
            shot(page, "settings", look)
            if toast:
                page.evaluate("import('/assets/shared/notify.js').then(m => { document.querySelectorAll('.fs-toast').forEach(t => t.remove()); m.notify('Settings saved.'); })")
                page.wait_for_timeout(300)
                shot(page, "toast", look)
        finish(t.UpdateSettingsBrowserTests, item)

    if not only or "list" in only:
        import test_system_tunables as t
        item = case(t.SystemTunablesBrowserTests)
        item.open()
        for look in looks():
            apply(item.page, *look)
            shot(item.page, "list", look)
        finish(t.SystemTunablesBrowserTests, item)

    if not only or "account" in only:
        import test_account as t
        t.AccountBrowserTests.setUpClass()
        item = t.AccountBrowserTests("setUp")
        item.setUp()
        item.sign_in()
        for look in looks():
            apply(item.page, *look)
            shot(item.page, "account", look)
        item.context.close()
        t.AccountBrowserTests.tearDownClass()
    print(f"{shots} screenshots in {out}")


def compare(before: Path, after: Path):
    from PIL import Image, ImageChops, ImageStat
    rows, scores = [], []
    for new in sorted(after.glob("*.png")):
        old = before / new.name
        if not old.is_file():
            rows.append((new.name, None))
            continue
        a, b = Image.open(old).convert("RGB"), Image.open(new).convert("RGB")
        if a.size != b.size:
            b = b.resize(a.size)
        score = sum(ImageStat.Stat(ImageChops.difference(a, b)).mean) / 3
        rows.append((new.name, score))
        scores.append((score, new.name))
    page = ["<!doctype html><meta charset=utf-8><title>Screen matrix: before and after</title><table>",
            "<tr><th>View</th><th>Mean difference</th><th>Before</th><th>After</th></tr>"]
    for name, score in sorted(rows, key=lambda row: -(row[1] or 0)):
        before_cell = f"<img src='{html.escape((before / name).as_uri())}' width=360>" if score is not None else "(none)"
        page.append(f"<tr><td>{html.escape(name)}</td><td>{'' if score is None else f'{score:.1f}'}</td><td>{before_cell}</td>"
                    f"<td><img src='{html.escape((after / name).as_uri())}' width=360></td></tr>")
    (after / "compare.html").write_text("\n".join(page + ["</table>"]), encoding="utf-8")
    for score, name in sorted(scores, reverse=True)[:25]:
        print(f"{score:6.1f}  {name}")
    print(f"{len(scores)} pairs, {sum(1 for row in rows if row[1] is None)} without a before image; index {after / 'compare.html'}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--only", action="append", default=[], choices=["dashboard", "settings", "list", "account"])
    parser.add_argument("--compare", type=Path, help="the before directory to compare --out with (no screenshots are taken)")
    args = parser.parse_args()
    if args.compare:
        compare(args.compare, args.out)
    else:
        run(args.out, set(args.only))
