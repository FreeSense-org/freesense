"""Live chart (uPlot wrapper) and the shared live channel client, in Chromium against synthetic samples.

The demo page (live_chart_demo.html/.js) is the harness: window.demo.push(sample) feeds the chart directly, window.demo.follow()
subscribes through assets/shared/live.js to a mocked WebSocket (Playwright route_web_socket) and the REST fallback. The server sends the
same strict Content-Security-Policy as the appliance; any CSP violation shows up as a console error and fails the test.
Screenshots go to test-lab/freesense20-ui/base/live/.
"""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
import hashlib
import json
import os
import re
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

from playwright.sync_api import expect, sync_playwright
import ui_helpers  # noqa: F401  (installs the form-grid sweep; see ui_helpers.py)

STAGE = Path(__file__).resolve().parents[2]
ASSETS = STAGE / "src/usr/local/www/assets"
HERE = Path(__file__).resolve().parent
SHOTS = Path(__file__).resolve().parents[5] / "test-lab/freesense20-ui/base/live"
NOTICE = Path(__file__).resolve().parents[3] / "NOTICE.md"
# uPlot 1.6.32 from https://registry.npmjs.org/uplot/-/uplot-1.6.32.tgz (MIT). A changed vendored file must be re-recorded here and in NOTICE.md.
UPLOT = {"uPlot.esm.js": "5dd9b3281aa64b461b42d9945f6adb2649d346502b12281a9ae0d46599a80eba",
         "uPlot.min.css": "df630c6a8d6f8eeaff264b50f73ce5b114f646ffd9a0bb74f049b0a00135fa04",
         "LICENSE.txt": "8f989229699b4fe2f1a0432d0e9edc338a8a911e250e2d1b01ecd770a5f5b1bd"}
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self' ws://127.0.0.1:*; "
       "img-src 'self'; font-src 'self'; form-action 'none'; base-uri 'none'")
ACCENTS = ["orange", "blue", "teal", "green", "violet", "amber"]
REST_SYSTEM = {"data": {"cpu": {"usage": 30.0, "user": 20.0, "system": 8.0, "interrupt": 2.0, "cores": [30.0], "load": [0.1, 0.2, 0.3]},
                        "memory": None, "swap": None}}


def sample(at, user=20.0, system=10.0, interrupt=5.0, other=3.0):
    return {"at": at, "user": user, "system": system, "interrupt": interrupt, "other": other}


def system_message(at, user=20.0, system=10.0, interrupt=5.0, nice=3.0):
    return json.dumps({"type": "system", "at": at, "data": {"cpu": {"user": user, "nice": nice, "system": system, "interrupt": interrupt,
                       "idle": 100 - user - nice - system - interrupt, "cores": [50.0]}, "load": [0.1, 0.2, 0.3], "memory": None,
                       "swap": None, "states": None, "mbufs": None}})


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, status, body, mime):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", mime + ("; charset=utf-8" if not mime.startswith("application/json") else ""))
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", CSP)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = self.path.split("?")[0]
        files = {"/": ("live_chart_demo.html", "text/html"), "/demo.js": ("live_chart_demo.js", "text/javascript"),
                 "/demo.css": ("live_chart_demo.css", "text/css")}
        if path in files:
            self.reply(200, (HERE / files[path][0]).read_bytes(), files[path][1])
        elif path.startswith("/assets/") and (ASSETS / path[8:]).is_file() and ".." not in path:
            file = ASSETS / path[8:]
            mime = {".js": "text/javascript", ".css": "text/css", ".woff2": "font/woff2", ".svg": "image/svg+xml"}.get(file.suffix)
            self.reply(200, file.read_bytes(), mime) if mime else self.reply(404, {}, "application/json")
        elif path == "/api/v1/status/system":
            self.server.rest_reads += 1
            self.reply(200, REST_SYSTEM, "application/json")
        else:
            self.reply(404, {"error": {"code": "not_found"}}, "application/json")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.path == "/api/v1/status/live-ticket" and self.server.ticket_ok:
            self.reply(200, {"data": {"ticket": "T" * 43, "protocol": "freesense.stats.v1", "path": "/ws/v1/status",
                                      "url": f"ws://127.0.0.1:{self.server.server_port}/ws/v1/status"}}, "application/json")
        else:
            self.reply(503, {"error": {"code": "live_unavailable"}}, "application/json")


class LiveChartTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.url = f"http://127.0.0.1:{cls.server.server_port}"
        Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.engine = sync_playwright().start()
        cls.browser = cls.engine.chromium.launch(channel=os.environ.get("FREESENSE_BROWSER_CHANNEL", "chrome" if os.name == "nt" else None))
        SHOTS.mkdir(parents=True, exist_ok=True)

    @classmethod
    def tearDownClass(cls):
        cls.browser.close()
        cls.engine.stop()
        cls.server.shutdown()
        cls.server.server_close()

    def open(self, reduced=False, mode="dark", accent="blue", width=1000):
        self.server.ticket_ok = True
        self.server.rest_reads = 0
        self.context = self.browser.new_context(viewport={"width": width, "height": 760}, reduced_motion="reduce" if reduced else "no-preference",
                                                color_scheme="dark" if mode == "dark" else "light")
        self.page = self.context.new_page()
        self.page.set_default_timeout(6000)
        self.errors = []
        self.page.on("pageerror", lambda error: self.errors.append(str(error)))
        self.page.on("console", lambda m: self.errors.append(m.text) if m.type == "error" and "Failed to load resource" not in m.text else None)
        self.page.goto(self.url + "/")
        self.page.wait_for_function("document.documentElement.dataset.ready === ''")
        self.theme(mode, accent)

    def theme(self, mode, accent):
        self.page.evaluate("([m, a]) => { document.documentElement.dataset.mode = m; document.documentElement.dataset.accent = a; }", [mode, accent])

    def tearDown(self):
        if getattr(self, "context", None):
            self.context.close()
            self.context = None
        self.assertEqual(getattr(self, "errors", []), [])

    def feed(self, count=40, start=1000, **values):
        self.page.evaluate("([count, start, values]) => { for (let i = 0; i < count; i++) window.demo.push({at: start + i, ...values}); }",
                           [count, start, values or {"user": 20, "system": 10, "interrupt": 5, "other": 3}])
        self.page.wait_for_selector("#chart .uplot canvas")

    def bands(self, selector="#chart"):
        """Distinct opaque colours down the middle of the plot, with how many pixels each covers."""
        return self.page.evaluate("""(selector) => {
            const canvas = document.querySelector(selector + ' canvas');
            const ctx = canvas.getContext('2d');
            const x = Math.round(canvas.width * 0.6);
            const column = ctx.getImageData(x, 0, 1, canvas.height).data;
            // An area is a soft vertical gradient: rows that change smoothly are one band, shown by its middle row.
            const bands = [];
            let previous = null;
            for (let y = 0; y < canvas.height; y++) {
                if (column[y * 4 + 3] < 250) { previous = null; continue; }
                const rgb = [column[y * 4], column[y * 4 + 1], column[y * 4 + 2]];
                if (previous && Math.max(...rgb.map((v, i) => Math.abs(v - previous[i]))) <= 8) bands.at(-1).rows.push(rgb);
                else bands.push({rows: [rgb]});
                previous = rgb;
            }
            return bands.filter(band => band.rows.length >= 3).map(band => [band.rows[Math.floor(band.rows.length / 2)], band.rows.length]);
        }""", selector)

    @staticmethod
    def luminance(rgb):
        channel = [(c / 255) / 12.92 if c / 255 <= 0.03928 else (((c / 255) + 0.055) / 1.055) ** 2.4 for c in rgb]
        return 0.2126 * channel[0] + 0.7152 * channel[1] + 0.0722 * channel[2]

    def contrast(self, a, b):
        la, lb = sorted([self.luminance(a), self.luminance(b)], reverse=True)
        return (la + 0.05) / (lb + 0.05)

    def surface(self):
        return [int(v) for v in re.findall(r"\d+", self.page.evaluate("getComputedStyle(document.querySelector('#chart')).backgroundColor"))[:3]]

    # --- the vendored library -------------------------------------------------------------------------------------------------------
    def test_vendored_uplot_matches_the_recorded_hashes(self):
        notice = NOTICE.read_text(encoding="utf-8")
        for name, digest in UPLOT.items():
            actual = hashlib.sha256((ASSETS / "third-party/uplot" / name).read_bytes()).hexdigest()
            self.assertEqual(actual, digest, f"{name} differs from the recorded uPlot 1.6.32 file")
            self.assertIn(digest, notice, f"{name} hash is not recorded in NOTICE.md")
        self.assertIn("uPlot 1.6.32", notice)
        self.assertIn("MIT License", (ASSETS / "third-party/uplot/LICENSE.txt").read_text(encoding="utf-8"))

    # --- chart ----------------------------------------------------------------------------------------------------------------------
    def test_legend_window_tooltip_and_accessible_summary(self):
        self.open()
        self.feed(40)
        legend = self.page.locator("#chart .fs-live-chart-legend li")
        expect(legend).to_have_count(4)
        values = self.page.locator("#chart .fs-live-chart-value").all_inner_texts()
        self.assertEqual(values, ["20.0%", "10.0%", "5.0%", "3.0%"])
        chart = self.page.locator("#chart .fs-live-chart")
        self.assertEqual(chart.get_attribute("role"), "img")
        label = chart.get_attribute("aria-label")
        self.assertIn("CPU usage", label)
        self.assertIn("User 20.0%", label)
        self.assertIn("Interrupt 5.0%", label)
        # The legend follows the newest sample; a new one moves the value and the label.
        self.page.evaluate("window.demo.push({at: 1040, user: 41, system: 10, interrupt: 5, other: 3})")
        expect(self.page.locator("#chart .fs-live-chart-value").first).to_have_text("41.0%")
        self.assertIn("User 41.0%", chart.get_attribute("aria-label"))
        # Hover reads the sample under the cursor: right edge is the newest, the left edge is about thirty seconds back.
        over = self.page.locator("#chart .u-over")
        box = over.bounding_box()
        self.page.mouse.move(box["x"] + box["width"] - 2, box["y"] + box["height"] / 2)
        tip = self.page.locator("#chart .fs-live-chart-tip")
        expect(tip).to_be_visible()
        expect(tip).to_contain_text("now")
        expect(tip).to_contain_text("User")
        self.page.mouse.move(box["x"] + 3, box["y"] + box["height"] / 2)
        expect(tip).to_contain_text(re.compile(r"\b(29|30) s ago"))
        self.assertNotIn("User 41.0%", tip.inner_text())
        self.page.mouse.move(box["x"] + box["width"] / 2, box["y"] - 40)
        expect(tip).to_be_hidden()
        self.page.screenshot(path=SHOTS / "chart-dark-blue.png")
        self.page.mouse.move(box["x"] + box["width"] * 0.6, box["y"] + box["height"] / 2)
        expect(tip).to_be_visible()
        self.page.screenshot(path=SHOTS / "chart-dark-tooltip.png")

    def test_window_scrolls_and_keeps_thirty_seconds(self):
        self.open(reduced=True)
        self.feed(10)
        self.page.evaluate("for (let i = 0; i < 60; i++) window.demo.push({at: 1010 + i, user: 10 + i, system: 5, interrupt: 1, other: 0})")
        self.page.mouse.move(2, 2)
        over = self.page.locator("#chart .u-over")
        box = over.bounding_box()
        self.page.mouse.move(box["x"] + 2, box["y"] + box["height"] / 2)
        tip = self.page.locator("#chart .fs-live-chart-tip")
        expect(tip).to_contain_text(re.compile(r"\b(29|30) s ago"))
        # 30 s back from the newest sample (user 69) is user 39 +-1; an unbounded history would show far older values.
        text = tip.inner_text()
        user = float(re.search(r"User\s+([0-9.]+)%", text).group(1))
        self.assertTrue(38 <= user <= 41, text)
        # Samples at the same or an older time are ignored, so a late duplicate cannot rewind the chart.
        self.page.mouse.move(2, 2)
        self.page.evaluate("window.demo.push({at: 1069, user: 1, system: 1, interrupt: 1, other: 1})")
        expect(self.page.locator("#chart .fs-live-chart-value").first).to_have_text("69.0%")

    def test_bands_have_distinct_hues_readable_in_both_modes_and_all_accents(self):
        self.open()
        self.feed(40, user=30, system=20, interrupt=12, other=8)
        per_mode = {}
        for mode in ("dark", "light"):
            self.theme(mode, "blue")
            self.page.evaluate("window.demo.push({at: 2000 + %d, user: 30, system: 20, interrupt: 12, other: 8})" % (1 if mode == "dark" else 2))
            self.page.wait_for_timeout(250)
            bands = self.bands()
            colours = [rgb for rgb, _ in bands]
            self.assertGreaterEqual(len(colours), 4, f"{mode}: {bands}")
            # Every pair of bands differs clearly, and every band stands out from the card it sits on.
            for i, a in enumerate(colours):
                for b in colours[i + 1:]:
                    self.assertGreater(max(abs(x - y) for x, y in zip(a, b)), 30, f"{mode}: bands {a} and {b} are too alike")
                self.assertGreaterEqual(self.contrast(a, self.surface()), 1.3, f"{mode}: band {a} vanishes on the card")
            per_mode[mode] = colours
            self.page.screenshot(path=SHOTS / f"chart-{mode}-blue.png")
        self.assertNotEqual(per_mode["dark"], per_mode["light"])
        # Series colours do not depend on the accent: all six accents draw the same four distinct bands.
        reference = None
        for accent in ACCENTS:
            self.theme("dark", accent)
            self.page.wait_for_timeout(120)
            colours = sorted(rgb for rgb, _ in self.bands())
            self.assertGreaterEqual(len(colours), 4, accent)
            reference = reference or colours
            self.assertEqual(colours, reference, f"accent {accent} changed the series colours")
            self.page.screenshot(path=SHOTS / f"chart-accent-{accent}.png")

    def test_theme_change_restyles_without_rebuilding(self):
        self.open()
        self.feed(40)
        self.page.evaluate("window.__canvas = document.querySelector('#chart canvas')")
        dark = self.bands()
        self.theme("light", "blue")
        self.page.wait_for_timeout(250)
        self.assertTrue(self.page.evaluate("window.__canvas === document.querySelector('#chart canvas')"), "The chart was rebuilt for a theme change")
        self.assertNotEqual(dark, self.bands())
        self.assertEqual(self.page.locator("#chart .fs-live-chart-value").first.inner_text(), "20.0%")

    def test_no_layout_jump_and_resize(self):
        self.open(width=1000)
        self.feed(5)
        before = self.page.evaluate("""() => ({h: document.querySelector('#chart').getBoundingClientRect().height, s: document.documentElement.scrollHeight,
            legend: document.querySelector('#chart .fs-live-chart-legend').getBoundingClientRect().height})""")
        self.page.evaluate("for (let i = 0; i < 60; i++) window.demo.push({at: 1100 + i, user: i * 1.5 % 100, system: 3, interrupt: 1, other: 0})")
        after = self.page.evaluate("""() => ({h: document.querySelector('#chart').getBoundingClientRect().height, s: document.documentElement.scrollHeight,
            legend: document.querySelector('#chart .fs-live-chart-legend').getBoundingClientRect().height})""")
        self.assertEqual(before, after)
        self.page.evaluate("document.querySelector('#chart').style.width = '380px'")
        self.page.wait_for_timeout(300)
        sizes = self.page.evaluate("""() => { const c = document.querySelector('#chart canvas').getBoundingClientRect();
            const p = document.querySelector('#chart .fs-live-chart-plot').getBoundingClientRect(); return [c.width, p.width]; }""")
        self.assertLessEqual(abs(sizes[0] - sizes[1]), 2, sizes)
        self.assertLess(sizes[0], 400)
        self.page.set_viewport_size({"width": 420, "height": 760})
        self.page.wait_for_timeout(300)
        self.assertEqual(self.page.evaluate("document.documentElement.scrollWidth <= innerWidth"), True)

    def test_reduced_motion_stops_the_scroll_animation(self):
        def settle():
            return self.page.evaluate("""() => { const c = document.querySelector('#chart canvas'); const d = c.getContext('2d').getImageData(0, 0, c.width, c.height).data;
                let h = 0; for (let i = 0; i < d.length; i += 97) h = (h * 31 + d[i]) | 0; return h; }""")
        self.open(reduced=True)
        self.feed(12, user=30)
        self.page.evaluate("window.demo.push({at: 1012, user: 70, system: 10, interrupt: 5, other: 3})")
        hashes = []
        for _ in range(14):  # first paint, font load and resize may repaint once; an animation would never settle
            self.page.wait_for_timeout(250)
            hashes.append(settle())
        self.assertEqual(len(set(hashes[-4:])), 1, f"The chart moved between samples although reduced motion is requested: {hashes}")
        self.context.close()
        self.open(reduced=False)
        self.feed(12, user=30)
        self.page.evaluate("window.demo.push({at: 1012, user: 70, system: 10, interrupt: 5, other: 3})")
        self.page.wait_for_timeout(200)
        first = settle()
        self.page.wait_for_timeout(500)
        self.assertNotEqual(first, settle(), "The chart does not glide between samples")

    def test_keyboard_reads_samples_and_light_screenshot(self):
        self.open(mode="light")
        self.feed(40)
        self.page.evaluate("window.demo.push({at: 1040, user: 55, system: 10, interrupt: 5, other: 3})")
        chart = self.page.locator("#chart .fs-live-chart")
        chart.focus()
        tip = self.page.locator("#chart .fs-live-chart-tip")
        self.page.keyboard.press("ArrowLeft")
        expect(tip).to_contain_text("1 s ago")
        self.page.keyboard.press("Home")
        expect(tip).to_contain_text(re.compile(r"\b(2[89]|3\d) s ago"))
        self.page.keyboard.press("End")
        expect(tip).to_contain_text("now")
        self.page.screenshot(path=SHOTS / "chart-light-keyboard.png")
        self.page.keyboard.press("Escape")
        expect(tip).to_be_hidden()
        self.page.locator("body").click(position={"x": 5, "y": 5})
        self.page.screenshot(path=SHOTS / "chart-light-blue.png")

    def test_destroy_releases_the_chart(self):
        self.open()
        self.feed(10)
        self.page.evaluate("window.demo.chart.destroy()")
        expect(self.page.locator("#chart .uplot")).to_have_count(0)
        self.page.evaluate("window.demo.chart.push({at: 5000, user: 1})")

    # --- live.js: subscribe, resubscribe, fallback ----------------------------------------------------------------------------------
    def mock_socket(self):
        received, sockets = [], []

        def on_socket(ws):
            sockets.append(ws)
            ws.on_message(lambda message: received.append(json.loads(message)))
        self.page.route_web_socket("**/ws/v1/status", on_socket)
        return received, sockets

    def wait_for(self, predicate, timeout=6.0):
        end = time.time() + timeout
        while time.time() < end:
            if predicate():
                return True
            self.page.wait_for_timeout(50)
        self.fail("Timed out waiting for the condition")

    def test_subscribe_union_unsubscribe_and_chart_feed(self):
        self.open()
        received, sockets = self.mock_socket()
        self.page.evaluate("window.demo.follow(['system'])")
        self.wait_for(lambda: received and received[-1] == {"subscribe": ["system"]})
        self.assertEqual(len(sockets), 1)
        now = int(time.time())
        for i in range(6):
            sockets[0].send(system_message(now + i, user=10 + i * 5))
        self.wait_for(lambda: self.page.evaluate("window.demo.messages.length") >= 6)
        expect(self.page.locator("#chart .fs-live-chart-value").first).to_have_text("35.0%")
        self.assertEqual(self.page.evaluate("window.demo.states.at(-1)"), "live")
        # A second widget joins: the union is sent on the same socket; leaving sends the smaller set again.
        self.page.evaluate("(() => { window.demo.second = window.demo.subscribe(['interfaces'], () => {}); return true; })()")
        self.wait_for(lambda: received[-1] == {"subscribe": ["interfaces", "system"]})
        self.assertEqual(len(sockets), 1)
        self.page.evaluate("window.demo.second()")
        self.wait_for(lambda: received[-1] == {"subscribe": ["system"]})
        # Interface messages reach only the interface subscriber (nobody now) and never the chart handler.
        sockets[0].send(json.dumps({"type": "interfaces", "at": 2010, "data": []}))
        self.page.wait_for_timeout(200)
        self.assertEqual(self.page.evaluate("window.demo.messages.filter(m => m.type === 'interfaces').length"), 0)
        self.assertEqual(self.page.evaluate("(() => { try { window.demo.subscribe(['pf-counters'], () => {}); return 'accepted'; } catch (e) { return 'refused'; } })()"), "refused")
        closed = []
        sockets[0].on_close(lambda code, reason: closed.append(code))
        self.page.evaluate("window.demo.unfollow()")
        self.wait_for(lambda: closed)
        self.page.wait_for_timeout(2200)
        self.assertEqual(len(sockets), 1, "A socket was opened without a subscriber")
        self.assertEqual(self.server.rest_reads, 0)

    def test_reconnect_resubscribes_and_polls_while_down(self):
        self.open()
        received, sockets = self.mock_socket()
        self.page.evaluate("window.demo.follow(['system'])")
        self.wait_for(lambda: received)
        sockets[0].close(code=1011)
        self.wait_for(lambda: self.page.evaluate("window.demo.states.includes('polling')"))
        # While the socket is down the REST read feeds the same chart.
        self.wait_for(lambda: self.page.evaluate("window.demo.messages.some(m => m.data.cpu && m.data.cpu.idle === 70)"))
        self.assertGreaterEqual(self.server.rest_reads, 1)
        self.wait_for(lambda: len(sockets) == 2, timeout=8)
        self.wait_for(lambda: received[-1] == {"subscribe": ["system"]})
        self.wait_for(lambda: self.page.evaluate("window.demo.states.at(-1)") == "live")
        reads = self.server.rest_reads
        self.page.wait_for_timeout(900)
        self.assertEqual(self.server.rest_reads, reads, "Polling continued after the socket came back")
        self.page.evaluate("window.demo.unfollow()")

    def test_unavailable_ticket_falls_back_to_polling(self):
        self.open()
        received, sockets = self.mock_socket()
        self.server.ticket_ok = False
        self.page.evaluate("window.demo.follow(['system'])")
        self.wait_for(lambda: self.page.evaluate("window.demo.messages.length") >= 2)
        self.assertEqual(sockets, [])
        self.assertEqual(self.page.evaluate("window.demo.states.at(-1)"), "polling")
        expect(self.page.locator("#chart .fs-live-chart-value").first).to_have_text("20.0%")
        # The ticket comes back: the next retry connects and polling stops.
        self.server.ticket_ok = True
        self.wait_for(lambda: len(sockets) == 1, timeout=8)
        self.wait_for(lambda: received and received[-1] == {"subscribe": ["system"]})
        self.page.evaluate("window.demo.unfollow()")

    def test_denied_type_keeps_polling_and_other_types_flow(self):
        self.open()
        received, sockets = self.mock_socket()
        self.page.evaluate("window.demo.follow(['system'])")
        self.wait_for(lambda: received)
        sockets[0].send(json.dumps({"type": "denied", "types": ["system"]}))
        self.wait_for(lambda: self.server.rest_reads >= 1)
        self.page.evaluate("window.demo.unfollow()")


if __name__ == "__main__":
    unittest.main()
