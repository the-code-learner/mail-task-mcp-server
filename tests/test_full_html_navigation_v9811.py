from __future__ import annotations

import json
import time
import unittest
from html.parser import HTMLParser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread

from postmaster.privacy_cache_v969 import rewrite_full_html_v969
from postmaster.webgui_v963 import _full_html_frame, _harden_full_html
from postmaster.email_privacy_v963 import safe_email_html
from test_webgui_v970 import _browser_session, _serve_browser_document


class _Tags(HTMLParser):
    def __init__(self, value):
        super().__init__(convert_charrefs=True)
        self.tags = []
        self.feed(value)
        self.close()

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))


class FullHtmlNavigationTests(unittest.TestCase):
    def test_external_targets_are_forced_to_new_isolated_tabs(self):
        html = rewrite_full_html_v969(
            '<a href="https://example.test/one" target="_self" rel="opener" '
            'referrerpolicy="unsafe-url" ping="https://example.test/ping" '
            'download="bad" attributionsrc="https://example.test/attr">one</a>'
            '<a href="https://example.test/two" target="_top">two</a>'
            '<a href="https://example.test/three" target="other">three</a>'
            '<area href="https://example.test/map" target="_parent">'
            '<a href="mailto:test@example.test">mail</a>'
            '<a href="#section" target="_blank">internal</a>'
            '<a href="javascript:alert(1)" target="_blank">bad</a>'
            '<a href="https://[broken">invalid</a>'
            '<svg><a xlink:href="https://example.test/legacy" target="_top">svg</a></svg>',
            {},
        )
        links = [attrs for tag, attrs in _Tags(html).tags if tag in {"a", "area"}]
        for attrs in links[:5]:
            self.assertEqual(attrs.get("target"), "_blank")
            self.assertEqual(attrs.get("rel"), "noopener noreferrer")
            self.assertEqual(attrs.get("referrerpolicy"), "no-referrer")
            for key in ("ping", "download", "attributionsrc"):
                self.assertNotIn(key, attrs)
        self.assertEqual(links[5], {"href": "#section"})
        for attrs in links[6:]:
            self.assertNotIn("href", attrs)
            self.assertNotIn("xlink:href", attrs)
            self.assertNotIn("target", attrs)

    def test_sandbox_and_safe_email_stay_restricted(self):
        html = rewrite_full_html_v969(
            '<base target="_top"><meta http-equiv="refresh" content="0;url=https://example.test/">'
            '<script>window.open("https://example.test/")</script>'
            '<form action="https://example.test/"><input></form>'
            '<img src="https://example.test/pixel">'
            '<a href="https://example.test/visit">visit</a>', {})
        frame = _Tags(_full_html_frame(_harden_full_html(html))).tags[0][1]
        self.assertEqual(set(frame["sandbox"].split()),
                         {"allow-same-origin", "allow-popups", "allow-popups-to-escape-sandbox"})
        self.assertEqual(frame["referrerpolicy"], "no-referrer")
        document = frame["srcdoc"]
        self.assertIn("connect-src 'none'", document)
        self.assertIn("form-action 'none'", document)
        self.assertNotIn("<script", document)
        self.assertNotIn("<form", document)
        self.assertNotIn("<base", document)
        self.assertNotIn("http-equiv=\"refresh\"", document)
        self.assertNotIn('src="https://example.test/pixel"', document)
        self.assertNotIn("href=", safe_email_html('<a href="https://example.test/visit">visit</a>'))

    def test_browser_click_opens_new_tab_without_replacing_mail(self):
        requests = []

        class Destination(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/destination":
                    requests.append(self.headers.get("Referer"))
                payload = b"<html><body>Local destination</body></html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *_args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Destination)
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join, 2)
        self.addCleanup(server.shutdown)
        destination = f"http://127.0.0.1:{server.server_port}/destination"
        rendered = rewrite_full_html_v969(
            '<p id="mail">Original mail</p><a id="visit" href="' +
            destination + '" target="_self">Open destination</a>', {})
        document = ('<!doctype html><html><body>' +
                    _full_html_frame(_harden_full_html(rendered)) + '</body></html>')
        browser = _browser_session()

        def evaluate(expression):
            result = browser._call("Runtime.evaluate", {
                "expression": expression, "returnByValue": True,
            })
            return result.get("result", {}).get("result", {}).get("value")

        def targets():
            return browser._call("Target.getTargets").get("result", {}).get("targetInfos", [])

        def until(callback):
            deadline = time.monotonic() + 8
            while time.monotonic() < deadline:
                value = callback()
                if value:
                    return value
                time.sleep(0.05)
            self.fail("Browser navigation did not reach expected state")

        with _serve_browser_document(document) as url:
            before = {item["targetId"] for item in targets()}
            try:
                browser._call("Page.navigate", {"url": url})
                point = until(lambda: evaluate(
                    "(() => { const f=document.querySelector('iframe');"
                    "const a=f?.contentDocument?.querySelector('#visit');"
                    "if(!a || document.readyState!=='complete')return null;"
                    "const b=f.getBoundingClientRect(), r=a.getBoundingClientRect();"
                    "return {x:b.left+f.clientLeft+r.left+r.width/2,"
                    "y:b.top+f.clientTop+r.top+r.height/2}; })()"))
                self.assertFalse(requests, "reading the HTML must not request the destination")
                self.assertFalse(any(t.get("url") == destination for t in targets()))
                for event, button, buttons in (
                    ("mouseMoved", "none", 0),
                    ("mousePressed", "left", 1),
                    ("mouseReleased", "left", 0),
                ):
                    browser._call("Input.dispatchMouseEvent", {
                        "type": event, "x": point["x"], "y": point["y"],
                        "button": button, "buttons": buttons, "clickCount": 1,
                    })
                opened = until(lambda: next((t for t in targets()
                                             if t.get("type") == "page"
                                             and t.get("url") == destination
                                             and t["targetId"] not in before), None))
                self.assertTrue(opened)
                until(lambda: bool(requests))
                self.assertEqual(requests, [None])
                self.assertTrue(evaluate(
                    "location.href===" + json.dumps(url) +
                    " && document.querySelector('iframe')?.contentDocument"
                    "?.querySelector('#mail')?.textContent==='Original mail'"))
            finally:
                for item in targets():
                    if item.get("type") == "page" and item["targetId"] not in before:
                        browser._call("Target.closeTarget", {"targetId": item["targetId"]})


if __name__ == "__main__":
    unittest.main()
