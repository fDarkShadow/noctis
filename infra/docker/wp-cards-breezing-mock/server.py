#!/usr/bin/env python3
"""WP Cards (CVE-2025-30547) and Breezing Forms (CVE-2025-30520) mock.

MOCK_PRODUCT: cards | breezing. WCB_MODE=vuln reflects the input the way the plugin does (slashed by WordPress,
not HTML-escaped), patched escapes it. MOCK_SINK=absent serves the pages without the card or form frame.
MOCK_ESCAPE=unslashed (patched only) removes WordPress's backslashes before escaping.
MOCK_STABLE: announced Stable tag. MOCK_TITLE replaces the product name in the readme.
"""
import html
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("WCB_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("MOCK_PRODUCT", "cards")
ABSENT = os.environ.get("MOCK_SINK", "") == "absent"
SLUG = {"cards": "wp-cards", "breezing": "breezing-forms"}[PRODUCT]
STABLE = os.environ.get("MOCK_STABLE", {"cards": "1.5.1", "breezing": "1.2.8.11"}[PRODUCT])
TITLE = os.environ.get("MOCK_TITLE", "")


def readme():
    if PRODUCT == "cards":
        who = TITLE or "rocketwood"
        name = TITLE or "WP Cards"
        return f"=== Plugin Name ===\nContributors: {who}\nStable tag: {STABLE}\n\n{name} gives your website cards.\n"
    return f"=== {TITLE or 'Breezing Forms'} ===\nContributors: crosstec\nStable tag: {STABLE}\n"


def slashed(value):
    if os.environ.get("MOCK_ESCAPE", "") == "unslashed" and not VULN:
        return html.escape(value)
    value = value.replace("\\", "\\\\").replace('"', '\\"').replace("'", "\\'")
    return value if VULN else html.escape(value)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if url.path == f"/wp-content/plugins/{SLUG}/readme.txt":
            self._send(200, readme(), "text/plain")
        elif PRODUCT == "breezing" and query.get("rest_route") == ["/wp/v2/pages"]:
            pages = [] if ABSENT else [{"link": "http://mock.invalid/contact/"}]
            self._send(200, json.dumps(pages), "application/json")
        elif PRODUCT == "breezing" and url.path == "/contact/" and not ABSENT:
            name = slashed(query.get("ff_name", ["contact"])[0])
            self._send(200, '<html><body><iframe class="breezingforms_iframe" width="100%"frameborder="0" src="index.php?'
                       f'plugin=breezingforms&#038;preview=true&#038;ff_frame=1&#038;ff_name={name}"></iframe></body></html>')
        elif PRODUCT == "cards" and url.path == "/" and "s" in query and not ABSENT:
            self._send(200, '<html><body><form class="form-inline search-form" name="searchform-jumbo" method="get">\n'
                       f'<input class="xlarge" id="s-jumbo" name="s" type="text" value="{slashed(query["s"][0])}">\n</form></body></html>')
        elif url.path == "/":
            self._send(200, "<html><body>Home</body></html>")
        else:
            self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
