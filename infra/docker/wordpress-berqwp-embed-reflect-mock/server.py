#!/usr/bin/env python3
"""BerqWP (CVE-2024-9344) and Embed videos and respect privacy (CVE-2024-9346) mock.

MOCK_PRODUCT: berqwp | embed. WPR_MODE=vuln reflects the input raw, patched escapes it.
MOCK_STABLE: announced Stable tag. MOCK_TITLE overrides the readme title. MOCK_SCRIPT=absent removes the reflecting script.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("WPR_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("MOCK_PRODUCT", "berqwp")
SLUG, TITLE = {
    "berqwp": ("searchpro", "BerqWP - Automated All-In-One PageSpeed Optimization Plugin"),
    "embed": ("video-embed-privacy", "Embed videos and respect privacy"),
}[PRODUCT]
TITLE = os.environ.get("MOCK_TITLE", TITLE)
STABLE = os.environ.get("MOCK_STABLE", "1.0")
ABSENT = os.environ.get("MOCK_SCRIPT", "") == "absent"
BASE = f"/wp-content/plugins/{SLUG}"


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

    def _show(self, value):
        return value if VULN else html.escape(value)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == f"{BASE}/readme.txt":
            self._send(200, f"=== {TITLE} ===\nStable tag: {STABLE}\n\n== Changelog ==\n= {STABLE} =\n* release\n", "text/plain")
        elif PRODUCT == "embed" and not ABSENT and url.path == f"{BASE}/preview/preview.php":
            v = parse_qs(url.query).get("v", [""])[0]
            self._send(200, f"invalid: {v}" if VULN else "invalid v")
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        script = f"{BASE}/simplehtmldom/example/scraping/example_scraping_general.php"
        if PRODUCT == "berqwp" and not ABSENT and urlsplit(self.path).path == script:
            url = self._show(parse_qs(data).get("url", [""])[0])
            self._send(200, '<form method="post">\n\tURL: <input name="url" type="text" value="' + url
                       + '"/><br/>\n\tSearch: <input name="search" type="text" value=""/>\n</form>\n')
        else:
            self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
