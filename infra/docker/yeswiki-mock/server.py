#!/usr/bin/env python3
"""YesWiki mock (CVE-2026-46670, Bazar form import SQL injection).

YESWIKI_MODE: vuln (doryphore 4.6.3), patched (4.6.4, anonymous import redirected), other
(a different product that answers 200 to everything).
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("YESWIKI_MODE", "patched")
VULN = MODE == "vuln"
RELEASE = "4.6.3" if VULN else "4.6.4"
# YESWIKI_HIDE=1: a theme without the release in its footer, so the probe itself is exercised.
HIDE = os.environ.get("YESWIKI_HIDE") == "1"
INJECT = re.compile(r"^imported-form\[1\+\(SELECT 1 FROM \(SELECT SLEEP\((\d)\)\)a UNION SELECT 2\)\]$")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _page(self):
        if MODE == "other":
            return "<html><title>Company wiki</title><body>Welcome</body></html>"
        return ('<!doctype html><html><head><title>Wiki : BazaR</title></head><body>'
                '<footer>Galope sous <a data-toggle="tooltip" '
                + ('' if HIDE else f'title="doryphore {RELEASE}" ') +
                'href="https://www.yeswiki.net">YesWiki</a></footer></body></html>')

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "other" or url.query.startswith("BazaR"):
            self._send(200, self._page())
        else:
            self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if MODE == "other":
            self._send(200, self._page())
        elif not VULN:
            self._send(302, "", headers=[("Location", "/?BazaR&vue=formulaire&msg=BAZ_AUTH_NEEDED")])
        else:
            for key in parse_qs(body):
                match = INJECT.match(key)
                if match:
                    time.sleep(int(match.group(1)))
            self._send(200, "<pre>Query failed: (Subquery returns more than 1 row)</pre>")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
