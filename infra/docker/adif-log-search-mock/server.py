#!/usr/bin/env python3
"""WordPress with the ADIF Log Search Widget (CVE-2024-49238).

The vulnerable build prints the `call` parameter unescaped in the widget result title, with the backslashes
WordPress adds to quotes. MOCK_MODE: subdir (site under /blog), nowidget (plugin active, widget not placed),
bundled (stylesheets merged by a cache plugin), other (another product), echo (unrelated page echoing the input).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

from mocklib import serve

VULN = os.environ.get("ADIF_MODE", "patched") == "vuln"
MODE = os.environ.get("MOCK_MODE", "")
PLUGIN = "/wp-content/plugins/adif-log-search-widget"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _home(self, call):
        head = '<link rel="stylesheet" href="/wp-content/themes/t/style.css">'
        widget = ""
        if MODE not in ("bundled", "other"):
            head += f'<link rel="stylesheet" href="{PLUGIN}/logbook.css?ver=6.6">'
        if MODE == "bundled":
            head += '<link rel="stylesheet" href="/wp-content/cache/autoptimize/css/all.css">'
        if call and MODE == "echo":
            widget = f"<p>You searched: {call}</p>"
        elif call and MODE not in ("other", "nowidget"):
            slashed = call.replace("\\", "\\\\").replace('"', '\\"').replace("'", "\\'")
            shown = slashed if VULN else html.escape(slashed)
            widget = f'<div id="logbook_poplight" title="No QSO\'s with {shown}">Sorry, nothing found</div>'
        return f"<html><head>{head}</head><body>{widget}</body></html>"

    def do_GET(self):
        url = urlparse(self.path)
        path = url.path
        if MODE == "subdir":
            path = path[len("/blog"):] if path.startswith("/blog/") else None
        if path == f"{PLUGIN}/readme.txt" and MODE not in ("other", "echo"):
            tag = "1.0f" if VULN else "1.0g"
            return self._send(200, f"=== ADIF Log Search Widget ===\nStable tag: {tag}\n", "text/plain")
        if path == "/":
            return self._send(200, self._home(parse_qs(url.query).get("call", [""])[0]))
        return self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
