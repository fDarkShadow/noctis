#!/usr/bin/env python3
"""Reflected XSS sinks of Call To Action Popup (CVE-2025-23605) and LIVE TV (CVE-2025-23608).

MOCK_PRODUCT picks the installed plugin (anything else: none). Vuln mode writes the parameter unescaped,
patched mode HTML-escapes it.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("MOCK_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("MOCK_PRODUCT", "")
# LIVE TV on PHP 8: open.php fails after its output, so the reflecting page comes with a 500.
STATUS = int(os.environ.get("MOCK_STATUS", "200"))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)

        def value(name):
            v = query.get(name, [""])[0]
            return v if VULN else html.escape(v)

        if url.path == "/wp-admin/admin-ajax.php":
            if PRODUCT == "call-to-action-popup" and query.get("action") == ["cactus_get_popup_metadata"]:
                self._send(200, "Oops! something went wrong." + value("popupNonce"))
            else:
                self._send(400, "0")
        elif PRODUCT == "live-tv" and url.path == "/wp-content/plugins/live-tv/open.php":
            src = value("url")
            self._send(STATUS, '<html><head><title>Live TV</title></head><body>'
                            '<a href="https://www.facebook.com/sharer/sharer.php?app_id=184484190795&u=' + src + '">'
                            '<iframe width="100%" height="80%" src="' + src + '"></iframe></body></html>')
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
