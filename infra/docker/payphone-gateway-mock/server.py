#!/usr/bin/env python3
"""WooCommerce Payphone Gateway mock (CVE-2025-32523).

PAYPHONE_MODE: vuln (3.2.0) or patched (3.2.1).
PAYPHONE_VARIANT: subdir (WordPress under /blog), noproof (vulnerable release, decline page not routed),
other (no such plugin) or echo (every address echoes the error parameter, no Payphone page).
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("PAYPHONE_MODE", "patched") == "vuln"
VARIANT = os.environ.get("PAYPHONE_VARIANT", "")
PREFIX = "/blog" if VARIANT == "subdir" else ""
LOGO = "/wp-content/plugins/wc-payphone-gateway/assets/img/Payphone-pestania.png"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        error = query.get("error", [""])[0]
        if VARIANT == "echo":
            return self._send(200, f"<html><body>{error}<br/></body></html>")
        if VARIANT == "other" or not url.path.startswith(PREFIX):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        if path == "/wp-content/plugins/wc-payphone-gateway/readme.txt":
            version = "3.2.0" if VULN else "3.2.1"
            return self._send(200, "=== WooCommerce - Payphone Gateway ===\nRequires at least: 2.5\n\n"
                                   f"== Changelog ==\n\n= {version} =\n* Maintenance.\n\n= 3.1.0 =\n* Blocks.\n",
                              "text/plain")
        if path == "/" and query.get("order-id") == ["0"] and VARIANT != "noproof":
            if not VULN:
                error = html.escape(re.sub(r"<[^>]*>?", "", error))
            message = f"{error}<br/>" if error else ""
            return self._send(200, f"<html><body><img src='http://shop{PREFIX}{LOGO}' alt=\"Payphone Logo\">"
                                   f"<br />{message}</body></html>")
        if path == "/":
            return self._send(200, "<html><body>Welcome to the shop</body></html>")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
