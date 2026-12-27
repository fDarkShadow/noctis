#!/usr/bin/env python3
"""WP Front-end login and register (CVE-2024-11405). LOT5210_MODE=vuln prints the reset token raw, as release 2.1.0
does; anything else escapes it. LOT5210_VARIANT: nopage = the plugin is there but no page holds its form; other =
no trace of the plugin, and a search page that escapes the request."""
import html
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT5210_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT5210_VARIANT", "")
README = "/wp-content/plugins/wp-front-end-login-and-register/README.txt"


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
        token = query.get("wpmp_reset_password_token", [""])[0]
        if url.path == README and VARIANT != "other":
            return self._send(200, "=== WP Front-end login and register ===\r\nContributors: Mohsin khan\r\n\r\n"
                              "== Changelog ==\r\n\r\n= 2.3 =\r\n* Fix login with email/Username\r\n\r\n= 2.2 =\r\n",
                              "text/plain")
        if url.path == "/wp-json/wp/v2/pages":
            content = "<p>Sample</p>" if VARIANT else '<form name="wpmpLoginForm" id="wpmpLoginForm"></form>'
            return self._send(200, json.dumps([{"link": "http://wp.example/?page_id=5",
                                                "content": {"rendered": content}}],
                                              separators=(",", ":")).replace("/", "\\/"), "application/json")
        if url.path == "/" and query.get("page_id") == ["5"] and not VARIANT:
            # WordPress adds backslashes before quotes in request parameters.
            value = token.replace('"', '\\"') if VULN else html.escape(token)
            return self._send(200, '<html><body><form id="wpmpResetPasswordForm"><input type="hidden" '
                              'name="wpmp_reset_password_token" id="wpmp_reset_password_token" value="%s" />'
                              '</form></body></html>' % value)
        if url.path == "/":
            return self._send(200, "<html><body><p>Results for %s</p></body></html>" % html.escape(token))
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
