#!/usr/bin/env python3
"""WordPress mock for CVE-2025-15001 (FS Registration Password) and CVE-2025-13371 (MoneySpace).

LOT625_MODE    vuln | patched
LOT625_CASE    "" (default), "closed" (registration disabled, no pretty permalinks: only the readmes answer)
               or "echo" (catch-all that echoes the POST body and shows the payment page on every path)
LOT625_PREFIX  directory WordPress lives under (default "")
"""
import os
import secrets
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

VULN = os.environ.get("LOT625_MODE", "patched") == "vuln"
CASE = os.environ.get("LOT625_CASE", "")
PREFIX = os.environ.get("LOT625_PREFIX", "")

PAYLINK = ("<link rel='stylesheet' href='/wp-content/plugins/money-space/includes/css/payment_form.css' ></link>\n"
           "<div class='spiner-block'></div>\n<script id=\"moneyspace-util-js\" "
           "src=\"/wp-content/plugins/money-space/includes/libs/moneyspace/moneyspace_util.js\"></script>\n")
READMES = {
    "/wp-content/plugins/registration-password/readme.txt":
        "=== FS Registration Password ===\r\nStable tag: %s\r\n" % ("1.0.1" if VULN else "2.0.1"),
    "/wp-content/plugins/money-space/readme.txt":
        "=== Plugin Name ===\r\nContributors: moneyspace\r\nStable tag: %s\r\n" % ("2.13.9" if VULN else "2.14.0"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", location=None):
        data = body.encode()
        self.send_response(code)
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = self.path.split("?")[0]
        if CASE == "echo":
            return self._send(200, PAYLINK)
        if not path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = path[len(PREFIX):]
        if path in READMES:
            return self._send(200, READMES[path], "text/plain")
        if path.startswith("/mspaylink/") and VULN and not CASE:
            return self._send(200, PAYLINK)
        if path == "/wp-login.php":
            return self._send(200, '<form id="loginform"></form>')
        return self._send(404, "Not found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if CASE == "echo":
            return self._send(200, raw)
        if self.path != PREFIX + "/wp-login.php?action=register":
            return self._send(404, "Not found")
        if CASE == "closed":
            return self._send(302, "", location=PREFIX + "/wp-login.php?registration=disabled")
        sent = parse_qs(raw).get("pass1", [""])[0]
        shown = sent if VULN and sent else secrets.token_urlsafe(12)
        hidden = ('<input type="hidden" name="fs_is_password_for_registration" value="yes">' if VULN else
                  '<input type="hidden" name="fs_registration_password_nonce" value="0a1b2c3d4e">')
        self._send(200, '<p>Please enter a username.</p><form id="registerform">%s'
                        '<input type="password" data-reveal="1" data-pw="%s" name="pass1" id="pass1"></form>'
                        % (hidden, shown.replace('"', "&quot;")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
