#!/usr/bin/env python3
"""WordPress with Site Chat on Telegram (CVE-2025-30949): home page token, scot_get_messages and readme.txt.

SCOT_MODE: vuln (the cookie is deserialized with classes), patched (classes refused),
broken (every cookie request fails: must not be reported).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("SCOT_MODE", "patched")
NONCE = "0a1b2c3d4e"
HOME = '<html><body><script>var scot_data = {"get_chat_nonce":"%s","send_message_nonce":"1111111111"};</script></body></html>' % NONCE
VERSION = os.environ.get("SCOT_VERSION", "1.0.4" if MODE == "vuln" else "1.0.6")
FATAL = "<p>There has been a critical error on this website.</p>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/":
            self._send(200, HOME)
        elif path == "/wp-content/plugins/site-chat-on-telegram/readme.txt":
            self._send(200, "=== Site Chat on Telegram ===\nStable tag: %s\n" % VERSION, "text/plain")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")
        form = parse_qs(body)
        if (urlsplit(self.path).path != "/wp-admin/admin-ajax.php" or form.get("action") != ["scot_get_messages"]
                or form.get("security") != [NONCE]):
            self._send(403, "-1")
            return
        cookie = self.headers.get("Cookie", "")
        value = unquote(cookie.partition("scot-user=")[2])
        if MODE == "broken" or (MODE == "vuln" and 'O:20:"WpOrg\\Requests\\Hooks"' in value):
            self._send(500, FATAL)
            return
        self._send(200, '{"success":true,"data":[]}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
