#!/usr/bin/env python3
"""WordPress + WP Forms Connector mock for CVE-2026-9178 (replies checked on the real plugin 1.8).

WPFC_MODE:
  vuln      the user detail route only checks that the login is an administrator
  patched   (default) the password is checked; readme announces 1.9
  absent    plugin not installed: no route, no readme
WPFC_ADMIN  administrator login (default admin), listed by wp/v2/users unless WPFC_HIDE_AUTHORS=1
WPFC_WARN   1: PHP warnings are displayed before the reply for an unknown login
WPFC_DIR    optional WordPress directory, e.g. /wordpress
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("WPFC_MODE", "patched")
ADMIN = os.environ.get("WPFC_ADMIN", "admin")
HIDE = os.environ.get("WPFC_HIDE_AUTHORS", "") == "1"
DIR = os.environ.get("WPFC_DIR", "")
WARN = os.environ.get("WPFC_WARN", "") == "1"
VERSION = "1.8" if MODE == "vuln" else "1.9"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        route = parse_qs(url.query).get("rest_route", [""])[0]
        if MODE != "absent" and url.path == DIR + "/wp-content/plugins/wp-forms-connector/readme.txt":
            return self._send(200, "=== WP Forms Connector ===\n\nStable tag: %s\n" % VERSION, "text/plain")
        if url.path != DIR + "/":
            return self._send(404, "Not found", "text/plain")
        if route == "/wp/v2/users":
            return self._send(200, "[]" if HIDE else '[{"id":1,"name":"%s","slug":"%s"}]' % (ADMIN, ADMIN))
        if MODE == "absent" or not route.startswith("/wp/v3/user/list/"):
            return self._send(404, '{"code":"rest_no_route","message":"No route was found","data":{"status":404}}')
        user, password = self.headers.get("Username"), self.headers.get("Password")
        if not user or not password:
            return self._send(400, '{"code":"Error","message":"You must Enter specify a valid username and '
                                   'password.","data":{"status":400}}')
        if MODE == "vuln" and user == ADMIN:
            return self._send(400, '{"code":"Error","message":"Sorry invalid User ID ","data":{"status":400}}')
        warning = ('<br />\n<b>Warning</b>:  Attempt to read property "ID" on bool in <b>/var/www/html/wp-content/'
                   'plugins/wp-forms-connector/WP-Forms-Connector.php</b> on line <b>1467</b><br />\n')
        self._send(200, warning if WARN else "", "text/html; charset=UTF-8")

    def do_POST(self):
        self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
