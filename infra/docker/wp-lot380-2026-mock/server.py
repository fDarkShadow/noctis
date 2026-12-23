#!/usr/bin/env python3
"""Mock for the lot 380 tests: Super Forms upload, three WordPress version files and an iDirect terminal.

MOCK selects the product, MODE is vuln, patched or other (another product); Super Forms also takes "noexec" (the
upload is stored but not run) and idirect takes "catchall" (every path answers the identity document).
"""
import base64
import json
import os
import posixpath
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("MODE", "patched")
MOCK = os.environ.get("MOCK", "super")
NONCE = "ab" * 48
FILES = {}

VERSION_FILES = {
    "um": ("/wp-content/plugins/ultimate-member/readme.txt",
           "\ufeff=== Ultimate Member \u2013 User Profile, Registration, Login, Member Directory ===\nStable tag: %s\n",
           "2.10.1", "2.10.2"),
    "salon": ("/wp-content/plugins/salon-booking-system/readme.txt",
              "=== Salon Booking System - Free Version ===\nStable tag: %s\n", "10.30.32", "10.30.33"),
    "escort": ("/wp-content/themes/escortwp/style.css",
               "/*\nTheme Name: EscortWP\nVersion: %s\n*/\n", "3.6.2", "3.6.3"),
}

IDENTITY = {"serialNumber": "MOCK0001", "did": "1000001", "tpk": "MOCK-TPK-VALUE", "macAddress": "00:00:00:00:00:00",
            "softwareVersion": "4.5.2.1"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urllib.parse.urlsplit(self.path).path
        if MODE == "other":
            return self._send(200 if path == "/" else 404, "<title>Another site</title>")
        if MOCK == "idirect":
            if path == "/api/identity" or (MODE == "catchall" and path.startswith("/api/")):
                if MODE == "patched":
                    return self._send(401, '{"error":"unauthorized"}', "application/json")
                return self._send(200, json.dumps(IDENTITY), "application/json")
            return self._send(404, "Not found")
        if MOCK in VERSION_FILES:
            where, text, old, new = VERSION_FILES[MOCK]
            if path == where:
                return self._send(200, text % (old if MODE == "vuln" else new), "text/plain; charset=utf-8")
            return self._send(404, "Not found")
        ver = "6.3.314" if MODE == "patched" else "6.3.313"
        if path == "/":
            return self._send(200, '<link rel="stylesheet" href="/wp-content/plugins/super-forms/assets/css/frontend/'
                                   'elements.css?ver=%s">' % ver)
        if path == "/wp-content/plugins/super-forms/changelog.txt":
            return self._send(200, "https://renstillmann.github.io/super-forms/#/changelog\n", "text/plain")
        if path in FILES:
            src = FILES[path].decode("utf-8", "replace")
            if MODE == "noexec":
                return self._send(200, src, "text/plain")
            m = re.search(r"echo 'NOCTIS'\.\((\d+)\*(\d+)\)\.'END'", src)
            if "@unlink(__FILE__)" in src:
                del FILES[path]
            return self._send(200, "NOCTIS%dEND" % (int(m[1]) * int(m[2])) if m else "")
        return self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        form = urllib.parse.parse_qs(body)
        if MOCK != "super" or MODE == "other" or urllib.parse.urlsplit(self.path).path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        action = form.get("action", [""])[0]
        if action == "super_create_nonce":
            return self._send(200, NONCE, headers={"Set-Cookie": "_sfs_id=0123456789abcdef; path=/; HttpOnly"})
        cookie = self.headers.get("Cookie", "")
        if action != "super_submit_form" or form.get("sf_nonce", [""])[0] != NONCE or "_sfs_id=" not in cookie:
            return self._send(200, '{"error":true,"msg":"Unable to submit form, session expired!"}')
        if MODE == "patched":
            return self._send(200, '{"error":false}')
        data = json.loads(form.get("data", ["{}"])[0])
        for field in data.values():
            for item in field.get("files", []):
                base = "/wp-content/uploads/superforms/2026/12/1234567890123"
                target = posixpath.normpath(posixpath.join(base, item["value"]))
                if target == base:
                    return self._send(500, "There has been a critical error on this website.")
                FILES[target] = base64.b64decode(item["datauristring"].split(",", 1)[1])
        return self._send(200, '{"error":false}')


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
