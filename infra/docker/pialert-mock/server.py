#!/usr/bin/env python3
"""Pi.Alert web interface mock (CVE-2026-44887): index.php session redirect and the version footer of devices.php.

PIALERT_MODE: vuln (no password, 2026-03-20) | patched (no password, 2026-05-07) | protected (login form, 2026-03-20)
| other (another product's page under the same paths).
php/server/devices.php?action=getDevicesTotals (CVE-2026-44886) is answered without a session before
2026-05-07. PIALERT_COUNTERS: 7 (default) or 6, the reply of releases before v2024-09-17.
"""
import os
import re
from urllib.parse import parse_qs, urlsplit
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("PIALERT_MODE", "patched")
VERSION = "2026-05-07" if MODE == "patched" else "2026-03-20"
SESSION = "noctismocksession0123456789"
FOOTER = (
    '<html><head><title>Pi.Alert - mock</title></head><body>\n'
    '<footer class="main-footer">\n'
    '  <a class="leiweibau-hp-link" href="https://leiweibau.net/" target="_blank">leiweibau</a>\n'
    '  <div class="pull-right no-hidden-xs">\nVersion: %s    </div>\n'
    "</footer></body></html>\n"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", headers=()):
        data = body.encode()
        self.send_response(code)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _totals(self):
        query = parse_qs(urlsplit(self.path).query)
        if MODE == "patched" or query.get("action") != ["getDevicesTotals"]:
            self._send(302, "", [("Location", "../../index.php")])
            return
        size = int(os.environ.get("PIALERT_COUNTERS", "7"))
        counters = [1, 1, 0, 0, 0, 0, 1][:size]
        injected = re.search(r'" GROUP BY dev_MAC HAVING 0 UNION ALL SELECT (\d+)\*(\d+) FROM ', query.get("scansource", [""])[0])
        if injected:
            counters = [int(injected.group(1)) * int(injected.group(2))] * size
        self._send(200, "[" + ",".join(str(c) for c in counters) + "]")

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if MODE == "other":
            if path in ("/pialert/index.php", "/index.php"):
                self._send(302, headers=[("Location", "./devices.php"), ("Set-Cookie", "PHPSESSID=" + SESSION + "; path=/")])
            elif path in ("/pialert/devices.php", "/devices.php"):
                self._send(200, "<html><title>Device inventory</title><div>Version: 2020-01-01</div></html>")
            else:
                self._send(404, "Not found")
        elif path == "/pialert/php/server/devices.php":
            self._totals()
        elif path == "/pialert/index.php":
            if MODE == "protected":
                self._send(200, '<html><title>Pi-Alert | Log in</title><input type="password" name="loginpassword"></html>',
                           [("Set-Cookie", "PHPSESSID=" + SESSION + "; path=/")])
            else:
                self._send(302, headers=[("Location", "./devices.php"), ("Set-Cookie", "PHPSESSID=" + SESSION + "; path=/")])
        elif path == "/pialert/devices.php":
            if MODE != "protected" and "PHPSESSID=" + SESSION in self.headers.get("Cookie", ""):
                self._send(200, FOOTER % VERSION)
            else:
                self._send(302, headers=[("Location", "./index.php")])
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
