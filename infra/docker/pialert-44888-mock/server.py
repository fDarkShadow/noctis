#!/usr/bin/env python3
# Pi.Alert web front mock (index.php redirect, devices.php footer) for CVE-2026-44888.
# PIALERT_MODE: vuln, patched, protected (web protection on), other.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("PIALERT_MODE", "patched")
VERSION = "2026-03-20" if MODE in ("vuln", "protected") else "2026-05-07"
SESSION = "tn930trfrlr2pksnv6hgp4og34"

DEVICES = f"""<!DOCTYPE html>
<html><head><title>Pi.Alert - pialert</title></head><body>
  <footer class="main-footer">
    <a class="leiweibau-hp-link" href="https://leiweibau.net/" target="_blank">leiweibau</a>
    <div class="pull-right no-hidden-xs">
Version: {VERSION}    </div>
  </footer>
</body></html>
"""
LOGIN = "<!DOCTYPE html><html><head><title>Pi-Alert | Log in</title></head><body>Pi.<b>Alert</b></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", headers=()):
        data = body.encode()
        self.send_response(code)
        for key, value in headers:
            self.send_header(key, value)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = self.path.split("?")[0]
        if MODE == "other":
            self._send(200, "<html><title>Welcome</title><body>Version: 2020-01-01</body></html>")
        elif path == "/pialert/index.php":
            cookie = ("Set-Cookie", f"PHPSESSID={SESSION}; path=/")
            if MODE == "protected":
                self._send(200, LOGIN, [cookie])
            else:
                self._send(302, "", [cookie, ("Location", "./devices.php")])
        elif path == "/pialert/devices.php":
            if MODE != "protected" and f"PHPSESSID={SESSION}" in self.headers.get("Cookie", ""):
                self._send(200, DEVICES)
            else:
                self._send(302, "", [("Location", "./index.php")])
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
