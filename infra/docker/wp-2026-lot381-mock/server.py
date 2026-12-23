#!/usr/bin/env python3
"""WordPress plugins mock: Booking Package readme (CVE-2026-15335) and Planyo ulap.php (CVE-2026-3576).

LOT381_MODE
  vuln        Booking Package 1.7.20; ulap.php reads file://localhost/etc/passwd (Planyo 3.0)
  windows     ulap.php reads win.ini only
  patched     Booking Package 1.7.21; ulap.php refuses non-HTTP schemes (Planyo 3.1)
  everywhere  ulap.php answers the passwd content for any address
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("LOT381_MODE", "patched")
ULAP = "/wp-content/plugins/planyo-online-reservation-system/ulap.php"
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
WININI = "; for 16-bit app support\r\n[fonts]\r\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path == "/wp-content/plugins/booking-package/readme.txt":
            tag = "1.7.21" if MODE == "patched" else "1.7.20"
            return self._send(200, "=== Booking Package ===\nStable tag: %s\n" % tag)
        if u.path != ULAP:
            return self._send(404, "Not found")
        url = parse_qs(u.query).get("ulap_url", [""])[0]
        parts = urlsplit(url)
        if MODE == "everywhere":
            return self._send(200, "Error: Call to %s not allowed" % url if parts.hostname == "noctis.invalid" else PASSWD)
        if MODE == "patched" and parts.scheme not in ("http", "https"):
            return self._send(200, "Error: Only HTTP(S) URLs are allowed")
        if parts.hostname != "localhost":
            return self._send(200, "Error: Call to %s not allowed" % url)
        if MODE == "vuln" and parts.path == "/etc/passwd":
            return self._send(200, PASSWD)
        if MODE == "windows" and parts.path == "/C:/Windows/win.ini":
            return self._send(200, WININI)
        self._send(500, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
