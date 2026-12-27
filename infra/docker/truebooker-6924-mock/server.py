#!/usr/bin/env python3
# Modes: vuln (injection + readme), patched (fixed release), version (vulnerable readme, probe refused),
# other (a different plugin's readme, probe echoes the request).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

MODE = os.environ.get("TB_MODE", "patched")
README = "/wp-content/plugins/truebooker-appointment-booking/readme.txt"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != README:
            self._send(404, "Not found")
            return
        name = "Another Plugin" if MODE == "other" else "TrueBooker - Appointment Booking and Scheduler Plugin."
        ver = "1.0.3" if MODE == "patched" else "1.0.2"
        if MODE == "version":
            # the readme of the real 1.0.2 release announces no usable version
            self._send(200, "=== %s ===\nStable tag: 0.3\n\nStable tag: 1.0.0\n\n== Changelog ==\n\n= 1.0 =\n* first\n\n= 2.0 =\n* fixes\n" % name)
            return
        self._send(200, "=== %s ===\nStable tag: %s\n\n== Changelog ==\n\n= %s =\n* release\n" % (name, ver, ver))

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace")
        if MODE == "other":
            self._send(200, data)
            return
        q = parse_qs(data)
        if MODE == "vuln" and self.path == "/wp-content/plugins/truebooker-appointment-booking/main/truebooker-service-price.php" and q.get("tba_service_id", [""])[0] == "0 UNION SELECT CONCAT(0x6e6f637469732d,1337*3)":
            self._send(200, '"noctis-4011"', "application/json")
        else:
            self._send(200, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
