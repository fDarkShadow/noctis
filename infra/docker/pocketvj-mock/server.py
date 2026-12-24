#!/usr/bin/env python3
"""PocketVJ Control Panel mock for CVE-2025-63334.
Modes (POCKETVJ_MODE): vuln, patched (the field must be a number), slow (patched, every POST takes 7 s), other (another product)."""
import os
import re
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("POCKETVJ_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE != "other" and self.path == "/":
            self._send(200, "<html><title>PocketVJ_rtc_CP</title><p id='version_text'>CP 3.0.9</p></html>")
        else:
            self._send(200, "<html>It works</html>")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        fields = urllib.parse.parse_qs(self.rfile.read(length).decode())
        value = fields.get("opacityValue", [""])[0]
        if MODE == "slow":
            time.sleep(7)
        # The real script gives the value to a shell; only the two harmless forms of the probe are emulated.
        if MODE == "vuln" and self.path == "/submit_opacity.php" and value.startswith("</nonexistent-noctis;"):
            command = value.split(";", 1)[1]
            pause = re.fullmatch(r"sleep (\d+)", command)
            if pause:
                time.sleep(min(int(pause.group(1)), 15))
            call = re.match(r"curl -s -m 5 (http://\S+) ", command)
            if call:
                try:
                    urllib.request.urlopen(call.group(1), timeout=5).read()
                except OSError:
                    pass
        self._send(200, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
