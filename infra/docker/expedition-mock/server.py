#!/usr/bin/env python3
"""Palo Alto Expedition mock — /API/convertCSVtoParquet.php `ram` command injection
(CVE-2024-9463, fixed in 1.2.96).

The real script pastes the `ram` POST parameter into a shell command line, then
reads $_POST['taskID']; without taskID, display_errors prints
"Undefined index: taskID" whatever `ram` holds.

Modes (EXPEDITION_MODE):
  vuln     runs the backtick command (emulated: sleep N, wget/curl to a URL with
           the empty $() removed) and prints the taskID notice.
  tarpit   never executes; prints the notice and delays every request whose
           `ram` holds a backtick by the same ~8 s, like a WAF/IPS tarpit
           (timing FP trap).
  notice   never executes; prints the notice for every request — a fixed build
           that still serves the endpoint with display_errors on (the previous
           feed reported RCE on this).
  patched  403 Forbidden, nothing runs.

Only the commands the noctis feed sends are emulated; nothing reaches a shell.
"""
import os
import re
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("EXPEDITION_MODE", "patched")

ENDPOINT = "/API/convertCSVtoParquet.php"

NOTICE = (
    b"<br />\n<b>Notice</b>:  Undefined index: taskID in "
    b"<b>/var/www/html/OS/API/convertCSVtoParquet.php</b> on line <b>37</b><br />\n"
)


def emulate(cmd):
    for alt in cmd.split("||")[:1]:   # the emulated wget always "succeeds"
        alt = alt.strip()
        m = re.fullmatch(r"sleep\s+(\d+)", alt)
        if m:
            time.sleep(min(int(m.group(1)), 15))
            return
        m = re.search(r"\b(?:wget|curl)\b.*?(https?://\S+)", alt)
        if m:
            try:
                urllib.request.urlopen(m.group(1).replace("$()", ""), timeout=5).read()
            except Exception:
                pass


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Server", "Apache")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(200, b"<html><head><title>Expedition</title></head><body></body></html>")

    def do_POST(self):
        if self.path != ENDPOINT:
            self._send(404, b"Not found", "text/plain")
            return
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length).decode("utf-8", errors="replace") if length else ""
        ram = parse_qs(raw, keep_blank_values=True).get("ram", [""])[0]
        if MODE == "patched":
            self._send(403, b"Forbidden", "text/plain")
            return
        if MODE == "tarpit":
            if "`" in ram:
                time.sleep(8)
        elif MODE == "vuln":
            for cmd in re.findall(r"`([^`]*)`", ram):
                emulate(cmd)
        self._send(200, NOTICE)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
