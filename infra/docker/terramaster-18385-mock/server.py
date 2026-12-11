#!/usr/bin/env python3
# Mock for TerraMaster TOS 4.0.19 (FS-210) — CVE-2019-18385: unauthenticated
# download of the event log through /include/makecvs.php?Event=<filter>.
#
# Modes (TERRAMASTER_MODE env):
#   vuln    — makecvs.php returns the log lines containing <Event> as CSV
#             (HTTP access-log lines carry Client-IP / Client-PORT fields);
#             an Event matching nothing returns an empty body.
#   patched — makecvs.php answers 404.
#   static  — a catch-all page that always shows the same log text whatever
#             Event holds (not a filter) — must not be reported.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("TERRAMASTER_MODE", "patched")

LOG = [
    "2019-10-02 10:14:03,http,Client-IP: 192.168.1.20,Client-PORT: 51822,GET /tos/index.php",
    "2019-10-02 10:14:09,http,Client-IP: 192.168.1.20,Client-PORT: 51824,POST /module/api.php",
    "2019-10-02 10:20:41,ftp,Client-IP: 192.168.1.31,Client-PORT: 40112,login ok",
]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/csv"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/include/makecvs.php" and MODE == "vuln":
            ev = parse_qs(url.query, keep_blank_values=True).get("Event", [""])[0]
            lines = [l for l in LOG if ev and ev in l]
            self._send(200, "\n".join(lines))
        elif url.path == "/include/makecvs.php" and MODE == "static":
            self._send(200, "\n".join(LOG))
        elif url.path == "/":
            self._send(200, "<html><title>TOS</title></html>", "text/html")
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
