#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("PHONE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", headers=None):
        body = body.encode()
        self.send_response(code)
        headers = headers or {}
        headers.setdefault("Content-Type", "text/html; charset=UTF-8")
        for k, v in headers.items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        loads = {
            "vuln": ("CP-8841", "sip88xx.14-2-1-0201-7"),
            "vuln9800": ("DP-9841", "sip98xx.3-1-1-0101-2"),
            "vuln8875": ("CP-8875", "PHONEOS-8875.2-3-1-0001-26"),
            "patched": ("CP-8841", "sip88xx.14-3-1-0101-32"),
            "mpp": ("CP-8841", "sip88xx.11-3-7MPP0001-272"),
            "sr2": ("CP-8841", "sip88xx.14-3-1-0201-246"),
            "fixed9800": ("DP-9841", "sip98xx.3-3-1-0001-2"),
            "vuln8875_23": ("CP-8875", "PHONEOS-8875.2-3-1-0101-26"),
            "fixed8875": ("CP-8875", "PHONEOS-8875.3-3-1-0001-26"),
            "vuln8821": ("CP-8821", "sip8821.11-0-6SR6-4"),
            "vuln8821_base": ("CP-8821", "sip8821.11-0-6-7"),
            "fixed8821": ("CP-8821", "sip8821.11-0-6SR7-2"),
        }
        if MODE == "other":
            self._send(200, "<h1>Phone switch</h1> firmware sip.1-0-0")
            return
        model, load = loads[MODE]
        if self.path == "/":
            self._send(200, "<TITLE>Cisco Systems, Inc.</TITLE><b>Device information</b>"
                       f"<tr><td>Version ID</td><td>{load}</td></tr><tr><td>Model number</td><td>{model}</td></tr>")
        else:
            self._send(404, "Not found")

    do_HEAD = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
