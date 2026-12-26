#!/usr/bin/env python3
"""DELMIA Apriso mock for CVE-2024-3300. The answer to the published proof (302 to StartLogin.aspx plus the
header the code sets) is copied from the Synacktiv advisory. Modes: vuln, patched, other (no Apriso), catchall (200
for every request, neither IIS nor Apriso; it runs the proof if it ever receives it)."""
import hashlib
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

MODE = os.environ.get("APRISO_MODE", "patched")
PAGE = "/apriso/portal/kiosk/querylogin.aspx"
# SHA-256 of the decoded EncryptedLogonInfo value of the published proof
PROOF = "47676e3800cd1112dbf58063ffd6760db0fa48e6c92b3c434ff079754bd9d01b"


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache" if MODE == "catchall" else "Microsoft-IIS/10.0"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _redirect(self, run):
        self.send_response(302)
        self.send_header("Location", "/Apriso/Portal/Kiosk/StartLogin.aspx?Message=Authentication+ticket+has+expired.&TabID=0")
        if run:
            self.send_header("DELMIA-APRISO-DESERIALIZATION", "It works!")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _missing(self):
        self.send_response(404)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        if MODE == "catchall":
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")
            return
        if MODE != "other" and self.path.lower() == PAGE:
            self._redirect(False)
        else:
            self._missing()

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        if MODE == "other" or self.path.lower() != PAGE:
            self._missing()
            return
        value = parse_qs(body).get("EncryptedLogonInfo", [""])[0]
        self._redirect(MODE in ("vuln", "catchall") and hashlib.sha256(value.encode()).hexdigest() == PROOF)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
