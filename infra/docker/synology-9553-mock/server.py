#!/usr/bin/env python3
# Mock for Synology DSM 5.2 / 6.0 / 6.1 (Synology-SA-17:29, CVE-2017-9553/9554).
#
# /webman/forget_passwd.cgi?user=<name> is reachable without a session.
# Vuln mode: an existing account (admin) is answered with {"msg" : 1|2,
#   "info" : "<masked mail address>"}, an unknown account with {"msg" : 3, ...}
#   — the reply tells an anonymous caller which users exist (and discloses
#   account details).
# Patched mode: every account gets the same generic {"msg" : 3} reply.
# MODE env: vuln | patched | echo (answers msg 1 + info to ANY user — a
#   decoy the control request must reject).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve
from urllib.parse import urlsplit, parse_qs

MODE = os.environ.get("SYNOLOGY_MODE", "patched")

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path == "/webman/forget_passwd.cgi":
            user = parse_qs(u.query).get("user", [""])[0]
            if MODE == "echo" or (MODE == "vuln" and user == "admin"):
                self._send(200, '{\n"msg" : 1,\n"info" : "ad***@example.com"\n}',
                           ct="application/json")
            elif MODE == "vuln":
                self._send(200, '{\n"msg" : 3,\n"info" : ""\n}', ct="application/json")
            else:
                self._send(200, '{\n"msg" : 3\n}', ct="application/json")
        elif u.path == "/":
            self._send(200, "<html><title>Synology DiskStation</title></html>", ct="text/html")
        else:
            self._send(404, "Not found")

    def do_POST(self): self.do_GET()

if __name__ == "__main__":
    serve(Handler, HTTPServer)
