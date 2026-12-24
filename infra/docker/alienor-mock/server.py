#!/usr/bin/env python3
"""Alienor Web Libre 2.0 login SQL injection (CVE-2018-25175).

ALIENOR_MODE=vuln     : MariaDB, EXTRACTVALUE errors are printed
ALIENOR_MODE=vuln_old : a MySQL without EXTRACTVALUE, only syntax errors
ALIENOR_MODE=patched  : the value is escaped
ALIENOR_MODE=echo     : the login value is reflected
"""
import os
import re
from urllib.parse import parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("ALIENOR_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode(errors="replace")

    FORM = "<html><head><title>Alienor Web Libre : identification</title></head><body>%s</body></html>"

    def do_GET(self):
        if self.path == "/index.php":
            self._send(200, self.FORM % "")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        login = parse_qs(self._body()).get("identifiant", [""])[0]
        computed = re.search(r"EXTRACTVALUE\(1,CONCAT\(0x7e,(\d+)\*(\d+)\)\)", login)
        syntax = "You have an error in your SQL syntax; check the manual for the right syntax to use near '%s'' at line 1"
        if MODE == "echo":
            self._send(200, self.FORM % login)
        elif MODE == "vuln" and computed:
            self._send(200, "XPATH syntax error: '~%d'" % (int(computed[1]) * int(computed[2])))
        elif MODE in ("vuln", "vuln_old") and "'" in login:
            self._send(200, syntax % login.split("'", 1)[1])
        else:
            self._send(200, self.FORM % "Identifiant ou mot de passe incorrecte")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
