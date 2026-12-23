#!/usr/bin/env python3
"""Riello NetMan 204 /cgi-bin/config.cgi. vuln prints the configuration table without a session, patched answers 403.
RN71318_VARIANT: "" | other (another JSON application) | catchall (the table for every path)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("RN71318_MODE", "patched") == "vuln"
VARIANT = os.environ.get("RN71318_VARIANT", "")
TABLE = '{\n"device_name" : "UPS",\n"snmp_getcommunity" : "example",\n"ssh_enable" : true,\n"ZZZZZ" : ""\n}\n'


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
        if VARIANT == "catchall":
            self._send(200, TABLE)
        elif self.path != "/cgi-bin/config.cgi":
            self._send(404, "Not found")
        elif VARIANT == "other":
            self._send(200, '{"ldap_enable" : false}', "application/json")
        elif VULN:
            self._send(200, TABLE)
        else:
            self._send(403, '{"response":"error","code":"403", "message":"User not authenticated. Log in <a href=login.html>here</a>"}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
