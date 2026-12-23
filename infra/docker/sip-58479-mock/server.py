#!/usr/bin/env python3
"""Sustainable Irrigation Platform with the cli_control plugin, replies copied from a local install.

vuln: no passphrase. patched: passphrase changed. MOCK_VARIANT: default (default passphrase kept),
noplugin (no cli_control plugin), other (another product).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("SIP_MODE", "patched")
VARIANT = os.environ.get("MOCK_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        commands = '{"on": ["echo \'example start command for station 1\'", ""], "off": ["", ""], "gpio": 0}'
        if VARIANT == "other":
            self._send(200, "<html><head><title>SIP Login</title></head><body>phone gateway</body></html>")
        elif path == "/login":
            self._send(200, '<!DOCTYPE html><html><head>\n    <title>Inicio de sesi&oacute;n SIP</title>\n</head><body>'
                       '<input id="password" name="password" type="password" value=""/>'
                       '<a href="https://github.com/Dan-in-CA/sip">Software</a> version: <b>5.2.16 (2026-05-01)</b></body></html>')
        elif path != "/clicj" or VARIANT == "noplugin":
            self.send_response(303)
            self.send_header("Location", "/login")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif (MODE == "vuln" and VARIANT != "default") or (VARIANT == "default" and query == "pw=opendoor"):
            self._send(200, commands, "application/json")
        elif query:
            self._send(401, "unauthorized")
        else:
            self.send_response(303)
            self.send_header("Location", "/login")
            self.send_header("Content-Length", "0")
            self.end_headers()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
