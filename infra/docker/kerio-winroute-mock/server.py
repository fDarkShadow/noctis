#!/usr/bin/env python3
"""Kerio WinRoute Firewall < 6.0.0 mock: PHP source served when the URL ends in %00.<ext>.

KERIO_WINROUTE_MODE:
  vuln       /nonauth/login.php%00.txt returns the PHP source (Server: Kerio WinRoute Firewall)
  patched    NUL-byte URLs answer 404
  reflector  honeypot: every path returns the PHP source text, so the absent-script control must suppress it
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("KERIO_WINROUTE_MODE", "patched")
SRC = ("<?php\nrequire_once(\"../../../include/config.php\");\n$CORE_PATH = configNonauth();\n"
       "require_once(CORE_PATH . \"nonauth.php\");\n")


class Handler(BaseHTTPRequestHandler):
    server_version = "Kerio WinRoute Firewall"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "reflector" or (MODE == "vuln" and self.path == "/nonauth/login.php%00.txt"):
            self._send(200, SRC)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
