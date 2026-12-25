#!/usr/bin/env python3
"""Kloxo lbin/webcommand.php mock (CVE-2014-125123), following the Kloxo sources. No SQL is run.

KLOXO_MODE:
  vuln     < 6.1.12: the injected condition decides whether the password check passes
  patched  6.1.12: the login name is escaped, every injection fails the check
  alwaysok the login check is passed whatever the condition (must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("KLOXO_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path != "/lbin/webcommand.php":
            return self._send(404, "Not found")
        query = parse_qs(url.query)
        if query.get("login-class", [""])[0] not in ("client", "auxiliary"):
            return self._send(200, "__error_only_clients_and_auxiliary_allowed_to_login")
        name = query.get("login-name", [""])[0]
        injected = "union select '$1$Tw5.g72.$/0X4oceEHjGOgJB/fqRww/' from client where " in name \
            and name.endswith("#") and query.get("login-password") == ["123456"]
        if MODE == "alwaysok" or (MODE == "vuln" and injected and name.endswith("where 1=1#")):
            return self._send(200, "__error_login_error\n")
        self._send(200, "_error_login_error")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
