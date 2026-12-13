#!/usr/bin/env python3
"""D-Link DIR-100 (4.03B07) web interface mock for the cliget.cgi PPTP/PPPoE disclosure (CVE-2013-7055).

DIR100_MODE
  vuln     cliget.cgi?cmd=$poe_user / $poe_pass / $pptp_user / $pptp_pass answer a value without login;
           any other command answers an empty body.
  patched  the setup page is served, cliget.cgi answers 401.
  empty    the PPPoE/PPTP settings are unset: every command answers an empty body (not reportable).
  echo     cliget.cgi answers the same text for EVERY command: the control must keep it clean.
  other    not a DIR-100: /bsc_internet.htm is a 404.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("DIR100_MODE", "patched")
PAGE = ("<html><head><link rel=\"stylesheet\" href=\"router.css\"><script>var sys_passHash = '';</script>"
        "<title>D-LINK SYSTEMS, INC. | DIR-100</title></head><body>Internet Connection Setup</body></html>\n")
VALUES = {"$poe_user": "isp-user", "$poe_pass": "mock-pass", "$pptp_user": "vpn-user", "$pptp_pass": "mock-vpn"}


class Handler(BaseHTTPRequestHandler):
    server_version = "HTTP Server"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        if MODE == "other":
            return self._send(404, "Not found")
        if parts.path == "/bsc_internet.htm":
            self._send(200, PAGE)
        elif parts.path == "/cliget.cgi":
            cmd = parts.query[4:] if parts.query.startswith("cmd=") else ""
            if MODE == "vuln":
                self._send(200, VALUES.get(cmd, "") + "\n")
            elif MODE == "echo":
                self._send(200, "ok-value\n")
            elif MODE == "empty":
                self._send(200, "\n")
            else:
                self._send(401, "Unauthorized")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
