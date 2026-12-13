#!/usr/bin/env python3
"""D-Link DIR-100 (4.03B07) web interface mock for the cli.cgi authentication bypass (CVE-2013-7051).

DIR100_MODE
  vuln     cli.cgi?cmd=help answers the CLI command list without login (as cliget.cgi does); other commands
           answer an empty body.
  patched  cli.cgi redirects to the login page.
  echo     cli.cgi and cliget.cgi answer the same text for every command: the control must keep it clean.
  other    not a DIR-100: /bsc_internet.htm is a 404.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("DIR100_MODE", "patched")
PAGE = ("<html><head><link rel=\"stylesheet\" href=\"router.css\"><script>var sys_passHash = '';</script>"
        "<title>D-LINK SYSTEMS, INC. | DIR-100</title></head><body>Internet Connection Setup</body></html>\n")
HELP = "commands:\n  easysetup summary\n  show status\n  commit\n  reboot\n  help\n"


class Handler(BaseHTTPRequestHandler):
    server_version = "HTTP Server"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        if MODE == "other":
            return self._send(404, "Not found")
        if parts.path == "/bsc_internet.htm":
            self._send(200, PAGE)
        elif parts.path in ("/cli.cgi", "/cliget.cgi"):
            if MODE == "echo":
                return self._send(200, HELP)
            if parts.path == "/cliget.cgi":
                return self._send(200, HELP if parts.query == "cmd=help" else "\n")
            if MODE == "vuln":
                self._send(200, HELP if parts.query == "cmd=help" else "\n")
            else:
                self._send(302, "", [("Location", "/login.htm")])
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
