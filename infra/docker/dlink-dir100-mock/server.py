#!/usr/bin/env python3
# Mock for the D-Link DIR-100 (4.03B07) web interface — CVE-2013-7052.
#
# Modes (DIR100_MODE env):
#   vuln    — /bsc_internet.htm is the setup page; /cliget.cgi?cmd=$sys_user1
#             answers user=<name>&pass=<value> without login; any other command
#             answers an empty body.
#   patched — the setup page is served, cliget.cgi answers 401.
#   echo    — non-vulnerable: cliget.cgi answers user=x&pass=y for EVERY
#             command. The unknown-command control must keep it clean.
#   other   — not a DIR-100: /bsc_internet.htm is a plain 404.
#
# No subprocess / os.system / exec / eval / file I/O.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("DIR100_MODE", "patched")

PAGE = (
    "<html><head><link rel=\"stylesheet\" href=\"router.css\">"
    "<script>var sys_passHash = '';</script><title>D-LINK SYSTEMS, INC. | DIR-100</title>"
    "</head><body>Internet Connection Setup</body></html>\n"
)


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
        if parts.path == "/bsc_internet.htm" and MODE != "other":
            self._send(200, PAGE)
        elif parts.path == "/cliget.cgi" and MODE != "other":
            cmd = parts.query
            if MODE == "vuln" and cmd == "cmd=$sys_user1":
                self._send(200, "user=admin&pass=s3cretValue\n")
            elif MODE == "echo":
                self._send(200, "user=x&pass=y\n")
            elif MODE == "vuln":
                self._send(200, "\n")
            else:
                self._send(401, "Unauthorized")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
