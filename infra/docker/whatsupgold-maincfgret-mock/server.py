#!/usr/bin/env python3
"""Ipswitch WhatsUp Gold 7.x/8.x web server mock (CVE-2004-0798).

Only the banner matters. The real built-in web server answers every URL with
`401 Unauthorized`, `WWW-Authenticate: Basic realm="WhatsUp Gold"` and
`Server: WhatsUp_Gold/<major.minor>` (8.0 for every 8.0x build, Metasploit
fingerprint). Vuln mode advertises 8.0; patched mode advertises 8.04 (a
banner for a release past the fix; real 8.x builds may send only 8.0).
WUG_CGI=0 is synthetic (the real server answers 401 on every URL): it
covers the feed's 404 guard.

WUG_VERSION overrides the advertised version (7.04, 8.03, 11.0...).
WUG_CGI=0 makes /_maincfgret.cgi answer 404 (script removed).
WUG_SERVER overrides the whole Server header (decoy servers).
The overflow itself is never reproduced: a POST to /_maincfgret.cgi answers
500 so a feed regressing to the exploit fails its vuln hosts.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("WUG_MODE", "patched") == "vuln"
VERSION = os.environ.get("WUG_VERSION") or ("8.0" if VULN_MODE else "8.04")
SERVER = os.environ.get("WUG_SERVER") or ("WhatsUp_Gold/%s" % VERSION)
CGI = os.environ.get("WUG_CGI", "1") != "0"

# Decoy in every body: the feed must read the Server header, not the page.
UNAUTH = (
    "<html><head><title>WhatsUp Gold - Error Unauthorized Access</title></head>"
    "<body>Error: Unauthorized Access.<!-- WhatsUp_Gold/8.0 --></body></html>"
)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *args): pass

    def version_string(self):
        return SERVER

    def _send(self, code, body, extra=None):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/_maincfgret.cgi" and not CGI:
            self._send(404, "<html><body>404 Not Found</body></html>")
            return
        self._send(401, UNAUTH, {"WWW-Authenticate": 'Basic realm="WhatsUp Gold"'})

    def do_HEAD(self): self.do_GET()

    def do_POST(self):
        if self.path.split("?", 1)[0] == "/_maincfgret.cgi":
            self._send(500, "<html><body>exploit request received</body></html>")
            return
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
