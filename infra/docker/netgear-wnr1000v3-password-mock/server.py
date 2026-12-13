#!/usr/bin/env python3
"""NETGEAR WNR1000v3 passwordrecovered.cgi password disclosure mock (no CVE).

WNR3_MODE:
  vuln     the start page carries unauth.cgi?id=<n>; POST /passwordrecovered.cgi?id=<n> returns the recovery page
  patched  the start page asks for a login with no token; the recovery page is refused
  echo     honeypot: the recovery page is returned for any id
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("WNR3_MODE", "patched")
TOKEN = "1234567890"
RECOVERED = (
    "<html><body><h1>Router Password Recovered</h1><table>"
    "<tr><td class=\"MNUText\" align=\"left\">Router Admin Username</td>\n"
    "<td class=\"MNUText\" align=\"left\">admin</td></tr>\n"
    "<tr><td class=\"MNUText\" align=\"left\">Router Admin Password</td>\n"
    "<td class=\"MNUText\" align=\"left\">example-secret</td></tr></table></body></html>"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        link = '<a href="unauth.cgi?id=%s">Forgot password</a>' % TOKEN if MODE != "patched" else ""
        self._send(401, "<html><body>Unauthorized %s</body></html>" % link,
                   {"WWW-Authenticate": 'Basic realm="NETGEAR WNR1000v3"'})

    def do_POST(self):
        u = urlsplit(self.path)
        if u.path == "/passwordrecovered.cgi":
            n = parse_qs(u.query).get("id", [""])[0]
            if MODE == "echo" or (MODE == "vuln" and n == TOKEN):
                return self._send(200, RECOVERED)
            return self._send(401, "<html><body>Unauthorized</body></html>")
        self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
