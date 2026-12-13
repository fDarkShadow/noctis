#!/usr/bin/env python3
"""GeoVision camera login mock (/ssi.cgi/Login.htm + /LoginPC.cgi).

GEOVISION_MODE:
  vuln       admin / admin digests accepted
  patched    default digests rejected
  acceptall  honeypot: any digest accepted (the random-password control must suppress the finding)
"""
import hashlib
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

MODE = os.environ.get("GEOVISION_MODE", "patched")
CC1, CC2 = "7a1f3c", "b94d20"


def md5u(s):
    return hashlib.md5(s.encode()).hexdigest().upper()


LOGIN = ("<html><script>var cc1=\"%s\"; var cc2=\"%s\";</script><form action=/LoginPC.cgi method=post>"
         "</form></html>" % (CC1, CC2))
OK = "<html><script>function IsAdmId() {return 1;}</script>CLIENT_ID=12345</html>"
BAD = "<html><script>function IsAdmId() {return 0;}</script>Login failed</html>"


class Handler(BaseHTTPRequestHandler):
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
        if self.path == "/ssi.cgi/Login.htm":
            self._send(200, LOGIN)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        data = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode())
        u = data.get("umd5", [""])[0]
        p = data.get("pmd5", [""])[0]
        ok = False
        if self.path == "/LoginPC.cgi":
            if MODE == "acceptall":
                ok = True
            elif MODE == "vuln":
                ok = u == md5u(CC1 + "admin" + CC2) and p == md5u(CC2 + "admin" + CC1)
        self._send(200, OK if ok else BAD)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
