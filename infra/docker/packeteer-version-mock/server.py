#!/usr/bin/env python3
"""Packeteer PacketShaper web interface mock (version read after a CHAP login).

PKT_MODE
  vuln     login.htm carries the challenge, /Login accepts the CHAP response, info.htm lists the version
  patched  not a PacketShaper (404 everywhere)
PKT_PASS: password the CHAP response is checked against
"""
import hashlib
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("PKT_MODE", "patched")
PASSWORD = os.environ.get("PKT_PASS", "packeteer-pw")
CHALLENGE = "00112233445566778899aabbccddeeff"
CHAPID = "7"
COOKIE = "PSpcV310=0123456789abcdef0123456789abcdef"
LOGIN = ('<html><script>var challenge = "%s"; // chap\n var chapID = "%s";</script></html>' % (CHALLENGE, CHAPID))
INFO = ('<html><script>makeState("Software&nbsp;Version:", "8.4.2g1");'
        'makeState("Model:", "PacketShaper 1700");</script></html>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if MODE != "vuln":
            return self._send(404, "Not found")
        if u.path == "/login.htm":
            return self._send(200, LOGIN)
        if u.path == "/Login":
            q = parse_qs(u.query)
            want = hashlib.md5(bytes([int(CHAPID)]) + PASSWORD.encode() + bytes.fromhex(CHALLENGE)).hexdigest()
            if q.get("LOGIN.RESPONSE", [""])[0] == want and q.get("LOGIN.CHALLENGE", [""])[0] == CHALLENGE:
                return self._send(200, "<html>ok</html>", [("Set-Cookie", COOKIE + "; path=/")])
            return self._send(200, "<html>login failed</html>")
        if u.path == "/info.htm":
            if COOKIE in self.headers.get("Cookie", ""):
                return self._send(200, INFO)
            return self._send(200, LOGIN)
        self._send(404, "Not found")

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
