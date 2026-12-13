#!/usr/bin/env python3
"""EverFocus DVR / camera web server mock with a "../" directory traversal.

Raw request line handling (http.server would not normalise it, but the mock reads the path verbatim):
GET / answers 401 with a Basic realm "EPARA264"; a request path that starts with "/../" and ends with
etc/passwd returns an account line, any other file "Not Found".

EVERFOCUS_MODE
  vuln       traversal to etc/passwd returns an account line; other files return 404.
  patched    the web server rejects "../" paths (400).
  honeypot   not this bug: every traversal path returns the account line (the random-file control must
             suppress the finding).
  norealm    same traversal bug but no EverFocus realm on the landing page (product gate must skip it).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("EVERFOCUS_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/sh\nadmin:x:1000:1000::/home/admin:/bin/sh\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = self.path
        if p == "/":
            realm = "router" if MODE == "norealm" else "EPARA264"
            return self._send(401, "Unauthorized", [("WWW-Authenticate", 'Basic realm="%s"' % realm)])
        if "../" in p:
            if MODE == "patched":
                return self._send(400, "Bad Request")
            if MODE in ("honeypot",) or (MODE in ("vuln", "norealm") and p.endswith("etc/passwd")):
                return self._send(200, PASSWD)
            return self._send(404, "Not Found")
        self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
