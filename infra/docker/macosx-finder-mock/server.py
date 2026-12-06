#!/usr/bin/env python3
"""Mac OS X 10.0.x Apache serving the Find-By-Content index .FBCIndex (CVE-2001-1446).

FINDER_MODE (env):
  vuln      /.FBCIndex and /cgi-bin/.FBCIndex answer 200 with the binary index
            (signature "Bud2"); every other path is 404
  patched   no index file served: 404 everywhere
  catchall  every path answers 200 with a page that mentions "Bud2": the random
            control dot-file shows it is not the index file -> must stay clean
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("FINDER_MODE", "patched")
INDEX = b"\x00\x00\x00\x01Bud2\x00\x00\x10\x00\x00\x00\x08\x00\x00\x00\x08index\x00words\x00password\x00"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if MODE == "vuln" and path in ("/.FBCIndex", "/cgi-bin/.FBCIndex"):
            self._send(200, INDEX, "application/octet-stream")
        elif MODE == "catchall":
            self._send(200, "<html><body>Bud2 catalogue</body></html>", "text/html")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
