#!/usr/bin/env python3
# Mock for the Clipperz Password Manager setup rpc.php objectname PHP code injection. The mock never runs code:
# it recognises the shape print(chr(78)....(A-B)) and prints the computed value, as a vulnerable PHP would.
#
# CLZ_MODE
#   vuln     : the injected print() is evaluated.
#   patched  : rpc.php rejects objectname with an error page.
#   echo     : every path prints the whole request line (reflects the payload, never computes it).
#   other    : not Clipperz (no marker), otherwise vuln behaviour.
# CLZ_DIR  install folder, default "/clipperz" ("" = web root); other paths answer 404 (echo answers everywhere).
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("CLZ_MODE", "patched")
DIR = os.environ.get("CLZ_DIR", "/clipperz")
SHAPE = re.compile(r"Xmenu\(\);print\(chr\(78\)\.chr\(79\)\.chr\(67\)\.chr\(84\)\.chr\(73\)\.chr\(83\)\.\((\d+)-(\d+)\)\);die")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "echo":
            self._send(200, "<html><body>>Clipperz %s</body></html>" % unquote(self.path))
            return
        parts = urlsplit(self.path)
        if parts.path == DIR + "/beta/index.html":
            self._send(200, "<html><body>%s</body></html>" % ("" if MODE == "other" else "<title>>Clipperz</title>"))
            return
        if parts.path == DIR + "/backend/php/src/setup/rpc.php":
            if MODE == "patched":
                self._send(403, "<html><body>Forbidden</body></html>")
                return
            m = SHAPE.search(unquote(parts.query))
            if m:
                self._send(200, "NOCTIS%d" % (int(m.group(1)) - int(m.group(2))), "text/plain")
            else:
                self._send(200, "<html><body>Fatal error</body></html>")
            return
        self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
