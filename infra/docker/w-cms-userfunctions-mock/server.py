#!/usr/bin/env python3
"""w-CMS mock — userFunctions.php?udef=activity&type=<file>&content=<data> writes /public/<file>.

WCMS_MODE:
  vuln     the file is written (in memory) and served from /public/<file>
  patched  userFunctions.php answers 403
  always   serves the last written content for ANY /public/ path (must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("WCMS_MODE", "patched")
FILES = {}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        q = parse_qs(u.query)
        base = "/cms"
        if u.path == base + "/index.php":
            return self._send(200, "<html><body>Welcome. Powered by <a href='#'>w-CMS</a></body></html>")
        if u.path == base + "/userFunctions.php":
            if MODE == "patched":
                return self._send(403, "Forbidden")
            f = q.get("type", [""])[0]
            c = q.get("content", [""])[0]
            if MODE in ("vuln", "always") and f:
                FILES[f] = c
                FILES["*last"] = c
            return self._send(200, "ok")
        if u.path.startswith(base + "/public/"):
            f = u.path[len(base + "/public/"):]
            if MODE == "always" and "*last" in FILES:
                return self._send(200, FILES["*last"], "text/plain")
            if f in FILES:
                return self._send(200, FILES[f], "text/plain")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
