#!/usr/bin/env python3
# Mock for CVE-2001-1510 — Allaire/Macromedia JRun 3.0/3.1 on IIS: GET <dir>/%3f.jsp
# returns the directory listing (MPSB01-13).
#
# JRUN1510_MODE
#   vuln    : <dir>/%3f.jsp (dir = "", /images, /html) answers a 200 "Index of /" listing.
#   patched : %3f.jsp answers 404.
#   blanket : every request answers a listing — the feed's control request must keep
#             it from being reported.
#   errpage : %3f.jsp answers a 404 page that quotes "Index of /" — status check must reject.
# JRUN1510_DIR
#   root (default) : the listing is served for /%3f.jsp.
#   images         : only /images/%3f.jsp (the feed's second directory).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("JRUN1510_MODE", "patched")
LDIR = os.environ.get("JRUN1510_DIR", "root")

LISTING = "<html><head><title>Index of /</title></head><body><h1>Index of /</h1><pre>web.config\ndefault.htm\n</pre></body></html>"


class Handler(BaseHTTPRequestHandler):
    server_version = "JRun Web Server"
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
        path = self.path.split("?")[0]
        if MODE == "blanket":
            return self._send(200, LISTING)
        if path.endswith("/%3f.jsp"):
            d = path[: -len("/%3f.jsp")]
            if MODE == "vuln" and d in ("", "/images", "/html") and (LDIR == "root" or d == "/images"):
                return self._send(200, LISTING)
            if MODE == "errpage":
                return self._send(404, "<html><body>404: no Index of /%3f.jsp</body></html>")
        self._send(404, "<html><body><h1>404 File Not Found</h1></body></html>")

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
