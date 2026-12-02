#!/usr/bin/env python3
"""Mock ARRIS gateway web server (muhttpd) — CVE-2022-31793.

Emulates muhttpd's URI handling: the decoded URI is turned into a filename and
the server opens &filename[1], i.e. it skips the first character on the
assumption that it is '/'.

Vuln mode (muhttpd < 1.1.7): a URI that does not start with '/' is accepted,
so `a/etc/passwd` -> `/etc/passwd` (absolute) and the fake filesystem file is
served. A normal `/etc/passwd` URI maps to `etc/passwd` under the web root and
is 404, as on the real device.
Mode vuln_nopasswd: same, but /etc/passwd is absent (exercises the feed's
/etc/group fallback).
Patched mode (muhttpd 1.1.7): any URI not starting with '/' gets
501 Not Implemented.

The fake /etc/passwd carries a crypt hash on purpose, so tests can check that
the feed never copies password fields into the finding.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("ARRIS_MODE", "patched")
VULN_MODE = MODE in ("vuln", "vuln_nopasswd")

FS = {
    "/etc/passwd": (
        "root:$1$NOCTISfk$Q0mUXQ3n6cJ0b1uS8bPq/.:0:0:root:/:/bin/sh\n"
        "nobody:x:99:99:nobody:/:/bin/false\n"
    ),
    "/etc/group": "root:x:0:\nnobody:x:99:\n",
}
if MODE == "vuln_nopasswd":
    # build without a readable /etc/passwd: only the /etc/group fallback hits
    del FS["/etc/passwd"]
WEBROOT = {
    "/": "<html><head><title>Gateway</title></head><body>ARRIS NVG589</body></html>",
    "/index.html": "<html><head><title>Gateway</title></head><body>ARRIS NVG589</body></html>",
}


class Handler(BaseHTTPRequestHandler):
    server_version = "muhttpd/1.1.5"
    sys_version = ""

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
        uri = self.path.split("?", 1)[0]
        if not uri.startswith("/"):
            if not VULN_MODE:
                self._send(501, "<html><body><h1>501 Not Implemented</h1></body></html>")
                return
            # muhttpd < 1.1.7: drop the first character -> absolute path
            target = uri[1:]
            if target in FS:
                self._send(200, FS[target], ct="text/plain")
            else:
                self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        if uri in WEBROOT:
            self._send(200, WEBROOT[uri])
        else:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
