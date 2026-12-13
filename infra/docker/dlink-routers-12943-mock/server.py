#!/usr/bin/env python3
"""D-Link DIR-600 mock — model/__show_info.php absolute path traversal (CVE-2017-12943).

DLINK12943_MODE=vuln     REQUIRE_FILE is included as given: any readable file is
                         printed inside <center>…</center>.
DLINK12943_MODE=blanket  answers a passwd-looking page for ANY REQUIRE_FILE
                         (tarpit / honeypot) — the feed's control must reject it.
DLINK12943_MODE=patched  the page ignores REQUIRE_FILE.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("DLINK12943_MODE", "patched")

FILES = {
    "/etc/passwd": "root:x:0:0:root:/root:/bin/sh\nadmin:x:0:0:admin:/:/bin/sh\nnobody:x:99:99:nobody:/:/bin/false\n",
    "/var/etc/httpasswd": "Admin:mock-not-a-real-secret\n",
}
LOGIN_PAGE = "<html><head><title>D-LINK CORPORATION, INC | WIRELESS ROUTER | HOME</title></head><body>DIR-600</body></html>"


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
        u = urlsplit(self.path)
        if u.path == "/model/__show_info.php":
            req = parse_qs(u.query).get("REQUIRE_FILE", [""])[0]
            content = None
            if MODE == "vuln":
                content = FILES.get(req)
            elif MODE == "blanket":
                content = FILES["/etc/passwd"]
            if content is not None:
                self._send(200, "<html><body><center>\n%s</center></body></html>" % content)
            else:
                self._send(200, "<html><body><center>\n</center></body></html>")
        elif u.path in ("/", "/index.php"):
            self._send(200, LOGIN_PAGE)
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
