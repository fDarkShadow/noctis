#!/usr/bin/env python3
# Mock for CVE-2013-3304 — Dell EqualLogic Group Manager directory traversal.
#
# EQL_MODE
#   vuln    : "//" + ../ sequences in the request line reach the filesystem.
#   patched : traversal answers 404, no file read.
#   blanket : every path other than "/" answers the master.passwd content.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("EQL_MODE", "patched")
ROOT = "/usr/local/www/htdocs"  # 4 levels deep: eight ../ reach /

MASTER_PASSWD = (
    "root:$1$abcdefgh$notarealhashnotarealh/:0:0::0:0:Charlie &:/root:/bin/sh\n"
    "daemon:*:1:1::0:0:Owner of many system processes:/root:/usr/sbin/nologin\n"
    "nobody:*:65534:65534::0:0:Unprivileged user:/nonexistent:/usr/sbin/nologin\n"
)
FILES = {"/etc/master.passwd": MASTER_PASSWD}
TITLE = "<html><head><title>Dell EqualLogic Group Manager</title></head><body>Login</body></html>"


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
        # route on the raw request line: http.server collapses a leading "//"
        raw = self.requestline.split(" ")[1]
        path = raw.split("?")[0]
        if path == "/":
            self._send(200, TITLE)
        elif MODE == "blanket":
            self._send(200, MASTER_PASSWD, "text/plain")
        elif MODE == "vuln" and path.startswith("//"):
            f = FILES.get(posixpath.normpath(ROOT + "/" + path[2:]))
            if f is None:
                self._send(404, "Not Found")
            else:
                self._send(200, f, "text/plain")
        else:
            self._send(404, "Not Found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
