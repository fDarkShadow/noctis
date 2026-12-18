#!/usr/bin/env python3
# Mock for PhreeBooks soap/application_top.php db-parameter local file inclusion.
#
# PBX_MODE
#   vuln    : the traversal in db (NUL byte cuts the suffix, PHP < 5.3.4) prints the file; an absent file prints nothing.
#   patched : db is validated, every value gets the normal empty reply.
#   echo    : a tarpit that prints /etc/passwd for any db value ending in etc/passwd (honeypot keyed on the file
#             name) — the feed's absent-directory control must keep it from being reported.
# PBX_DIR : folder of the application, default "/phreebooks".
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("PBX_MODE", "patched")
DIR = os.environ.get("PBX_DIR", "/phreebooks")
SCRIPT = DIR + "/soap/application_top.php"
BASE = "/var/www/html" + DIR + "/soap"
FILES = {
    "/etc/passwd": (
        "root:x:0:0:root:/root:/bin/bash\n"
        "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
        "www-data:x:33:33:www-data:/var/www:/bin/sh\n"
    ),
}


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
        parts = urlsplit(self.path)
        if parts.path != SCRIPT:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        db = ""
        for kv in parts.query.split("&"):
            if kv.startswith("db="):
                db = unquote(kv[3:])
        if MODE == "echo":
            self._send(200, FILES["/etc/passwd"] if db.split("\0")[0].endswith("etc/passwd") else "")
            return
        if MODE != "vuln":
            self._send(200, "<html><body>PhreeBooks SOAP</body></html>")
            return
        path = db.split("\0")[0]
        full = posixpath.normpath("/" + (BASE + "/" + path).lstrip("/"))
        self._send(200, FILES.get(full, ""))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
