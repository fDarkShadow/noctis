#!/usr/bin/env python3
# Mock for the Weborf encoded-slash directory traversal.
#
# WEBORF_MODE
#   vuln    : decodes %2f in the / path, then resolves ../ against the
#             document root, so /..%2f..%2fetc%2fpasswd returns the file.
#   patched : rejects any / path containing ".." (404).
#   blanket : returns the passwd content for every request.
#   honeypot: returns the passwd content for any path ending in "passwd".
# WEBORF_SERVER overrides the Server header (default "Weborf (GNU/Linux)").
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("WEBORF_MODE", "patched")
SERVER = os.environ.get("WEBORF_SERVER", "Weborf (GNU/Linux)")
PUBLIC = "/var/www"
PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/bin/sh\n"
)
FILES = {"/etc/passwd": PASSWD}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def version_string(self):
        return SERVER

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        raw = self.path.split("?", 1)[0]
        content = None
        if MODE == "vuln":
            target = posixpath.normpath(posixpath.join(PUBLIC, unquote(raw.lstrip("/"))))
            content = FILES.get(target)
        elif MODE == "blanket":
            content = PASSWD
        elif MODE == "honeypot" and unquote(raw).endswith("passwd"):
            content = PASSWD
        if content is None:
            self._send(404, "<html><body><h1>Not found</h1></body></html>")
        else:
            self._send(200, content, "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
