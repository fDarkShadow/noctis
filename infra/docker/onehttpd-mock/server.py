#!/usr/bin/env python3
# Mock for the OneHTTPD overlong-dot directory traversal.
#
# ONEHTTPD_MODE
#   vuln    : after its own root check, rewrites "%C2.." to ".." and resolves the
#             path; the system drive root answers with a directory listing.
#   patched : answers 404 to every request.
#   blanket : returns the system drive listing for every request.
#   honeypot: returns the listing for any path ENDING in "/" under the traversal prefix.
# ONEHTTPD_SERVER overrides the Server header (default "OneHTTPD/0.6").
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("ONEHTTPD_MODE", "patched")
SERVER = os.environ.get("ONEHTTPD_SERVER", "OneHTTPD/0.6")
DOCROOT = "/inetpub/wwwroot"

LISTING = (
    "<html><head><title>Index of /</title></head><body><h1>Index of /</h1><ul>"
    "<li><a href=\"AUTOEXEC.BAT\">AUTOEXEC.BAT</a></li>"
    "<li><a href=\"boot.ini\">boot.ini</a></li>"
    "<li><a href=\"WINDOWS/\">WINDOWS/</a></li></ul></body></html>"
)
SYSTEM_ROOT = "/"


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
            decoded = raw.replace("%C2..", "..")
            target = posixpath.normpath(posixpath.join(DOCROOT, decoded.lstrip("/")))
            if target == SYSTEM_ROOT:
                content = LISTING
        elif MODE in ("blanket", "honeypot") and (MODE == "blanket" or "%C2.." in raw):
            content = LISTING
        if content is None:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
        else:
            self._send(200, content)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
