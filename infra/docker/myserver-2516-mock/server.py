#!/usr/bin/env python3
# Mock for CVE-2004-2516 — myServer 0.4.3 / 0.7 directory traversal.
#
# MYSERVER_MODE
#   vuln    : resolves "/./" runs and trailing ".." against the web root; a path that
#             climbs out of it returns the listing titled "Contents of folder ..".
#   patched : answers the same paths with the web-root listing (no parent title).
#   blanket : answers every request with the parent-folder listing.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("MYSERVER_MODE", "patched")


def listing(folder):
    return (
        "<html><head><title>MyServer</title></head><body>"
        "<h1>Contents of folder %s</h1><table><tr><td>file.txt</td></tr></table>"
        "</body></html>" % folder
    )


class Handler(BaseHTTPRequestHandler):
    server_version = "MyServer 0.7"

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
        if MODE == "blanket":
            self._send(200, listing(".."))
            return
        raw = self.path.split("?", 1)[0]
        # unnormalised resolution below the web root "/"; vuln keeps climbing
        resolved = posixpath.normpath("/www/" + raw.lstrip("/"))
        if MODE == "vuln" and not resolved.startswith("/www"):
            self._send(200, listing(".."))
        elif raw.strip("/.") == "" or raw == "/":
            self._send(200, listing("/"))
        elif MODE == "patched":
            self._send(200, listing("/"))
        else:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
