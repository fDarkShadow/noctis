#!/usr/bin/env python3
# Mock for CVE-1999-0678 — /doc/ mapped to the system documentation directory and indexed.
#
# DOC_MODE
#   vuln     : /doc/ -> auto-generated "Index of /doc" listing.
#   patched  : /doc/ -> 404.
#   catchall : every directory path, the random control included -> "Index of" listing (clean).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("DOC_MODE", "patched")


def listing(path):
    p = path.rstrip("/")
    return (
        "<html><head><title>Index of %s</title></head><body>\n<h1>Index of %s</h1>\n"
        "<pre><a href=\"apache-1.3.9/\">apache-1.3.9/</a>\n<a href=\"openssl-0.9.5/\">openssl-0.9.5/</a>\n"
        "</pre></body></html>\n" % (p, p)
    ).encode()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if MODE == "catchall" and path.endswith("/"):
            self._send(200, listing(path))
        elif MODE == "vuln" and path == "/doc/":
            self._send(200, listing(path))
        else:
            self._send(404, b"<html><body><h1>Not Found</h1></body></html>")

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
