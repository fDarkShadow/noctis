#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VERSION = os.environ.get("TANGOCMS_VERSION", "2.2.3")
DIR = os.environ.get("TANGOCMS_DIR", "/tangocms")
# TANGOCMS_FORMAT: "old" (2.2.x "* Version, X") or "new" ("This package is version X")
FORMAT = os.environ.get("TANGOCMS_FORMAT", "old")

OLD = "TangoCMS README\n===============\n\n* Version, %s\n* Release date, 2009-03-02\n"
NEW = ("------------------------\nTangoCMS README (General Information)\n"
       "------------------------\n\nTangoCMS is an Open Source PHP CMS.\n\n"
       "This package is version %s\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.split("?")[0] == DIR + "/README":
            self._send(200, (NEW if FORMAT == "new" else OLD) % VERSION)
        else:
            self._send(404, "Not found")

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
