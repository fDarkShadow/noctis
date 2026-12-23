#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("CALIBRE_MODE", "patched")

class Handler(BaseHTTPRequestHandler):
    server_version = "calibre 7.6.0"
    sys_version = ""
    def log_message(self, *args): pass

    def _send(self, code, body, ct="application/json"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def version_string(self):
        if MODE == "other":
            return "nginx"
        return "calibre 9.12.0" if MODE == "patched" else "calibre 7.6.0"

    def _text(self, code, body):
        self._send(code, body, "text/plain; charset=UTF-8")

    def do_GET(self):
        if self.path == "/ajax/library-info":
            self._send(200, '{"library_map": {"lib": "lib"}, "default_library": "lib"}')
        else:
            self._text(404, "Not Found")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        denied = "Anonymous users are not allowed to make changes"
        # localwrite / localwrite-patched: anonymous writes allowed by configuration
        if self.path == "/cdb/set-fields/2147483000/lib":
            if MODE == "localwrite":
                self._text(400, "Data must be of the form {'changes': {...}, 'loaded_book_ids': [...]}")
            else:
                self._text(403, denied)
        elif self.path == "/book-update-annotations/lib/2147483000/EPUB":
            if MODE in ("patched", "backport"):
                self._text(403, denied)
            else:
                self._text(404, "No book with id: 2147483000 in library: lib")
        else:
            self._text(404, "Not Found")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
