#!/usr/bin/env python3
"""ClearBudget mock — db/budget.sqlite downloadable.

CB_MODE: vuln (db/budget.sqlite is served), patched (db/ is forbidden), catchall (any db/*.sqlite is served),
         nobanner (the database is served but index.php is not ClearBudget)
CB_DIR (default "") is the directory the application is served under.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("CB_MODE", "patched")
DIR = os.environ.get("CB_DIR", "").rstrip("/")
DB = b"SQLite format 3\x00\x10\x00\x01\x01\x00@  \x00\x00\x00\x01"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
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
        if u.path == DIR + "/index.php":
            title = "Other" if MODE == "nobanner" else "ClearBudget"
            return self._send(200, "<html><head><title>%s</title></head><body></body></html>" % title)
        if u.path.startswith(DIR + "/db/") and u.path.endswith(".sqlite"):
            if MODE == "catchall" or (MODE in ("vuln", "nobanner") and u.path == DIR + "/db/budget.sqlite"):
                return self._send(200, DB, "application/octet-stream")
            if MODE == "patched":
                return self._send(403, "Forbidden")
        self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
