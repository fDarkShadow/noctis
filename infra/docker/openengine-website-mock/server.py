#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

# OPENENGINE_MODE: vuln, patched, echo (always prints the warning)
MODE = os.environ.get("OPENENGINE_MODE", "patched")
DIR = os.environ.get("OPENENGINE_DIR", "").rstrip("/")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/xml")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        q = parse_qs(u.query, keep_blank_values=True)
        if u.path != DIR + "/cms/website.php":
            return self._send(404, "Not found")
        v = (q.get("id") or [""])[0]
        if MODE == "echo" or (MODE == "vuln" and "') AND" in v):
            return self._send(200, "<root>Warning: mysql_num_fields() expects parameter 1 to be resource</root>")
        self._send(200, "<root></root>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
