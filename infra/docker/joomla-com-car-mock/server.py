#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

# JCAR_MODE: vuln, patched, echo (always prints the SQL error)
MODE = os.environ.get("JCAR_MODE", "patched")
DIR = os.environ.get("JCAR_DIR", "").rstrip("/")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        q = parse_qs(u.query, keep_blank_values=True)
        if u.path != DIR + "/index.php":
            return self._send(404, "Not found")
        if (q.get("option") or [""])[0] != "com_car":
            return self._send(200, "<html>Joomla!</html>")
        v = (q.get("markid") or [""])[0]
        if MODE == "echo" or (MODE == "vuln" and "'" in v):
            return self._send(200, "<html>You have an error in your SQL syntax; check the manual</html>")
        self._send(200, "<html>cars</html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
