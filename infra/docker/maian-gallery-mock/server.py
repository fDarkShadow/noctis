#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

# MAIAN_MODE: vuln (empty search_type prints a MySQL error), patched (search_type is validated),
# alwayserror (every page prints the SQL error)
MODE = os.environ.get("MAIAN_MODE", "patched")
DIR = os.environ.get("MAIAN_DIR", "").rstrip("/")
ERR = "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version"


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
        path, _, q = self.path.partition("?")
        if path != DIR + "/index.php":
            return self._send(404, "Not found")
        form = parse_qs(q, keep_blank_values=True)
        page = "<html><body><h1>Maian Gallery</h1>"
        if MODE == "alwayserror" or (MODE == "vuln" and form.get("cmd") == ["search"] and form.get("search_type") == [""]):
            page += "<p>" + ERR + "</p>"
        self._send(200, page + "</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
