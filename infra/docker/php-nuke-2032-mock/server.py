#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("PHP_NUKE_2032_MODE", "patched") == "vuln"

PAGE = "<html><head><title>PHP-Nuke</title></head><body>Welcome to my site</body></html>"
DEBUG = ("<html><body>Welcome to my site<br>SQL query: SELECT sitename, nukeurl FROM nuke_config<br>"
         "SQL query: SELECT title FROM nuke_stories ORDER BY sid DESC</body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if path == "/":
            if VULN_MODE and "sql_debug=1" in query.split("&"):
                return self._send(200, DEBUG)
            return self._send(200, PAGE)
        self._send(404, "Not found")

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
