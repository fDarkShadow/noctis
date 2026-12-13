#!/usr/bin/env python3
"""vBulletin faq.php search mock. VB_MODE: vuln (search word "database" returns the settings entry, under /forum),
patched (search returns an empty result), echo (every search returns the settings entry -> control suppresses)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qsl
from mocklib import serve

MODE = os.environ.get("VB_MODE", "patched")
HEAD = "<html><head><title>vBulletin FAQ</title></head><body><h1>Frequently Asked Questions</h1>"
SETTINGS = ("<p>Database</p><ul><li>Name: forumdb</li><li>Host: localhost</li><li>Port: 3306</li>"
            "<li>Username: forumuser</li><li>Password: example-placeholder</li></ul>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body=b""):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path != "/forum/faq.php":
            return self._send(404, "Not found")
        q = dict(parse_qsl(u.query, keep_blank_values=True))
        if q.get("do") != "search":
            return self._send(200, HEAD + "</body></html>")
        word = q.get("q", "")
        if MODE == "echo" or (MODE == "vuln" and word == "database"):
            return self._send(200, HEAD + SETTINGS + "</body></html>")
        self._send(200, HEAD + "<p>No matches found.</p></body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
