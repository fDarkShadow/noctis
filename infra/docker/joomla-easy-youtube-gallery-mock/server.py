#!/usr/bin/env python3
"""Joomla Easy Youtube Gallery (com_easy_youtube_gallery) mycategory SQL injection mock (no CVE).

EYG_MODE
  vuln      index.php?option=com_easy_youtube_gallery&view=videos prints a MySQL syntax error quoting a mycategory holding a quote
  patched   mycategory is escaped: the page prints no error
  catchall  every path prints the MySQL error quoting the whole query string (the feed's plain-value control must keep it clean)
"""
import os
from urllib.parse import urlsplit, parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("EYG_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _err(self, v):
        return "<html><body>You have an error in your SQL syntax; check the manual near '%s'' at line 1</body></html>" % v

    def do_GET(self):
        u = urlsplit(self.path)
        q = parse_qs(u.query, keep_blank_values=True)
        v = (q.get("mycategory") or [""])[0]
        if MODE == "catchall":
            return self._send(200, self._err(v))
        if u.path == "/index.php" and q.get("option") == ["com_easy_youtube_gallery"]:
            if MODE == "vuln" and "'" in v:
                return self._send(200, self._err(v))
            return self._send(200, "<html><body>Videos</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
