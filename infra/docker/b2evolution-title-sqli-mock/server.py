#!/usr/bin/env python3
"""b2evolution index.php title SQL injection mock.

B2EVO_MODE:
  vuln     /b2evolution/index.php prints the failing SQL statement when title holds a quote
  patched  title is escaped, the page renders normally
  echo     honeypot: every request prints the statement
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("B2EVO_MODE", "patched")
ERR = "<b>MySQL error</b>: SELECT DISTINCT ID, post_author, post_issue_date FROM evo_posts WHERE post_title = '%s'"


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

    def do_GET(self):
        u = urlsplit(self.path)
        title = parse_qs(u.query).get("title", [""])[0]
        if MODE == "echo":
            return self._send(200, ERR % title)
        if u.path != "/b2evolution/index.php":
            return self._send(404, "Not found")
        if MODE == "vuln" and "'" in title:
            return self._send(200, ERR % title)
        self._send(200, "<html><body>Blog</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
