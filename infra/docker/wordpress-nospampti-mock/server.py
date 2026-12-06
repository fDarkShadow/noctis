#!/usr/bin/env python3
"""WordPress NOSpam PTI 2.1 wp-comments-post.php comment_post_ID SQL injection mock (CVE-2013-5917).

NOSPAMPTI_MODE
  vuln     : comment_post_ID is placed unquoted into a SQL query -> "1 AND SLEEP(n)" delays the reply n s
  patched  : comment_post_ID is cast to an integer, never delays
  tarpit   : not the plugin's bug - every request carrying SLEEP(n>0) is delayed 8 s (must stay clean)
NOSPAMPTI_DIR : install prefix (default "" = web root)
Like the real plugin file, validation of the comment happens after the lookup, so a request
without comment/author text still reaches the query and is then refused with HTTP 200 + error page.
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("NOSPAMPTI_MODE", "patched")
BASE = os.environ.get("NOSPAMPTI_DIR", "")


class Server(ThreadingMixIn, HTTPServer):
    daemon_threads = True


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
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
        if self.path == BASE + "/wp-comments-post.php":
            self._send(405, "Method not allowed")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(n).decode(errors="replace"))
        if self.path != BASE + "/wp-comments-post.php":
            return self._send(404, "Not found")
        pid = (form.get("comment_post_ID") or [""])[0]
        m = re.search(r"(?i)\bAND\s+SLEEP\(\s*(\d+)\s*\)", pid)
        delay = int(m.group(1)) if m else 0
        if delay and MODE == "vuln":
            time.sleep(min(delay, 20))
        elif delay and MODE == "tarpit":
            time.sleep(8)
        self._send(200, "<html><body><p>Error: please type a comment.</p></body></html>")


if __name__ == "__main__":
    serve(Handler, Server)
