#!/usr/bin/env python3
"""ZeroCMS views/zero_view_article.php article_id UNION SQL injection mock (no CVE).

ZCU_MODE
  vuln     article_id=-1 UNION SELECT 0x<hex>,... prints the decoded value in the article page
  patched  article_id is cast to an integer, nothing is printed
  echo     the raw query string is reflected into the page (the token only appears hex-encoded, so no finding)
"""
import os
import re
from urllib.parse import urlsplit, parse_qs, unquote_plus
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("ZCU_MODE", "patched")
INDEX = "<html><body><h1>>zeroCMS<</h1><a href='login.php'>Login</a></body></html>"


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
        if u.path == "/index.php":
            return self._send(200, INDEX)
        if u.path == "/views/zero_view_article.php":
            raw = (parse_qs(u.query, keep_blank_values=True).get("article_id") or [""])[0]
            page = "<html><body><h1>>zeroCMS<</h1>Login<div class='article'>%s</div></body></html>"
            if MODE == "echo":
                return self._send(200, page % unquote_plus(u.query))
            m = re.search(r"union select 0x([0-9a-f]+),", raw, re.I)
            if MODE == "vuln" and m:
                return self._send(200, page % bytes.fromhex(m.group(1)).decode("latin-1"))
            return self._send(200, page % "article")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
