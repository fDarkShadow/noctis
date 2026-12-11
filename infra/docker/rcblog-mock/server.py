#!/usr/bin/env python3
"""RCBlog post traversal mock — CVE-2006-0370 / CVE-2006-0371.

RCBLOG_MODE:
  vuln      /blog/index.php?post=<path> reads the file, ../ allowed
  patched   post confined to the posts dir (default): "<post> not found."
  RCBLOG_DIR  install dir (default /blog; "" serves the web root)
  catchall  every post value prints a password-line div (honeypot)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("RCBLOG_MODE", "patched")
BASE = os.environ.get("RCBLOG_DIR", "/blog")  # install dir; "" = web root
FOOT = '<div class="foot">powered by <a href="http://www.fluffington.com/">RCBlog</a> 1.03</div>'
HASH = "5f4dcc3b5aa765d61d8327deb882cf99\t098f6bcd4621d373cade4e832627b4f6"


def page(inner):
    return "<html><body>" + inner + FOOT + "</body></html>"


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache/2.0.55"
    sys_version = ""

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
        if u.path not in (BASE + "/index.php", BASE + "/"):
            return self._send(404, "<h1>Not Found</h1>")
        q = parse_qs(u.query).get("post", [None])[0]
        if q is None:
            return self._send(200, page("<div class=\"title\">Welcome</div>"))
        if MODE == "catchall":
            return self._send(200, page('<div class="title">%s</div>' % HASH))
        if MODE == "vuln" and q == "../config/password":
            return self._send(200, page('<div class="title">%s</div>' % HASH))
        return self._send(200, page('<div class="title">%s not found.</div>' % q))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
