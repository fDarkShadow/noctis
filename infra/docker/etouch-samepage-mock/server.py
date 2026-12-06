#!/usr/bin/env python3
"""eTouch SamePage mock — CVE-2015-2070 (/cm/blogrss/feed catId blind SQLi).

  GET /cm/newui/wiki/index.jsp   start page (">SamePage", ">Dashboard<")
  GET /cm/blogrss/feed?...&catId=<x>   catId concatenated into the SQL text

ETOUCH_MODE:
  vuln     a MySQL SLEEP(n) in catId delays the reply n seconds, once per
           statement the value lands in (ETOUCH_STMTS, default 1)
  patched  catId is bound as a number — nothing waits
  tarpit   not vulnerable, but every request mentioning SLEEP is held a
           constant 8 s (WAF / IPS tarpit) — must stay clean
  noapp    a non-SamePage server answering the same paths with a plain 404
ETOUCH_BASE: path prefix of the application ("" or "/samepage").
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
from urllib.parse import unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("ETOUCH_MODE", "patched")
BASE = os.environ.get("ETOUCH_BASE", "")
STMTS = int(os.environ.get("ETOUCH_STMTS", "1"))
SLEEP = re.compile(r"SLEEP\s*\(\s*(\d+)\s*\)", re.I)
INDEX = "<html><head><title>SamePage</title></head><body><a>Dashboard</a><div>SamePage</div></body></html>"


class Server(ThreadingMixIn, HTTPServer):
    daemon_threads = True


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html;charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if MODE == "noapp" or not u.path.startswith(BASE + "/") and u.path != BASE:
            return self._send(404, "Not Found")
        path = u.path[len(BASE):]
        if path == "/cm/newui/wiki/index.jsp":
            return self._send(200, INDEX)
        if path == "/cm/blogrss/feed":
            q = unquote(u.query)
            m = SLEEP.search(q)
            if MODE == "tarpit" and m:
                time.sleep(8)
            elif MODE == "vuln" and m and re.search(r"catId=[^&]*\)", q):
                time.sleep(min(int(m.group(1)), 15) * STMTS)
            return self._send(200, "<rss version=\"2.0\"><channel><title>Blog</title></channel></rss>", "application/rss+xml")
        return self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, Server)
