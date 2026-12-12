#!/usr/bin/env python3
"""VMware vCenter / ESXi redirect header injection mock (CVE-2016-5331).

VMW_MODE:
  vuln     "GET /?<q>" answers a 303 whose Location copies the DECODED query (CR/LF included)
  patched  the query is copied still percent-encoded
  echo     honeypot: answers 303 with the decoded request line in the BODY only
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("VMW_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _raw(self, head, body=b""):
        self.wfile.write(head.encode("latin-1") + body)
        self.close_connection = True

    def do_GET(self):
        if MODE == "echo":
            body = unquote(self.path).encode("latin-1", "replace")
            self._raw("HTTP/1.0 303 See Other\r\nLocation: /ui/\r\nContent-Length: %d\r\n\r\n" % len(body), body)
        elif self.path.startswith("/?"):
            q = unquote(self.path[2:]) if MODE == "vuln" else self.path[2:]
            self._raw("HTTP/1.0 303 See Other\r\nLocation: /ui/?%s\r\nContent-Length: 0\r\n\r\n" % q)
        else:
            self._raw("HTTP/1.0 404 Not Found\r\nContent-Length: 0\r\n\r\n")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
