#!/usr/bin/env python3
"""Mock for CGI:IRC < 0.5.10 irc.cgi R XSS (CVE-2011-0050).

Modes (CGIIRC_MODE):
  vuln     R written back raw.
  echo     reflector: raw on irc.cgi AND every other path also echoes the query (TN: witness).
  patched  R HTML-encoded.
CGIIRC_DIR (default /cgiirc): script directory ("" = web root).
"""
import html
import os
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("CGIIRC_MODE", "patched")
BASE = os.environ.get("CGIIRC_DIR", "/cgiirc").rstrip("/")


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
        u = urllib.parse.urlsplit(self.path)
        q = urllib.parse.parse_qs(u.query, keep_blank_values=True)
        if u.path == BASE + "/irc.cgi":
            if "R" in q:
                r = q["R"][0]
                shown = r if MODE in ("vuln", "echo") else html.escape(r)
                self._send(200, f"<html><body><p>Window list {shown}</p></body></html>")
            else:
                self._send(200, "<html><head><title>CGI:IRC Login</title></head>"
                           "<body><h1>CGI:IRC Login</h1></body></html>")
        elif MODE == "echo":
            self._send(200, "<html><body>" + urllib.parse.unquote(u.query) + "</body></html>")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
