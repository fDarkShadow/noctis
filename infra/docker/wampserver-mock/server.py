#!/usr/bin/env python3
"""Mock for WampServer <= 2.0i index.php (CVE-2010-0700).

The home page writes the lang parameter back without HTML-encoding it.

Modes (WAMP_MODE):
  vuln     lang written back raw.
  echo     look-alike behind a reflector: lang raw on index.php AND every
           other path also echoes the query (TN: witness).
  patched  lang HTML-encoded.
"""
import html
import os
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("WAMP_MODE", "patched")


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
        u = urllib.parse.urlsplit(self.path)
        q = urllib.parse.parse_qs(u.query, keep_blank_values=True)
        if u.path in ("/", "/index.php"):
            lang = q.get("lang", [""])[0]
            shown = lang if MODE in ("vuln", "echo") else html.escape(lang)
            self._send(200, "<html><head><title>WAMPSERVER Homepage</title></head>"
                       f"<body><h2>WAMPSERVER</h2><p>Language: {shown}</p>"
                       "<p>Server Configuration</p></body></html>\n")
        elif MODE == "echo":
            self._send(200, "<html><body>" + urllib.parse.unquote(u.query) + "</body></html>")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
