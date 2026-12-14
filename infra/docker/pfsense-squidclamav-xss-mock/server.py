#!/usr/bin/env python3
"""pfSense Squid squid_clwarn.php "virus" reflection mock.

CLW_MODE
  vuln     squid_clwarn.php writes virus unescaped; other paths 404
  patched  virus is escaped
  echo     every path writes virus unescaped (the absent-page control must catch it)
  nofooter squid_clwarn.php reflects unescaped but without the SquidClamav footer (not reported)
"""
import os, html
from urllib.parse import urlparse, parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("CLW_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def page(self, v, footer=True):
        foot = "<p>Powered by <a href=\"x\">SquidClamav</a></p>" if footer else ""
        return "<html><body><h1>Virus detected</h1><p>Virus name: " + v + "</p>" + foot + "</body></html>"

    def do_GET(self):
        u = urlparse(self.path)
        v = parse_qs(u.query).get("virus", [""])[0]
        if MODE == "echo":
            return self._send(200, self.page(v))
        if u.path == "/squid_clwarn.php":
            if MODE == "nofooter":
                return self._send(200, self.page(v, False))
            return self._send(200, self.page(v if MODE == "vuln" else html.escape(v)))
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
