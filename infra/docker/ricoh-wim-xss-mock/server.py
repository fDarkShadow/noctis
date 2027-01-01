#!/usr/bin/env python3
"""RICOH Web Image Monitor root page mock (CVE-2025-41393).

RICOH_XSS_MODE
  vuln     profile is written back unescaped in a Web Image Monitor page
  patched  profile is HTML-escaped
  other    an unrelated page writes profile back unescaped (product gate)
  ignore   the page never writes profile back
"""
import os
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("RICOH_XSS_MODE", "patched")
PAGE = ('<html><head><title>Web Image Monitor</title><script>var profile="%s";</script></head>'
        '<frameset><frame src="/web/guest/en/websys/webArch/mainFrame.cgi"></frameset></html>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path != "/":
            return self._send(404, "Not found")
        value = parse_qs(url.query).get("profile", [""])[0]
        if MODE == "vuln":
            return self._send(200, PAGE % value)
        if MODE == "other":
            return self._send(200, "<html><body>" + value + "</body></html>")
        if MODE == "ignore":
            return self._send(200, PAGE % "")
        return self._send(200, PAGE % escape(value))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
