#!/usr/bin/env python3
"""SonicWALL SonicOS macIpSpoofView.html reflected XSS mock (CVE-2015-3447).

SONICOS_MODE:
  vuln     the page prints searchSpoofIpDet raw inside a value attribute (Server: SonicWALL)
  patched  the value is HTML-encoded
  echo     honeypot without the SonicWALL page: every path prints the decoded query string raw
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("SONICOS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    server_version = "SonicWALL"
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
        parts = urlsplit(self.path)
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % unquote(parts.query))
        elif parts.path == "/macIpSpoofView.html":
            v = parse_qs(parts.query).get("searchSpoofIpDet", [""])[0]
            if MODE != "vuln":
                v = html.escape(v)
            self._send(200, "<html><body><h1>MAC-IP Anti-Spoof</h1><h2>Spoof Detection</h2>"
                            '<input name="searchSpoofIpDet" value="%s"></body></html>' % v)
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
