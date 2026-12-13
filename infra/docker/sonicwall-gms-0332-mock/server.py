#!/usr/bin/env python3
"""Dell SonicWALL GMS / Analyzer mainPage node_id XSS mock (CVE-2014-0332).

SGMS0332_MODE:
  vuln     /sgms/mainPage prints node_id unencoded inside a script block
  patched  node_id is HTML-encoded
  echo     honeypot: every path prints every query value unencoded, no GMS logon page
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("SGMS0332_MODE", "patched")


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
        parts = urlsplit(self.path)
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % " ".join(params.values()))
        elif parts.path == "/sgms/login":
            self._send(200, "<html><body><title>x</title><span>>Dell SonicWALL GMS Login<</span></body></html>")
        elif parts.path == "/sgms/mainPage":
            node = params.get("node_id", "")
            if MODE != "vuln":
                node = html.escape(node)
            self._send(200, '<html><body><script>var nodeId="%s";</script></body></html>' % node)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
