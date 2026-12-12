#!/usr/bin/env python3
"""IBM Lotus Sametime stcenter.nsf authReasonCode XSS mock (CVE-2011-1106).

SAMETIME_MODE:
  vuln     /stcenter.nsf prints the authReasonCode parameter unencoded
  patched  authReasonCode is HTML-encoded
  echo     honeypot: every path prints every query value unencoded (no Sametime page)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("SAMETIME_MODE", "patched")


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
            return
        if parts.path.lower() != "/stcenter.nsf":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        reason = params.get("authReasonCode", "")
        if MODE != "vuln":
            reason = html.escape(reason)
        self._send(200, "<html><head><title>IBM Lotus Sametime Connect</title></head><body>"
                        "<form><input type=\"hidden\" name=\"reason\" value='%s'></form>"
                        "<p>Sametime Connect</p></body></html>" % reason)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
