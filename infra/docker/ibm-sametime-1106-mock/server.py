#!/usr/bin/env python3
"""IBM Lotus Sametime stcenter.nsf authReasonCode reflected XSS mock (CVE-2011-1106).

SAMETIME_MODE:
  vuln     /stcenter.nsf prints the raw authReasonCode parameter inside the login page
  patched  the parameter is HTML-encoded
  echo     honeypot without any Sametime page: every path prints the raw query string
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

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
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % unquote(parts.query))
            return
        if parts.path.lower() != "/stcenter.nsf":
            self._send(404, "<html><body><h1>Error 404</h1>HTTP Web Server: Object Not Found</body></html>")
            return
        reason = parse_qs(parts.query, keep_blank_values=True).get("authReasonCode", [""])[0]
        if MODE != "vuln":
            reason = html.escape(reason)
        self._send(200, "<html><head><title>IBM Lotus Sametime Server</title></head><body>"
                        "<h1>IBM Lotus Sametime Connect</h1>"
                        "<form><input type='hidden' name='reason' value='%s'></form>"
                        "<p>Please log in</p></body></html>" % reason)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
