#!/usr/bin/env python3
"""Splunk Web /app Referer header reflected XSS mock (CVE-2014-8380).

SPLUNK8380_MODE:
  vuln     /app (with the anonymous session cookie) prints the Referer header raw in a 404 page
  patched  the Referer value is HTML-encoded and only http(s) URLs are echoed
  echo     honeypot without Splunk: every path prints the Referer header raw
The cookie is named session_id_<port of the Host header>, as Splunk Web does.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("SPLUNK8380_MODE", "patched")
SID = "0123456789abcdef0123456789abcdef"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _port(self):
        host = self.headers.get("Host", "")
        return host.rsplit(":", 1)[1] if ":" in host else "80"

    def do_GET(self):
        ref = self.headers.get("Referer", "")
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % ref)
        elif self.path == "/account/login":
            self._send(200, "<html><body>Splunk login</body></html>",
                       {"Set-Cookie": "session_id_%s=%s; Path=/; HttpOnly" % (self._port(), SID)})
        elif self.path == "/app":
            if "session_id_%s=%s" % (self._port(), SID) not in self.headers.get("Cookie", ""):
                self._send(303, "", {"Location": "/account/login"})
                return
            if MODE != "vuln":
                ref = html.escape(ref) if ref.startswith(("http://", "https://")) else ""
            self._send(404, "<html><body><h1>404 Not Found</h1><p>The requested URL was not found. "
                            '<a href="%s">Back</a></p><div>>404 Not Found<</div></body></html>' % ref)
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
