#!/usr/bin/env python3
"""Splunk Web Referer header reflected XSS mock (CVE-2014-5198).

SPLUNK_MODE:
  vuln     the /app/ error page prints the Referer header raw in its home-page link
  patched  only http(s) Referer values are echoed (a javascript: value is dropped)
  echo     honeypot without the Splunk page: every path prints the Referer header raw
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("SPLUNK_MODE", "patched")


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
        ref = self.headers.get("Referer", "")
        if MODE == "echo":
            self._send(200, '<html><body><a href="%s">%s</a></body></html>' % (ref, ref))
        elif self.path == "/app/":
            if MODE != "vuln" and not ref.startswith(("http://", "https://")):
                ref = ""  # the fixed page only echoes web URLs
            elif MODE != "vuln":
                ref = html.escape(ref)
            link = '<a href="%s">%s</a>' % (ref, ref) if ref else ""
            self._send(404, "<html><head><title>404 Not Found</title></head><body><h1>404 Not Found</h1>"
                            "<p>The requested app does not exist. %s</p>"
                            '<a href="/">Return to Splunk home page</a></body></html>' % link)
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
