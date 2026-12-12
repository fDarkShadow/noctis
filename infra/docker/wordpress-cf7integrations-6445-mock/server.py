#!/usr/bin/env python3
"""WordPress Contact Form 7 Integrations toAdmin.php XSS mock (CVE-2014-6445).

CF76445_MODE:
  vuln     <dir>/wp-content/plugins/contact-form-7-integrations/includes/toAdmin.php prints uC unencoded inside an inline script
  patched  the values are HTML-encoded
  echo     honeypot: every path prints every query value unencoded (the witness must suppress it)
CF76445_DIR: WordPress folder, default ""; other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

KEY = "uC"

MODE = os.environ.get("CF76445_MODE", "patched")
DIR = os.environ.get("CF76445_DIR", "")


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
        if parts.path != DIR + "/wp-content/plugins/contact-form-7-integrations/includes/toAdmin.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        val = params.get(KEY, "")
        if MODE != "vuln":
            val = html.escape(val)
        self._send(200, "<html><body><p>Loading your ContactUs.com Admin Panel</p><script>var u = '%s';</script></body></html>" % val)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
