#!/usr/bin/env python3
"""WordPress WPtouch plugin adsense-new.php wptouch_settings XSS mock (CVE-2010-4779).

WPTOUCH4779_MODE:
  vuln     <dir>/wp-content/plugins/wptouch/include/adsense-new.php prints wptouch_settings[adsense-id] unencoded inside a script
  patched  the value is HTML-encoded
  echo     honeypot: every path prints every query value unencoded (the witness must suppress it)
WPTOUCH4779_DIR: WordPress folder, default ""; other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("WPTOUCH4779_MODE", "patched")
DIR = os.environ.get("WPTOUCH4779_DIR", "")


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
        if parts.path != DIR + "/wp-content/plugins/wptouch/include/adsense-new.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        val = params.get("wptouch_settings[adsense-id]", "")
        if MODE != "vuln":
            val = html.escape(val)
        self._send(200, '<html><head><script>var adsense_id = \'%s\'; var x = {};</script></head><body></body></html>' % val)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
