#!/usr/bin/env python3
"""WordPress Alipay plugin inc.tenpay_notify.php XSS mock (CVE-2014-4514).

ALIPAY4514_MODE:
  vuln     <dir>/wp-content/plugins/alipay/includes/api_tenpay/inc.tenpay_notify.php prints the value of the total_fee key unencoded
  patched  the value is HTML-encoded
  echo     honeypot: every path prints every query value unencoded (the witness must suppress it)
ALIPAY4514_DIR: WordPress folder, default ""; other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

KEY = "$para_ret['total_fee"

MODE = os.environ.get("ALIPAY4514_MODE", "patched")
DIR = os.environ.get("ALIPAY4514_DIR", "")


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
        if parts.path != DIR + "/wp-content/plugins/alipay/includes/api_tenpay/inc.tenpay_notify.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        action = params.get(KEY, "")
        if MODE != "vuln":
            action = html.escape(action)
        self._send(200, "<html><body><div>page</div><p>tenpay notify</p>%s</body></html>" % action)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
