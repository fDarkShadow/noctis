#!/usr/bin/env python3
"""Mock of GNUCommerce behind WordPress (CVE-2025-30985).

GNUCOMMERCE_MODE: vuln, version (affected readme, gc-api ignored), patched (a later release that no
longer deserializes), catchall (another site answering every gc-api with the same script)."""
import os
import base64
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("GNUCOMMERCE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/wp-content/plugins/gnucommerce/readme.txt" and MODE != "catchall":
            version = "1.5.5" if MODE == "patched" else "1.5.4"
            return self._send(200, "\ufeff=== GNUCommerce ===\nStable tag: %s\n" % version, "text/plain")
        value = parse_qs(url.query).get("gc-api", [""])[0]
        close = ('<script language="javascript" type="text/javascript" '
                 'src="https://stdpay.inicis.com/stdjs/INIStdPay_close.js" charset="UTF-8"></script>')
        if url.path == "/" and value:
            if MODE == "catchall":
                return self._send(200, close)
            try:
                data = base64.b64decode(value, validate=True)
            except ValueError:
                data = b""
            if MODE == "vuln" and data.startswith(b'a:2:{s:9:"inicispay";s:6:"return";') \
                    and b's:10:"inicispay ";s:5:"close";' in data:
                return self._send(200, close)
            return self._send(200, "<html><body>home</body></html>")
        self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
