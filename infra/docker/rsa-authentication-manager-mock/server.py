#!/usr/bin/env python3
"""RSA Authentication Manager CT-KIP (CVE-2026-103052): vuln (SOAP fault calls back), patched (fault refused)."""
import os
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("RSAAM_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html; charset=UTF-8", headers=()):
        body = body.encode()
        self.send_response(code)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if self.path != "/ctkip/services/CtkipService":
            self._send(404, "Not found")
            return
        m = re.search(r"<data[^>]*>(http://[^<]+)</data>", body)
        if MODE == "vuln" and "javax.swing.JEditorPane" in body and m:
            try:
                urllib.request.urlopen(m.group(1), timeout=5).read()
            except OSError:
                pass
        self._send(500, "<soapenv:Envelope><soapenv:Body><soapenv:Fault/></soapenv:Body></soapenv:Envelope>", "text/xml")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
