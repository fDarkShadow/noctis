#!/usr/bin/env python3
"""Moxa MXview web server mock — /certs/mxview.key (CVE-2017-7455 / 7456 / CVE-2018-7506).

MXVIEW_MODE:
  vuln      — MXview 2.8: the TLS private key is served at /certs/mxview.key
  patched   — MXview 2.9: /certs/mxview.key is 404
  catchall  — answers 200 with the same key block for EVERY path (honeypot); a
              random sibling file returns it too -> must stay clean
  public    — 200 with a certificate (BEGIN CERTIFICATE), no private key -> clean
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("MXVIEW_MODE", "patched")

KEY = (
    "-----BEGIN PRIVATE KEY-----\n"
    "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7NoctisMockKeyData\n"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n"
    "-----END PRIVATE KEY-----\n"
)
CERT = (
    "-----BEGIN CERTIFICATE-----\n"
    "MIIDazCCAlOgAwIBAgIUNoctisMockCertificateDataAAAAAAAAAAAAAAAAAAAAAAAA\n"
    "-----END CERTIFICATE-----\n"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "catchall":
            self._send(200, KEY)
        elif MODE == "vuln" and self.path == "/certs/mxview.key":
            self._send(200, KEY)
        elif MODE == "public" and self.path == "/certs/mxview.key":
            self._send(200, CERT)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
