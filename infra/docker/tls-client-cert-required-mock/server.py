#!/usr/bin/env python3
"""Mock TLS service for the client-certificate-required feed.

Modes (TLSCC_MODE):
  vuln    — HTTPS:443 is a real TLS 1.2 server that requires a client certificate (CertificateRequest sent).
  patched — same server without client authentication.
HTTP:80 answers 200 in every mode.
"""
import os
import ssl
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import CERT_FILE, KEY_FILE

MODE = os.environ.get("TLSCC_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        body = b"ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def make_https():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(CERT_FILE, KEY_FILE)
    if MODE == "vuln":
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(CERT_FILE)
    srv = HTTPServer(("0.0.0.0", int(os.environ.get("TLSCC_HTTPS_PORT", "443"))), Handler)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True, do_handshake_on_connect=False)
    return srv


if __name__ == "__main__":
    https = make_https()
    threading.Thread(target=https.serve_forever, daemon=True).start()
    HTTPServer(("0.0.0.0", int(os.environ.get("TLSCC_HTTP_PORT", "80"))), Handler).serve_forever()
