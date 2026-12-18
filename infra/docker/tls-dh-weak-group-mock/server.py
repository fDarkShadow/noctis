#!/usr/bin/env python3
"""Mock TLS service for the weak Diffie-Hellman group feed.

Modes (TLSDH_MODE):
  vuln    — HTTPS:443 is a real TLS server that offers DHE suites with a 1024-bit group.
  patched — same server with a 2048-bit group.
  nodhe   — real TLS server without DHE suites: a DHE-only hello is refused.
HTTP:80 answers 200 in every mode.
"""
import os
import ssl
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import CERT_FILE, KEY_FILE

MODE = os.environ.get("TLSDH_MODE", "patched")
DH_DIR = os.environ.get("TLSDH_DIR", "/app")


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
    if MODE == "nodhe":
        ctx.set_ciphers("ECDHE-RSA-AES128-GCM-SHA256:@SECLEVEL=0")
    else:
        dh = "dh-weak.pem" if MODE == "vuln" else "dh-strong.pem"
        ctx.set_ciphers("DHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-GCM-SHA384:DHE-RSA-AES128-SHA:@SECLEVEL=0")
        ctx.load_dh_params(os.path.join(DH_DIR, dh))
    srv = HTTPServer(("0.0.0.0", int(os.environ.get("TLSDH_HTTPS_PORT", "443"))), Handler)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True, do_handshake_on_connect=False)
    return srv




if __name__ == "__main__":
    https = make_https()
    threading.Thread(target=https.serve_forever, daemon=True).start()
    HTTPServer(("0.0.0.0", int(os.environ.get("TLSDH_HTTP_PORT", "80"))), Handler).serve_forever()
