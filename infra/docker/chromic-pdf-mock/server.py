#!/usr/bin/env python3
"""ChromicPDF.Plug on /makepdf: cookie handling of 1.17.0 with plug_crypto 2.1.0 (vuln) and of 1.18.0 (patched).

CHROMIC_MODE:    vuln | patched
CHROMIC_VARIANT: "" | errors (500 on every cookie) | other (an application without the plug)
"""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("CHROMIC_MODE", "patched") == "vuln"
VARIANT = os.environ.get("CHROMIC_VARIANT", "")
V1_PREFIX = bytes([131, 104, 2, 100, 0, 2]) + b"v1"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def status(self):
        if VARIANT == "other" or self.path != "/makepdf":
            return 404
        if VARIANT == "errors":
            return 500
        cookie = self.headers.get("Cookie", "").partition("chromic_pdf_cookie=")[2]
        try:
            term = base64.urlsafe_b64decode(cookie)
        except ValueError:
            return 403
        # 1.17.0 hands the second element of {:v1, _} to Plug.Crypto.verify/4 unchecked
        return 500 if VULN and term.startswith(V1_PREFIX) else 403

    def do_GET(self):
        code = self.status()
        data = {403: b"Forbidden", 500: b"", 404: b"Not Found"}[code]
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
