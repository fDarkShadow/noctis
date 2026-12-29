#!/usr/bin/env python3
"""Reprise License Manager web server mock for CVE-2025-25939.

RLM_MODE: vuln (14.2, reflects akey) | patched (15.0, escapes it).
MOCK_VARIANT: "" | noreflect (14.2 whose activation page shows no input) | other (not RLM, echoes akey).
The page layout is not taken from the product.
"""
import os
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("RLM_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        akey = parse_qs(url.query, keep_blank_values=True).get("akey", [""])[0]
        if VARIANT == "other":
            return self._send(200, f'<input name="akey" value="{akey}">')
        if url.path == "/goforms/rlminfo":
            version = "14.2" if VULN else "15.0"
            return self._send(200, f"<table><tr><td>RLM Version</td><td>{version} (build:2)</td></tr>"
                                   "<tr><td>Platform type</td><td>x64_l1</td></tr></table>")
        if url.path == "/goform/activate_process":
            if VARIANT == "noreflect":
                return self._send(200, "<p>Activation is disabled</p>")
            value = akey if VULN else escape(akey)
            return self._send(200, f'<input type="hidden" name="akey" value="{value}">')
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
