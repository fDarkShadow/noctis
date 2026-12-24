#!/usr/bin/env python3
# Mock of the muzaara/v1/access REST route of Muzaara Google Ads Report.
# MUZ_MODE: vuln (unserializes "access"), patched (JSON only: serialized text is invalid data),
# catchall (answers verification_mismatch to everything), other (no such route),
# library (same route from another plugin that embeds the library: no Ads Report readme).
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("MUZ_MODE", "patched")
ROUTES = ("/?rest_route=/muzaara/v1/access", "/wp-json/muzaara/v1/access")


def decodes(value):
    """Enough of PHP unserialize() for the two probes: an object with a matching property count."""
    m = re.fullmatch(r'O:\d+:"[^"]+":(\d+):\{(.*)\}', value, re.S)
    return bool(m) and int(m.group(1)) == 0 and m.group(2) == ""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, obj):
        data = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if MODE not in ("other", "library") and self.path == "/wp-content/plugins/muzaara-adwords-optimize-dashboard/readme.txt":
            body = (b"=== Optimize Your Campaigns - Google Shopping - Google Ads - Google Adwords ===\n"
                    b"Contributors: muzaara\nStable tag: 3.1\n")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            return self.wfile.write(body)
        return self._send(404, {"code": "not_found"})

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("latin-1"))
        if MODE == "other" or self.path not in ROUTES:
            return self._send(404, {"code": "rest_no_route"})
        if not all(k in form for k in ("access", "scopes", "key")):
            return self._send(400, {"code": "rest_missing_callback_param"})
        if MODE == "catchall" or (MODE in ("vuln", "library") and decodes(form["access"][0])):
            return self._send(500, {"code": "verification_mismatch", "message": "Invalid key", "data": None})
        return self._send(500, {"code": "invalid data", "message": "Invalid data sent", "data": None})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
