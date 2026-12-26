#!/usr/bin/env python3
"""XStore Core social login callback (CVE-2024-33552).

XSTORE_MODE: vuln (unserializes ?opauth=), patched (json_decode), or off (no callback, version pages only).
XSTORE_README / XSTORE_THEME: version announced by the plugin readme / theme style.css (not served when unset).
"""
import base64
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("XSTORE_MODE", "patched")
README = os.environ.get("XSTORE_README", "")
THEME = os.environ.get("XSTORE_THEME", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _notice(self, opauth):
        try:
            raw = base64.b64decode(opauth).decode()
            if MODE == "vuln":
                m = re.fullmatch(r'a:1:\{s:4:"auth";a:1:\{s:8:"provider";s:(\d+):"([^"]*)";\}\}', raw)
                if m and int(m.group(1)) == len(m.group(2)):
                    return "Can't login with. " + m.group(2) + ". Please, try again later."
            elif MODE == "patched":
                json.loads(raw)
        except ValueError:
            pass
        return ""

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/wp-content/plugins/et-core-plugin/readme.txt" and README:
            return self._send(200, f"=== XStore Core ===\nStable tag: {README}\n", "text/plain")
        if url.path == "/wp-content/themes/xstore/style.css" and THEME:
            return self._send(200, f"/*\nTheme Name: XStore\nVersion: {THEME}\n*/\n", "text/css")
        if url.path in ("/", "/my-account/", "/shop/"):
            opauth = parse_qs(url.query).get("opauth", [""])[0]
            note = self._notice(opauth) if opauth else ""
            box = f'<ul class="woocommerce-error"><li>{note}</li></ul>' if note else ""
            return self._send(200, f"<html><body>{box}<h1>My account</h1></body></html>")
        return self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
