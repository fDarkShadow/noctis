#!/usr/bin/env python3
"""Printcart (printcart-integration) design preview mock for CVE-2025-47640.

PC_MODE    vuln   - 2.4.0: a UNION SELECT in template_id comes back as the design name
           fixed  - 2.4.1: prepared statement, {"flag":0}
           echo   - a page that only repeats the request (no plugin, nothing computed)
PC_VERSION readme.txt Stable tag (default 2.4.0 for vuln, 2.4.1 for fixed); "" = no readme.txt
PC_PREFIX  directory WordPress lives under
"""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("PC_MODE", "fixed")
VERSION = os.environ.get("PC_VERSION", "2.4.0" if MODE == "vuln" else "2.4.1")
PREFIX = os.environ.get("PC_PREFIX", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if VERSION and self.path.split("?")[0] == PREFIX + "/wp-content/plugins/printcart-integration/readme.txt":
            return self._send(200, "=== Printcart Web to Print Product Designer for WooCommerce ===\n"
                                   f"Stable tag: {VERSION}\n")
        self._send(404, "Not found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")
        if MODE == "echo":
            return self._send(200, '{"flag":1,"html":"<p class=\\"nbd-popup-design-name\\">' + raw + '&nbsp;"}')
        form = parse_qs(raw)
        if self.path != PREFIX + "/wp-admin/admin-ajax.php" or form.get("action") != ["nbd_get_template_preview"]:
            return self._send(404, "Not found")
        m = re.fullmatch(r"0 UNION SELECT (\d+)\*(\d+)((?:,\1\*\2)*)", form.get("template_id", [""])[0])
        columns = m.group(3).count(",") + 1 if m else 0
        if MODE != "vuln" or columns != 18:
            return self._send(200, '{"flag":0}', "application/json")
        value = int(m.group(1)) * int(m.group(2))
        html = (f'<p class="nbd-popup-design-name">\n    {value}    &nbsp;<span class="nbd-popup-design-by">'
                f'<i>design by</i></span>\n</p>')
        self._send(200, json.dumps({"flag": 1, "html": html}, separators=(",", ":")).replace("/", "\\/"), "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
