#!/usr/bin/env python3
"""Mock of the LTL Freight Quotes ODFL AJAX action for noctis."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("LTL_MODE", "patched")  # vuln, patched, other


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("latin-1"))
        if MODE == "other" or urlsplit(self.path).path != "/wp-admin/admin-ajax.php" \
                or form.get("action") != ["en_odfl_edit_shipping_rule"]:
            self._send(400, "0")
            return
        if MODE == "patched":
            self._send(200, '{"error":true,"message":"Unauthorized Access"}')
            return
        m = re.search(r"UNION SELECT 1,CONCAT\(CHAR\(([0-9,]+)\),(\d+)\*(\d+)\)", form.get("edit_id", [""])[0])
        row = "false"
        if m:
            text = "".join(chr(int(c)) for c in m.group(1).split(","))
            row = '{"id":"1","name":"%s%d","type":"3","settings":"{}","is_active":"1"}' % (
                text, int(m.group(2)) * int(m.group(3)))
        self._send(200, '{"rule_data":%s,"product_tags_markup":""}' % row)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
