#!/usr/bin/env python3
"""WooCommerce Designer Pro canvas upload mock (CVE-2025-6440). Nothing is written to disk.

WCDP_MODE: vuln | noexec (stores PHP but serves it as text) | forbidden (stores PHP, 403 on request) | patched (refuses .php) | absent.
"""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("WCDP_MODE", "patched")
AJAX = "/wp-admin/admin-ajax.php"
TEMP = "/wp-content/uploads/wcdp-uploads/temp/"
FILES = {}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        source = FILES.get(self.path)
        if source is None:
            self._send(404, "Not found")
        elif MODE == "forbidden":
            self._send(403, "Forbidden")
        elif MODE == "noexec":
            self._send(200, source, "text/plain")
        else:
            m = re.search(r"'(NOCTIS-)'\.\((\d+)\*(\d+)\)\.'(-END)'", source)
            if "@unlink(__FILE__)" in source:
                FILES.pop(self.path, None)
            self._send(200, f"{m[1]}{int(m[2]) * int(m[3])}{m[4]}" if m else "")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode(errors="replace")
        if self.path != AJAX or MODE == "absent" or "wcdp_save_canvas_design_ajax" not in body:
            self._send(400, "0")
            return
        fields = dict(re.findall(r'name="([^"]+)"[^\r\n]*\r\n(?:[^\r\n]+\r\n)*\r\n(.*?)\r\n------', body, re.S))
        if "params" not in fields:
            self._send(200, '{"userID":false,"filesCMYK":[],"success":0}')
            return
        params = json.loads(fields["params"])
        entry = params["files"][0]
        if MODE == "patched" and entry["ext"].lower() not in ("png", "jpg", "svg"):
            self._send(200, '{"userID":false,"filesCMYK":[],"success":0}')
            return
        FILES[f"{TEMP}{params['uniq']}/{entry['name']}.{entry['ext']}"] = fields[entry["count"]]
        self._send(200, '{"success":true,"data":{"uniq":"%s","userid":0}}' % params["uniq"])


if __name__ == "__main__":
    serve(Handler, HTTPServer)
