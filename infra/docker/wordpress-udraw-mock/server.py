#!/usr/bin/env python3
"""Mock of the Web To Print Shop : uDraw plugin. UDRAW_MODE: vuln (template_id reaches the SQL statement),
patched (template_id cast to an integer), noajax (vulnerable release whose action is not registered:
readme only), echo (catch-all reflecting the request body), absent (no plugin)."""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("UDRAW_MODE", "patched")
VERSION = os.environ.get("UDRAW_VERSION", "3.4.0")
PREFIX = os.environ.get("UDRAW_PREFIX", "")
KEYS = ["ID", "name", "design_path", "preview", "design_summary", "date", "create_user_id",
        "access_key", "tags", "category"]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if MODE != "absent" and self.path == PREFIX + "/wp-content/plugins/udraw/readme.txt":
            self._send(200, "=== Web To Print Shop : uDraw ===\nStable tag: %s\n" % VERSION, "text/plain")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        if MODE == "echo":
            return self._send(200, raw)
        form = parse_qs(raw)
        if (MODE in ("absent", "noajax") or self.path != PREFIX + "/wp-admin/admin-ajax.php"
                or form.get("action") != ["udraw_svg_get_template"]):
            return self._send(400, "0")
        m = re.fullmatch(r"0 UNION SELECT 1,CONCAT\(0x6e6f63746973,(\d+)\*(\d+)\),3((?:,\d+)*)",
                         form.get("template_id", [""])[0])
        if MODE != "vuln" or not m or 3 + m.group(3).count(",") != len(KEYS):
            return self._send(200, '{"design_summary":false}', "application/json")
        row = ["1", "noctis%d" % (int(m.group(1)) * int(m.group(2))), "3"] + [str(i) for i in range(4, 11)]
        out = dict(zip(KEYS, row))
        out["design_summary"] = False
        self._send(200, json.dumps(out, separators=(",", ":")), "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
