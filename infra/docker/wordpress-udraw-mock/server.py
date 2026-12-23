#!/usr/bin/env python3
"""Mock of the Web To Print Shop : uDraw plugin. UDRAW_MODE: vuln (template_id reaches the SQL statement),
patched (template_id cast to an integer), noajax (vulnerable release whose action is not registered:
readme only), echo (catch-all reflecting the request body), absent (no plugin), noexec (the written .php
file is served as text). In vuln mode the download_image action writes a file and runs it (CVE-2026-128857).
UDRAW_TITLE overrides the readme title."""
import base64
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("UDRAW_MODE", "patched")
VERSION = os.environ.get("UDRAW_VERSION", "3.4.0")
PREFIX = os.environ.get("UDRAW_PREFIX", "")
TITLE = os.environ.get("UDRAW_TITLE", "Web To Print Shop : uDraw")
STORAGE = PREFIX + "/wp-content/udraw/storage/"
FILES = {}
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
            self._send(200, "=== %s ===\nStable tag: %s\n" % (TITLE, VERSION), "text/plain")
        elif self.path.startswith(STORAGE) and self.path[len(STORAGE):] in FILES:
            content = FILES[self.path[len(STORAGE):]]
            product = re.search(r"'NOCTIS'\.\((\d+)\*(\d+)\)", content)
            if MODE == "vuln" and product:
                del FILES[self.path[len(STORAGE):]]
                return self._send(200, "NOCTIS%d" % (int(product.group(1)) * int(product.group(2))))
            self._send(200, content, "text/plain")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        if MODE == "echo":
            return self._send(200, raw)
        form = parse_qs(raw)
        if (MODE in ("vuln", "noexec") and self.path == PREFIX + "/wp-admin/admin-ajax.php"
                and form.get("action") == ["udraw_SVGDesigner_download_image"]):
            source, name = form.get("source", [""])[0], form.get("image_name", [""])[0]
            if source.startswith("data://text/plain;base64,") and form.get("upload_path") == [STORAGE] and name:
                FILES[name] = base64.b64decode(source.split(",", 1)[1]).decode("latin-1")
                return self._send(200, json.dumps(name))
            return self._send(200, "false")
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
