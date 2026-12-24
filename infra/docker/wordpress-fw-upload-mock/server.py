#!/usr/bin/env python3
"""FW Gallery / FW Food Menu backup upload mock (CVE-2025-49414, CVE-2025-49447). Nothing is written to disk.

FWUP_PRODUCT: fw-gallery (default) | fw-food-menu.
FWUP_MODE: vuln | noexec (serves the PHP as text) | forbidden (403 on the stored file) | refused (handler answers, rejects .php)
           | patched (handler not registered for visitors).
"""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("FWUP_MODE", "patched")
PRODUCT = os.environ.get("FWUP_PRODUCT", "fw-gallery")
ACTION, MEDIA = {"fw-gallery": ("fwmgajax", "com_fwgallery"), "fw-food-menu": ("fwajax", "com_fwfoodmenu")}[PRODUCT]
BACKUPS = "/wp-content/plugins/%s/media/%s/backups/" % (PRODUCT, MEDIA)
FILES = {}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _json(self, result, msg):
        self._send(200, json.dumps({"result": result, "msg": msg}, separators=(",", ":")), "application/json")

    def _ajax(self, body):
        url = urlsplit(self.path)
        query = {k: v[0] for k, v in parse_qs(url.query).items()}
        if url.path != "/wp-admin/admin-ajax.php" or MODE == "patched" or query.get("action") != ACTION \
                or query.get("format") != "json" or query.get("view") != "data":
            self._send(400, "0")
        elif query.get("layout") == "backup_delete":
            self._json(True if FILES.pop(query.get("filename"), None) is not None else None, "")
        elif query.get("layout") == "backup_upload":
            m = re.search(r'name="upload"; filename="([^"]+)"\r\n(?:[^\r\n]+\r\n)*\r\n(.*?)\r\n------', body, re.S)
            if not m or (MODE == "refused" and m[1].endswith(".php")):
                self._json(None, "No file to upload")
            else:
                FILES[m[1]] = m[2]
                self._json(m[1], "")
        else:
            self._send(400, "0")

    def do_GET(self):
        if not self.path.startswith(BACKUPS):
            return self._ajax("")
        name = self.path[len(BACKUPS):]
        source = FILES.get(name)
        if source is None:
            self._send(404, "Not found")
        elif MODE == "forbidden":
            self._send(403, "Forbidden")
        elif MODE == "noexec":
            self._send(200, source, "text/plain")
        else:
            m = re.search(r"'(NOCTIS-)'\.\((\d+)\*(\d+)\)\.'(-END)'", source)
            if "@unlink(__FILE__)" in source:
                FILES.pop(name, None)
            self._send(200, "%s%d%s" % (m[1], int(m[2]) * int(m[3]), m[4]) if m else "")

    def do_POST(self):
        self._ajax(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode(errors="replace"))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
