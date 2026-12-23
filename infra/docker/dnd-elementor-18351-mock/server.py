#!/usr/bin/env python3
"""WordPress + Drag and Drop File Upload for Elementor Forms mock (CVE-2026-18351).

DND_MODE: vuln (1.6.0), patched (1.6.1), other (answers 200 to everything).
DND_NO_TOKEN=1: no page carries the upload token. The answers follow those of a real WordPress install.
"""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("DND_MODE", "patched")
VULN = MODE == "vuln"
VERSION = "1.6.0" if VULN else "1.6.1"
PLUGIN = "/wp-content/plugins/drag-and-drop-file-upload-for-elementor-forms/"
BAD_TYPE = "Ce type de fichier n\u2019est pas autoris\u00e9."
TOO_BIG = "Ce fichier d\u00e9passe la taille maximale autoris\u00e9e."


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
        if MODE == "other":
            return self._send(200, "<html><body>Welcome</body></html>")
        if self.path == PLUGIN + "readme.txt":
            return self._send(200, "=== Drag and Drop File Upload for Elementor Forms ===\n"
                                   f"Stable tag: {VERSION}\n", "text/plain")
        if self.path == "/":
            token = "" if os.environ.get("DND_NO_TOKEN") else (
                '<script>var elementor_file_upload = {"nonce":"0a1b2c3d4e","url_plugin":""};</script>')
            return self._send(200, f"<html><body><h1>Site</h1>{token}</body></html>")
        return self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if MODE == "other":
            return self._send(200, '{"status":"not","text":"no"}', "application/json")
        fields = dict(re.findall(r'name="(\w+)"\r\n\r\n(.*?)\r\n--', body, re.S))
        upload = re.search(r'filename="([^"]*)"\r\nContent-Type: [^\r]*\r\n\r\n(.*?)\r\n--', body, re.S)
        if self.path != "/wp-admin/admin-ajax.php" or fields.get("nonce") != "0a1b2c3d4e" or not upload:
            return self._send(400, "0")
        name, content = upload.group(1), upload.group(2)
        kind = fields.get("type", "")
        if kind == "php[?]*":
            valid = VULN and name.endswith(".php?") and "\x00" in content
        else:
            valid = kind != "php" and name.endswith("." + kind)
        text = TOO_BIG if valid else BAD_TYPE
        return self._send(200, json.dumps({"status": "not", "text": text}, separators=(",", ":")), "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
