#!/usr/bin/env python3
"""GLPI 11 condition editor script (CVE-2025-66417). Modes: vuln (11.0.2), patched (11.0.3)."""
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("GLPI_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()

    def do_GET(self):
        if self.path == "/js/modules/Forms/BaseConditionEditorController.js":
            attr = "data-glpi-conditions-editor-disabled" if MODE == "patched" else "disabled"
            return self._send(200, "export class BaseConditionEditorController {\n  x() { item.removeAttribute('%s'); }\n}\n" % attr, "application/javascript")
        return self._send(200 if self.path == "/" else 404, "<title>GLPI</title>")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
