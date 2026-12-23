#!/usr/bin/env python3
"""Agora Project ExternalGetFile action (CVE-2025-67076).

AGORA_MODE     vuln (25.6.4) | patched (25.10.4, the action is gone)
AGORA_VARIANT  "" | catchall (the source comes back for any file)
AGORA_DIR      sub-directory the application is installed in
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("AGORA_MODE", "patched") == "vuln"
VARIANT = os.environ.get("AGORA_VARIANT", "")
DIR = os.environ.get("AGORA_DIR", "")
SOURCE = "<?php\nrequire_once 'app/Common/Req.php';  \n$routeur=new Req();\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        u = urlsplit(self.path)
        q = parse_qs(u.query)
        if u.path != DIR + "/index.php":
            return self._send(404, "Not found")
        if q.get("action") != ["ExternalGetFile"]:
            return self._send(200, "<title>Omnispace / Agora-Project</title>")
        if VARIANT == "catchall":
            return self._send(200, SOURCE, "application/octet-stream")
        if not VULN:
            return self._send(200, "<h1>Page introuvable : Action 'actionExternalGetFile'</h1>")
        if q.get("_id[_id]") == ["../../index"] and q.get("_id[name]") == ["index.php"] \
                and q.get("_id[objectType]") == ["fileFolder"]:
            return self._send(200, SOURCE, "application/octet-stream")
        self._send(200, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
