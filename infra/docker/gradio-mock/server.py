#!/usr/bin/env python3
"""Gradio mock (CVE-2026-28414).

GRADIO_MODE=vuln: 6.6.0 on Windows + Python 3.13. patched: 6.7.0, leading "/"
refused. auth: like vuln with a login (401 on /config). linux: 6.6.0 on Linux, /windows/win.ini is absolute and refused.
GRADIO_PRODUCT=fileexplorer (CVE-2026-49119): /config of 6.15.2 (patched: 6.16.0) with a FileExplorer.
catchall: serves win.ini for any /static path (control must reject).
GRADIO_PRODUCT=postprocess (CVE-2024-47868): /config of 4.44.1 (patched: 5.0.0) with File and DownloadButton;
postprocess-plain: same versions, no file-handling component."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("GRADIO_MODE", "patched")
WININI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "auth" and self.path == "/config":
            return self._send(401, '{"detail":{"error":"Not authenticated","auth_message":null}}', "application/json")
        if MODE == "auth" and self.path == "/":
            return self._send(200, '<script>window.gradio_config = {"auth_required":true,"components":[]};</script>', "text/html")
        if self.path == "/config" and os.environ.get("GRADIO_PRODUCT") == "fileexplorer":
            version = "6.16.0" if MODE == "patched" else "6.15.2"
            return self._send(200, '{"version":"%s","api_prefix":"/gradio_api","mode":"blocks","components":[{"id":1,"type":"fileexplorer","props":{"root_dir":"/srv"}}]}' % version, "application/json")
        product = os.environ.get("GRADIO_PRODUCT", "")
        if self.path == "/config" and product.startswith("postprocess"):
            version = "5.0.0" if MODE == "patched" else "4.44.1"
            kind = "textbox" if product == "postprocess-plain" else "downloadbutton"
            return self._send(200, '{"version":"%s","mode":"blocks","components":[{"id":1,"type":"%s","props":{}}]}' % (version, kind), "application/json")
        if self.path == "/config":
            version = "6.7.0" if MODE == "patched" else "6.6.0"
            return self._send(200, '{"version":"%s","api_prefix":"/gradio_api","mode":"interface","components":[]}' % version, "application/json")
        if self.path.startswith("/static//"):
            if MODE == "catchall":
                return self._send(200, WININI)
            if MODE not in ("vuln", "auth"):
                return self._send(403, '{"detail":"Forbidden"}', "application/json")
            if self.path == "/static//windows/win.ini":
                return self._send(200, WININI)
            return self._send(404, '{"detail":"Not Found"}', "application/json")
        return self._send(404, '{"detail":"Not Found"}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
