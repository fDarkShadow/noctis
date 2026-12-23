#!/usr/bin/env python3
"""ASP.NET page using Telerik UI for AJAX (CVE-2026-13185).

TELERIK_MODE: vuln (2024.1.131), patched (2026.2.708) or other (no Telerik).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("TELERIK_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path != "/":
            self._send(404, "Not found")
            return
        version = "2024.1.131.45" if MODE == "vuln" else "2026.2.708.45"
        script = ("" if MODE == "other" else
                  '<script src="/Telerik.Web.UI.WebResource.axd?_TSM_HiddenField_=m&amp;compress=1&amp;'
                  '_TSM_CombinedScripts_=%3b%3bSystem.Web.Extensions%3aen-US%3aab%3bTelerik.Web.UI%2c+Version%3d'
                  + version + '%2c+Culture%3dneutral"></script>')
        self._send(200, "<!DOCTYPE html><html><head><title>Portal</title></head><body><form>" + script + "</form></body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
