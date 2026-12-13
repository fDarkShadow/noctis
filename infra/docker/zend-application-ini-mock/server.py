#!/usr/bin/env python3
"""Zend Framework application.ini disclosure mock (no CVE).

ZAI_MODE
  vuln      /production/application/configs/application.ini returns the configuration file
  patched   the file answers 403
  catchall  every path returns the configuration (the absent-file control must keep it clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("ZAI_MODE", "patched")
INI = "[production]\nphpSettings.display_errors = 0\nresources.db.params.password = secret\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "catchall":
            return self._send(200, INI)
        if self.path == "/production/application/configs/application.ini":
            return self._send(200, INI) if MODE == "vuln" else self._send(403, "Forbidden")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
