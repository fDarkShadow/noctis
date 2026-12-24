#!/usr/bin/env python3
"""Serviio Configuration REST API mock.

SERVIIO_MODE
  vuln       PRO 1.8, the API answers without credentials.
  patched    PRO 2.5: a release outside the affected range.
  protected  PRO 1.8 behind a proxy that asks for credentials on /rest/remote-access.
  free       1.8 free edition, not affected.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("SERVIIO_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", server=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        version = "2.5" if MODE == "patched" else "1.8"
        edition = "FREE" if MODE == "free" else "PRO"
        head = '<?xml version="1.0" encoding="UTF-8" ?>\n'
        if self.path == "/rest/application":
            self._send(200, head + "<application><version>" + version + "</version><edition>" + edition + "</edition></application>", "application/xml")
        elif self.path == "/rest/remote-access" and MODE == "protected":
            self._send(401, "Unauthorized", "text/plain")
        elif self.path == "/rest/remote-access":
            self._send(200, head + "<remoteAccess><remoteUserPassword>mock-secret</remoteUserPassword><preferredRemoteDeliveryQuality>MEDIUM</preferredRemoteDeliveryQuality></remoteAccess>", "application/xml")
        else:
            self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
