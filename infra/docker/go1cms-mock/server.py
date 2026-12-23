#!/usr/bin/env python3
"""go1cms on Frappe mock (CVE-2026-130071).

GO1CMS_MODE
  vuln      guests may call update_doc
  patched   update_doc refuses guests
  absent    Frappe without go1cms
  catchall  every method answers an empty object
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("GO1CMS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        base = "/api/method/go1_cms.go1_cms.doctype.web_page_builder.web_page_builder."
        failed = '{"exc_type":"ValidationError","_server_messages":"Failed to get method for command"}'
        if url.path == "/api/method/ping":
            self._send(200, '{"message":"pong"}')
        elif MODE == "catchall":
            self._send(200, "{}")
        elif url.path != base + "update_doc" or MODE == "absent":
            self._send(417, failed)
        elif MODE == "patched":
            self._send(403, '{"exc_type":"PermissionError"}')
        elif "noctis-" in parse_qs(url.query).get("doc", [""])[0]:
            self._send(200, "{}")
        else:
            self._send(200, '{"message":{"doctype":"User"}}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
