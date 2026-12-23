#!/usr/bin/env python3
"""Terrascan server mock: provider list and the file scan endpoint with its webhook.

TERRASCAN_MODE=vuln posts scan results to webhook_url without authentication; patched sends nothing
and asks for credentials unless TERRASCAN_OPEN=1.
"""
import json
import os
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("TERRASCAN_MODE", "patched") == "vuln"
OPEN = VULN or os.environ.get("TERRASCAN_OPEN") == "1"
PROVIDERS = """[
  {
    "type": "arm",
    "versions": [
      "v1"
    ],
    "defaultVersion": "v1"
  },
  {
    "type": "cft",
    "versions": [
      "v1"
    ],
    "defaultVersion": "v1"
  },
  {
    "type": "docker",
    "versions": [
      "v1"
    ],
    "defaultVersion": "v1"
  },
  {
    "type": "helm",
    "versions": [
      "v3"
    ],
    "defaultVersion": "v3"
  },
  {
    "type": "k8s",
    "versions": [
      "v1"
    ],
    "defaultVersion": "v1"
  },
  {
    "type": "kustomize",
    "versions": [
      "v2",
      "v3",
      "v4"
    ],
    "defaultVersion": "v4"
  },
  {
    "type": "terraform",
    "versions": [
      "v12",
      "v13",
      "v14",
      "v15"
    ],
    "defaultVersion": "v15"
  },
  {
    "type": "tfplan",
    "versions": [
      "v1"
    ],
    "defaultVersion": "v1"
  }
]"""

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace")

    def do_GET(self):
        if self.path == "/v1/providers":
            if OPEN:
                self._send(200, PROVIDERS, "application/json")
            else:
                self._send(401, "Unauthorized", "text/plain")
        elif self.path == "/health":
            self._send(200, "")
        else:
            self._send(404, "")

    def do_POST(self):
        body = self._body()
        if not re.fullmatch(r"/v1/terraform/v1[2-5]/aws/local/file/scan", self.path) or not OPEN:
            self._send(404, "")
            return
        if 'name="file"; filename="' not in body:
            self._send(500, "failed to retrieve uploaded file. error: 'http: no such file'\n", "text/plain")
            return
        hook = re.search(r'name="webhook_url"\r\n\r\n([^\r\n]+)', body)
        if VULN and hook:
            try:
                urllib.request.urlopen(urllib.request.Request(hook.group(1), data=b"{}", method="POST"), timeout=5).read()
            except Exception:
                pass
        self._send(200, '{"results": {"violations": null}}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
