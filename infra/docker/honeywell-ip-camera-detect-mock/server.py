#!/usr/bin/env python3
"""Honeywell IP-Camera login page detected mock (no CVE).

HWCAM_MODE
  vuln     every path answers with its marker reply
  only<N>  only path N (0-based) answers (each NASL path is detected independently)
  patched  nothing answers (404)
  echo     every path answers with the first page (honeypot; the control must suppress it)
  partial  same paths answer without the markers (FP guard)
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("HWCAM_MODE", "patched")
ROUTES = json.loads("[\n {\n  \"path\": \"/chksession.cgi\",\n  \"status\": 200,\n  \"headers\": {},\n  \"page\": \"<html><head><title>Honeywell IP-Camera login</title></head><body><form><input type=\\\"password\\\" name=\\\"password\\\"></form></body></html>\",\n  \"partial\": {\n   \"status\": 200,\n   \"headers\": {},\n   \"page\": \"<html><head><title>Welcome</title></head></html>\"\n  }\n },\n {\n  \"path\": \"/cgi-bin/chksession.cgi\",\n  \"status\": 200,\n  \"headers\": {},\n  \"page\": \"<html><head><title>Honeywell IP-Camera login</title></head><body><form><input type=\\\"password\\\" name=\\\"password\\\"></form></body></html>\",\n  \"partial\": {\n   \"status\": 200,\n   \"headers\": {},\n   \"page\": \"<html><head><title>Welcome</title></head></html>\"\n  }\n }\n]")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers):
        body = body.encode()
        self.send_response(code)
        for k, v in headers.items():
            self.send_header(k, v)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            r = ROUTES[0]
            return self._send(r["status"], r["page"], r["headers"])
        for i, r in enumerate(ROUTES):
            if path != r["path"]:
                continue
            if MODE == "vuln" or MODE == "only%d" % i:
                return self._send(r["status"], r["page"], r["headers"])
            if MODE == "partial":
                p = r["partial"]
                return self._send(p["status"], p["page"], p["headers"])
        self._send(404, "Not found", {})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
