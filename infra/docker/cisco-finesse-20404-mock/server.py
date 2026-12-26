#!/usr/bin/env python3
"""Cisco Finesse gadget metadata SSRF mock (CVE-2024-20404).

CF_MODE: vuln (fetches the gadget address), patched (refuses it), other (no Finesse sign-in page),
echo (every path answers the sign-in page plus the request body), gateway (vulnerable, reports HTTP 504).
"""
import json
import os
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("CF_MODE", "patched")
PAGE = "<html><head><title>Sign in to Cisco Finesse</title></head><body><form action=\"j_security_check\"></form><footer>Copyright Cisco Systems, Inc</footer></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if MODE == "echo":
            return self.send(200, PAGE)
        if urlsplit(self.path).path == "/desktop/container/" and MODE != "other":
            return self.send(200, PAGE)
        self.send(404, "Not found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace")
        if MODE == "echo":
            return self.send(200, PAGE + raw)
        if urlsplit(self.path).path != "/gadgets/metadata" or MODE == "other":
            return self.send(404, "Not found")
        target = json.loads(raw)["gadgets"][0]["url"]
        if MODE == "gateway":
            return self.send(200, json.dumps({"gadgets": [{"url": target, "errors": [f"Unable to retrieve spec for {target}. HTTP error 504"]}]}), "application/json")
        if MODE != "vuln":
            return self.send(200, json.dumps({"gadgets": [{"url": target, "errors": ["The address is not allowed"]}]}), "application/json")
        try:
            urllib.request.urlopen(target, timeout=5).read(1024)
            errors = ["Not a gadget specification"]
        except OSError as exc:
            errors = [str(getattr(exc, "reason", exc))]
        self.send(200, json.dumps({"gadgets": [{"url": target, "errors": errors}]}), "application/json")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
