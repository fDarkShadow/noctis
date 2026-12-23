#!/usr/bin/env python3
# Mock of the MegaParse API.
# MEGAPARSE_MODE: vuln | vuln_norender (page rendering broken) | patched (refuses loopback) | other
import json, os, re, urllib.parse, urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("MEGAPARSE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="application/json"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")

    def do_GET(self):
        if self.path == "/openapi.json" and MODE != "other":
            paths = {"/healthz": {}, "/v1/file": {}, "/v1/url": {}}
            return self._send(200, json.dumps({"openapi": "3.1.0", "info": {"title": "FastAPI"}, "paths": paths}, separators=(",", ":")))
        self._send(404, '{"detail":"Not Found"}')

    def do_POST(self):
        parts = urllib.parse.urlsplit(self.path)
        if parts.path != "/v1/url" or MODE == "other":
            return self._send(404, '{"detail":"Not Found"}')
        url = urllib.parse.parse_qs(parts.query).get("url", [""])[0]
        target = urllib.parse.urlsplit(url)
        local = target.hostname == "127.0.0.1" and target.port in (1, 8000)
        if MODE == "patched" and target.hostname == "127.0.0.1":
            return self._send(403, '{"detail":"URL resolves to a private address"}')
        fail = json.dumps({"detail": f"{url} : Failed to download the file"})
        if local and target.port == 1:
            return self._send(500, "Internal Server Error", "text/plain")
        if not local and MODE != "patched":
            # Both the download and the page-rendering paths fetch the address.
            try:
                urllib.request.urlopen(url, timeout=5)
            except OSError:
                pass
        if url.endswith(".pdf"):
            return self._send(400, fail)
        if MODE == "vuln" and local and target.path == "/healthz":
            return self._send(200, json.dumps({"message": "Website content parsed successfully", "result": '{"status":"ok"}'}, separators=(",", ":")))
        self._send(400, json.dumps({"detail": f"{url} : Failed to extract content from the website."}))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
