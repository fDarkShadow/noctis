#!/usr/bin/env python3
"""Tea LaTex mock. TEALATEX_MODE=vuln runs the pipe read (shell escape on) and writes its result to the compile log,
patched has shell escape off, echo returns the submitted document as the log without running anything."""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("TEALATEX_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    server_version = "noctis-mock"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/":
            self._send(200, "<html><head><title>TeaLaTeX</title></head><body><h3>TeaLaTeX</h3></body></html>")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        if self.path != "/api.php?action=tex2png":
            self._send(404, "Not found")
            return
        content = json.loads(raw or b"{}").get("content", "")
        log = "This is pdfTeX\n"
        m = re.search(r'\|"expr (\d+) \+ (\d+)"', content)
        if MODE == "echo":
            log += content
        elif m and MODE == "vuln":
            log += "NOCTIS:%d :END\n" % (int(m.group(1)) + int(m.group(2)))
        elif m:
            log += "NOCTIS::END\n"
        log += "No pages of output.\n"
        self._send(200, json.dumps({"status": "error", "res": "Error when compiling the tex file", "log": log}), "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
