#!/usr/bin/env python3
# Mock of Aperi'Solve's upload / result API, CVE-2026-34977.
# APERISOLVE_MODE: vuln (3.2.0: the password reaches a shell) | patched (3.2.1: the password
#   is inert, but comes back in the output) | version-only (3.2.0, jpseek missing) |
#   other (another upload site)
import hashlib
import json
import re
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("APERISOLVE_MODE", "patched")
VERSION = "3.2.1" if MODE == "patched" else "3.2.0"
HOME = ('<html><title>Aperi\'Solve</title><span class="title-version">v.%s</span>'
        "<footer>Aperi'Solve (v.%s) &copy; 2026</footer></html>") % (VERSION, VERSION)
SUBMISSIONS = {}

class Base(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")

    def _404(self):
        self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")


class Handler(Base):
    def do_GET(self):
        if MODE == "other":
            return self._send(200, "<html><title>Image host</title></html>")
        if self.path == "/":
            return self._send(200, HOME)
        if self.path.startswith("/result/") and self.path[8:] in SUBMISSIONS:
            entry = SUBMISSIONS[self.path[8:]]
            entry["polls"] += 1
            if entry["polls"] < 2:
                return self._send(425, '{"error":"Results not ready yet..."}', "application/json")
            results = {"file": {"status": "ok", "output": ["x.jpg: ASCII text"]}}
            if MODE != "version-only":
                results["jpseek"] = {"status": "ok", "output": entry["output"]}
            return self._send(200, json.dumps({"results": results}), "application/json")
        self._404()

    def do_POST(self):
        body = self._body()
        if MODE == "other" or self.path != "/upload":
            return self._404()
        name = re.search(r'name="image"; filename="([^"]+\.jpg)"', body)
        password = re.search(r'name="password"\r\n\r\n(.*?)\r\n--', body, re.S)
        if not name:
            return self._send(400, '{"error":"No image provided"}', "application/json")
        password = password.group(1) if password else ""
        output = "spawn jpseek ../x.jpg\r\nsend: " + password
        injected = re.fullmatch(r"';echo NOCTIS\$\(\((\d+)\*(\d+)\)\);: '", password)
        if MODE == "vuln" and injected:
            output = "NOCTIS%d" % (int(injected.group(1)) * int(injected.group(2)))
        digest = hashlib.md5(body.encode("latin-1")).hexdigest()
        SUBMISSIONS[digest] = {"output": output, "polls": 0}
        self._send(200, json.dumps({"submission_hash": digest}), "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
