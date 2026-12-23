#!/usr/bin/env python3
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve

# xmysql. vuln = read-write mode with /download, patched = --readOnly (no /download route),
# honeypot = every /download returns a passwd file, other = unrelated server with a /download.

MODE = os.environ.get("XMYSQL_MODE", "patched")
import json

PASSWD = "root:x:0:0:root:/root:/bin/bash\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/":
            if MODE == "other":
                return self._send(200, "<html>files</html>")
            base = "http://localhost:3000/api/"
            routes = [base + "tables", base + "xjoin"]
            if MODE != "patched":
                routes += [base + "dynamic", "/upload", "/uploads", "/download"]
            return self._send(200, json.dumps(routes, separators=(",", ":")), "application/json")
        if url.path == "/download" and MODE != "patched":
            name = parse_qs(url.query).get("name", [""])[0]
            if MODE == "honeypot" or name.endswith("../etc/passwd"):
                return self._send(200, PASSWD, "application/octet-stream")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
