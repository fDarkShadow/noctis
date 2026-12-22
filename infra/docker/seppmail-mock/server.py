#!/usr/bin/env python3
"""SEPPmail Secure Email Gateway mock — CVE-2026-44128 (eval of upldd) and
CVE-2026-44127 (release read from the /api.app/hello?op=env environment dump). SEPPMAIL_MODE: vuln | patched |
other (an unrelated site answering 200 to everything)."""
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("SEPPMAIL_MODE", "patched")

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "other":
            return self._send(200, "<html>Welcome</html>")
        if url.path == "/api.app/hello" and url.query == "op=env" and MODE == "vuln":
            env = {"REQUEST_METHOD": "GET", "PATH_INFO": "/hello", "QUERY_STRING": url.query}
            return self._send(200, json.dumps(env), "application/json")
        self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        if MODE == "other":
            return self._send(200, "<html>Welcome</html>")
        if urlsplit(self.path).path != "/api.app/template":
            return self._send(404, "Not found")
        m = re.search(r'name="upldd"\r\n\r\nsleep\((\d)\)\r\n', body)
        if MODE == "vuln" and m:
            time.sleep(int(m.group(1)))
        self._send(200, "{}", "application/json")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
