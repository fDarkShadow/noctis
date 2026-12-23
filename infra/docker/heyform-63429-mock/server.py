#!/usr/bin/env python3
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("HEYFORM_MODE", "patched")
VARIANT = os.environ.get("MOCK_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    files = {}

    def do_GET(self):
        if self.path == "/":
            title = "Other forms" if VARIANT == "other" else "HeyForm"
            return self._send(200, "<html><head><title>%s</title></head></html>" % title, "text/html")
        if self.path in self.files:
            return self._send(200, self.files[self.path], "text/plain")
        self._send(404, "{}")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        name = re.search(rb'filename="([A-Za-z0-9_.-]+)"', body)
        content = re.search(rb"\r\n\r\n(.*?)\r\n--", body, re.S)
        if self.path != "/api/upload" or not name or not content:
            return self._send(404, "{}")
        if MODE != "vuln":
            return self._send(400, '{"statusCode":400,"message":"Invalid upload context"}')
        path = "/static/upload/Ab3dEf6hIj9k-" + name.group(1).decode()
        self.files[path] = content.group(1)
        url = "http://" + self.headers.get("Host", "localhost") + path
        self._send(201, json.dumps({"filename": name.group(1).decode(), "size": len(content.group(1)), "url": url}))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
