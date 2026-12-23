#!/usr/bin/env python3
import os
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("ADK_MODE", "patched")

PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    # vuln: ADK 1.21.0, patched: 1.22.0, catchall: any server answering passwd everywhere
    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "catchall":
            if url.path == "/list-apps":
                return self._send(200, '["demo"]')
            return self._send(200, PASSWD, "text/plain")
        if url.path == "/list-apps":
            return self._send(200, '["demo"]')
        if url.path.startswith("/builder/app/"):
            name = parse_qs(url.query).get("file_path", [""])[0]
            if MODE == "vuln" and name == "/etc/passwd":
                return self._send(200, PASSWD, "application/x-yaml")
            if MODE == "windows" and name == "C:/Windows/win.ini":
                return self._send(200, "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n", "application/x-yaml")
            return self._send(200, "", "text/plain; charset=utf-8")
        self._send(404, '{"detail":"Not Found"}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
