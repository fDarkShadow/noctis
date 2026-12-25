#!/usr/bin/env python3
import os, re, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlsplit
from mocklib import serve

MODE = os.environ.get("OZEKI_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html", headers=()):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _ozeki(self, code, body, ct="text/html"):
        ua = () if MODE == "other" else (("User-Agent", "OZEKI 10.3.208 (www.myozeki.com)"),)
        self._send(code, body, ct, ua)

    def do_GET(self):
        path = self.path
        if path == "/":
            self._ozeki(307, "<title>OZEKI 10</title>")
            return
        lin = path.startswith("/..%2f")
        dbl = path.startswith("/..%252f")
        target = unquote(unquote(path)).split("/../")[-1].lstrip("./")
        if MODE == "catchall":
            self._ozeki(200, "root:x:0:0:root:/root:/bin/bash\n[fonts]\n", "application/octet-stream")
        elif MODE in ("vuln", "other") and lin and target.endswith("etc/passwd"):
            self._ozeki(200, "root:x:0:0:root:/root:/bin/bash\n", "application/octet-stream")
        elif MODE == "windows" and dbl and target.endswith("windows/win.ini"):
            self._ozeki(200, "; for 16-bit app support\r\n[fonts]\r\n", "application/octet-stream")
        else:
            self._ozeki(404, "")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
