#!/usr/bin/env python3
"""Inspur HCM Cloud file download mock (CVE-2024-58387).
HCM_MODE: vuln | patched (download refused) | catchall (passwd for every request) | page (passwd text in an HTML page)
"""
import os

from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("HCM_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in extra:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode("latin-1")

    def do_GET(self):
        passwd = "root:x:0:0:root:/root:/bin/bash\n"
        ask = self.path.startswith("/api/model_report/file/download?index=/&ext=/etc/")
        if MODE == "catchall" or (MODE == "vuln" and ask and self.path.endswith("/etc/passwd")):
            self._send(200, passwd, "application/octet-stream")
        elif MODE == "page" and ask and self.path.endswith("/etc/passwd"):
            self._send(200, "<pre>" + passwd + "</pre>")
        else:
            self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
