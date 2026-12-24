#!/usr/bin/env python3
"""phpStudy backdoored php_xmlrpc.dll mock (CVE-2025-34061).

Only the scanner's echo-of-a-product statement is "evaluated"; no PHP runs.
vuln     the trigger headers print the computed marker.
patched  normal page.
reflect  echoes the decoded Accept-Charset without evaluating it (must stay clean).
"""
import os
import base64
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("PHPSTUDY_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")

    def do_GET(self):
        out = "<html><body>It works</body></html>"
        if os.environ.get("PHPSTUDY_ONLY") and self.path != os.environ["PHPSTUDY_ONLY"]:
            return self._send(200, out)
        if MODE != "patched" and self.headers.get("Accept-Encoding") == "gzip,deflate":
            try:
                code = base64.b64decode(self.headers.get("Accept-Charset", ""), validate=True).decode()
            except ValueError:
                code = ""
            m = re.fullmatch(r"echo 'NOCTIS'\.\((\d+)\*(\d+)\);", code)
            if m and MODE == "vuln":
                out = "NOCTIS%d" % (int(m.group(1)) * int(m.group(2))) + out
            elif MODE == "reflect":
                out = code + out
        self._send(200, out)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
