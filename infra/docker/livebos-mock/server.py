#!/usr/bin/env python3
"""LiveBOS ShowImage.do (CVE-2023-54420).

LIVEBOS_MODE: vuln, patched (no file), catchall (passwd whatever is asked), other (not LiveBOS).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("LIVEBOS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", headers=()):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/":
            return self._send(200, "<html>Welcome</html>" if MODE == "other" else "<html>Power by LiveBOS</html>", "text/html")
        if url.path != "/feed/ShowImage.do;.js.jsp":
            return self._send(404, "Not found")
        name = parse_qs(url.query).get("imgName", [""])[0]
        if MODE == "catchall" or (MODE in ("vuln", "other") and name.endswith("etc/passwd")):
            return self._send(200, "root:x:0:0:root:/root:/bin/bash\n")
        self._send(200, "")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
