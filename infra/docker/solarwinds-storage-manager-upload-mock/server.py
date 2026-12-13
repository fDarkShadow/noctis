#!/usr/bin/env python3
"""SolarWinds Storage Manager ProcessFileUpload.jsp upload mock.

The vulnerable server stores the uploaded .jsp in the web root and "runs" it: this mock keeps the uploaded bytes in
memory and emulates the only JSP the check sends, out.println("NOCTIS" + (A * B)); (the product is computed here,
no code runs).

SWSM_UPLOAD_MODE:
  vuln     the upload is acknowledged and the uploaded .jsp prints NOCTIS<A*B>
  patched  the upload is refused (403)
  echo     honeypot: acknowledges the upload and serves the raw JSP source (never the product)
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("SWSM_UPLOAD_MODE", "patched")
EXPR = re.compile(rb'out\.println\(\s*"NOCTIS"\s*\+\s*\(\s*(\d+)\s*\*\s*(\d+)\s*\)\s*\)')
FILES = {}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        raw = self.requestline.split(" ")[1]
        if raw == "/":
            return self._send(200, "<html><head><title>SolarWinds - Storage Manager</title></head><body>login</body></html>")
        if raw.startswith("/images/../") and MODE != "patched":
            content = FILES.get(unquote(raw[len("/images/../"):]))
            if content is None:
                return self._send(404, "Not found")
            if MODE == "echo":
                return self._send(200, content)
            m = EXPR.search(content)
            return self._send(200, "NOCTIS%d\n" % (int(m.group(1)) * int(m.group(2))) if m else "")
        self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        body = self.rfile.read(n)
        raw = self.requestline.split(" ")[1]
        if raw != "/images/../jsp/ProcessFileUpload.jsp" or MODE == "patched":
            return self._send(403 if MODE == "patched" else 404, "Forbidden")
        m = re.search(rb'filename="([^"]+)"\r\n.*?\r\n\r\n(.*?)\r\n--_Part', body, re.S)
        if m:
            FILES[m.group(1).decode()] = m.group(2)
            return self._send(200, "<html>Upload Successful</html>")
        self._send(400, "Bad request")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
