#!/usr/bin/env python3
"""LiveBOS ShowImage.do (CVE-2023-54420).

LIVEBOS_MODE: vuln, patched (no file, upload refused), catchall (passwd whatever is asked), other (not LiveBOS),
norun (upload accepted, page not served: CVE-2024-13981).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("LIVEBOS_MODE", "patched")
UPLOADS = {}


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
        src = UPLOADS.pop(url.path.removesuffix(";.js.jsp"), None) if url.path.endswith(".jsp;.js.jsp") else None
        if src is not None:
            a, b = re.search(r"\((\d+)L\*(\d+)L\)", src).groups()
            return self._send(200, "NOCTIS%dEND" % (int(a) * int(b)))
        if url.path == "/":
            return self._send(200, "<html>Welcome</html>" if MODE == "other" else "<html>Power by LiveBOS</html>", "text/html")
        if url.path != "/feed/ShowImage.do;.js.jsp":
            return self._send(404, "Not found")
        name = parse_qs(url.query).get("imgName", [""])[0]
        if MODE == "catchall" or (MODE in ("vuln", "other") and name.endswith("etc/passwd")):
            return self._send(200, "root:x:0:0:root:/root:/bin/bash\n")
        self._send(200, "")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")
        m = re.search(r'filename="/(?:\.\./)+([\w.]+)"\r\n.*?\r\n\r\n(.*?)\r\n--', body, re.S)
        if self.path != "/feed/UploadFile.do;.js.jsp" or MODE not in ("vuln", "norun") or not m:
            return self._send(200, "upload refused")
        if MODE == "vuln":
            UPLOADS["/" + m[1]] = m[2]
        self._send(200, "file uploaded successfully")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
