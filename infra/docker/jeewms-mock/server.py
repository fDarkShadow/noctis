#!/usr/bin/env python3
"""JeeWMS mock: systemController/showOrDownByurl.do (CVE-2021-48015)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

# vuln: dbPath is appended as is. patched: ".." is removed. everywhere: every dbPath returns passwd.
MODE = os.environ.get("JEEWMS_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/bash\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "image/jpeg;charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/loginController.do":
            return self._send(200, '<script src="plug-in/login/js/iphone.check.js"></script>')
        if url.path != "/systemController/showOrDownByurl.do":
            return self._send(404, "Not Found")
        db_path = parse_qs(url.query).get("dbPath", [""])[0]
        if MODE == "everywhere" or (MODE == "vuln" and db_path.endswith("../etc/passwd")):
            return self._send(200, PASSWD)
        self._send(200, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
