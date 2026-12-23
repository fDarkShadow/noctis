#!/usr/bin/env python3
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("EOFFICE_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    files = {}

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")
        if self.path != "/eoffice10/server/public/iWebOffice2015/OfficeServer.php":
            return self._send(404, "Not Found")
        if not VULN:
            return self._send(200, "")
        name = re.search(r"'FILENAME':'([^']+)'", data)
        content = re.search(r"\r\n\r\n(<\?php.*?)\r\n--", data, re.S)
        if name and content and "'OPTION':'SAVEFILE'" in data:
            Handler.files[name[1]] = content[1]
        self._send(200, "")

    def do_GET(self):
        prefix = "/eoffice10/server/public/iWebOffice2015/Document/"
        name = self.path[len(prefix):] if self.path.startswith(prefix) else ""
        if name not in Handler.files:
            return self._send(404, "Not Found")
        code = Handler.files[name]
        # "noexec": the file is stored and served as text.
        if VARIANT == "noexec":
            return self._send(200, code, "text/plain")
        m = re.search(r"'noctis'\.\((\d+)\*(\d+)\)", code)
        if "unlink(__FILE__)" in code:
            del Handler.files[name]
        self._send(200, "noctis%d" % (int(m[1]) * int(m[2])) if m else "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
