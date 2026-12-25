#!/usr/bin/env python3
"""Hospital Management System jQuery File Upload handler. Modes: vuln, patched (handler removed), noexec, blocked (500 on the file)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import re
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("HMS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace")

FILES = {}
BASE = "/vendor/jquery-file-upload/server/php/"


class HMS(Handler):
    def do_GET(self):
        if self.path == "/index.php":
            self._send(200, '<title>HMS</title><h4>GLOBAL HOSPITALS</h4><form method="post" action="func2.php"></form>')
        elif self.path.startswith(BASE + "files/") and self.path[len(BASE) + 6:] in FILES:
            name = self.path[len(BASE) + 6:]
            src = FILES[name]
            m = re.search(r"'NOCTIS'\.\((\d+)\*(\d+)\)", src)
            if MODE == "vuln" and m:
                del FILES[name]
                self._send(200, "NOCTIS%dEND" % (int(m.group(1)) * int(m.group(2))))
            else:
                self._send(500 if MODE == "blocked" else 200, src, "application/octet-stream")
        else:
            self._send(404, "Not Found")

    def do_POST(self):
        body = self._body()
        m = re.search(r'name="files\[\]"; filename="([A-Za-z0-9_.]+)"\r\nContent-Type: [^\r]+\r\n\r\n(.*)\r\n--noctisb--', body, re.S)
        if MODE != "patched" and self.path == BASE + "index.php" and m:
            FILES[m.group(1)] = m.group(2)
            self._send(200, json.dumps({"files": [{"name": m.group(1), "url": "http://mock" + BASE + "files/" + m.group(1)}]}), "text/plain")
        else:
            self._send(404, "Not Found")

    def do_DELETE(self):
        url = urlsplit(self.path)
        FILES.pop(parse_qs(url.query).get("file", [""])[0], None)
        self._send(200, "{}", "text/plain")


if __name__ == "__main__":
    serve(HMS, HTTPServer)
