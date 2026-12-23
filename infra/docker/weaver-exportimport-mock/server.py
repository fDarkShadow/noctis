#!/usr/bin/env python3
# Weaver E-cology /page/exportImport/uploadOperation.jsp (CVE-2021-48023).
# ECOLOGY_MODE: vuln | patched (upload refused) | noexec (stored, not run) | other
import os
import re
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("ECOLOGY_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    files = {}

    def do_GET(self):
        if MODE == "other":
            return self._send(404, "Not Found")
        if self.path == "/page/exportImport/uploadOperation.jsp":
            return self._send(200, "")
        name = self.path.rsplit("/", 1)[-1]
        if self.path.startswith("/page/exportImport/fileTransfer/") and name in self.files:
            body = self.files[name]
            if MODE == "noexec":
                return self._send(200, body, "text/plain")
            m = re.search(r'out\.print\("noctis"\+\((\d+)\*(\d+)\)\+"([0-9a-f]+)"\)', body)
            if m:
                del self.files[name]
                return self._send(200, "noctis%d%s" % (int(m[1]) * int(m[2]), m[3]))
        self._send(404, "Not Found")

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        if MODE in ("vuln", "noexec") and self.path == "/page/exportImport/uploadOperation.jsp":
            m = re.search(r'name="file"; filename="(noctis[0-9a-f]+\.jsp)".*?\r\n\r\n(.*?)\r\n--',
                          data, re.S)
            if m:
                self.files[m[1]] = m[2]
            return self._send(200, "")
        self._send(403, "Forbidden")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
