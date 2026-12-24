#!/usr/bin/env python3
"""iStrobe Web user help mock. ISTROBE_MODE: vuln, patched (refuses paths), noexec (stores the page but
serves its source)."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("ISTROBE_MODE", "patched")
FILES = {}
PREFIX = "/istrobe/jsp/userhelp/"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        source = FILES.get(self.path.removeprefix(PREFIX)) if self.path.startswith(PREFIX) else None
        if source is None:
            return self._send(404, "Not found")
        m = re.search(r'out\.print\("NOCTIS"\+\((\d+)L\*(\d+)L\)\)', source)
        if MODE == "noexec" or not m:
            return self._send(200, source, "text/plain")
        if "delete()" in source:
            del FILES[self.path.removeprefix(PREFIX)]
        self._send(200, "NOCTIS%d" % (int(m.group(1)) * int(m.group(2))))

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        form = {k: v[0] for k, v in parse_qs(data).items()}
        name = form.get("fileName", "")
        if self.path == "/istrobe/userHelp/saveUserHelp":
            if MODE != "patched" and name.startswith("../jsp/userhelp/"):
                FILES[name.removeprefix("../jsp/userhelp/")] = form.get("topicText", "")
                return self._send(200, "saved")
            return self._send(400, "invalid file name")
        if self.path == "/istrobe/userHelp/deleteUserHelp":
            FILES.pop(name.removeprefix("../jsp/userhelp/"), None)
            return self._send(200, "deleted")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
