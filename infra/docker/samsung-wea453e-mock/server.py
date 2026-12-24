#!/usr/bin/env python3
"""Samsung WEA453e mock (CVE-2025-34068).

No shell runs: only the scanner's `expr ... | dd of=` and `busybox rm -f` are emulated.
vuln     the download handler runs command1 without authentication.
patched  firmware 5.2.4.T1: the handler requires a login.
reflect  returns the command text without running it (must stay clean).
other    another product exposing the same handler (must get no command).
"""
import os
import re
from urllib.parse import unquote
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("WEA453E_MODE", "patched")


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

    files = {}

    def do_GET(self):
        title = "Router" if MODE == "other" else "Samsung WLAN AP"
        self._send(200, "<html><head><title>%s</title></head></html>" % title)

    def do_POST(self):
        body = self._body()
        if not self.path.startswith("/(download)/tmp/"):
            return self._send(404, "Not found")
        if MODE == "patched":
            return self._send(401, "Unauthorized")
        path = self.path[len("/(download)"):]
        cmd = unquote(body[len("command1="):]) if body.startswith("command1=") else ""
        if MODE == "reflect":
            return self._send(200, cmd, "text/plain")
        m = re.fullmatch(r"shell:expr (\d+) \+ (\d+) \| dd of=(/tmp/noctis\w+\.txt)", cmd)
        if m:
            self.files[m.group(3)] = "%d\n" % (int(m.group(1)) + int(m.group(2)))
        rm = re.fullmatch(r"shell:busybox rm -f (/tmp/noctis\w+\.txt)", cmd)
        if rm:
            self.files.pop(rm.group(1), None)
            return self._send(200, "", "text/plain")
        if path not in self.files:
            return self._send(404, "Not found")
        self._send(200, self.files[path], "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
