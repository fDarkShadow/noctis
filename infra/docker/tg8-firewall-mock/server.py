#!/usr/bin/env python3
"""TG8 Firewall mock (CVE-2021-4470, CVE-2021-4471).

MOCK_MODE: vuln | patched | nolisting (files served, no index) | echo (reflects the request) |
catchall (answers 200 to every path)."""
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("MOCK_MODE") or os.environ.get("TG8_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", head=False):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if not head:
            self.wfile.write(body)

    LOGIN = "<script>var cmd = 'sudo /home/TG8/v3/syscmd/check_gui_login.sh ' + username;</script>"

    def _get(self, head=False):
        path = urlsplit(self.path).path
        if MODE == "catchall":
            self._send(200, "<title>Index of /data</title>" if path == "/data/" else self.LOGIN, head=head)
        elif path == "/admin/index.php":
            self._send(200, self.LOGIN, head=head)
        elif path == "/data/" and MODE == "vuln":
            self._send(200, '<h1>Index of /data</h1><a href="r-341.tg">r-341.tg</a> <a href="w-341.tg">w-341.tg</a>', head=head)
        elif path in ("/data/r-341.tg", "/data/w-341.tg") and MODE in ("vuln", "nolisting"):
            self._send(200, "user:secret", "text/plain", head=head)
        elif path.startswith("/data/") and MODE == "patched":
            self._send(403, "Forbidden", head=head)
        else:
            self._send(404, "Not found", head=head)

    def do_GET(self):
        self._get()

    def do_HEAD(self):
        self._get(head=True)

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if MODE == "echo":
            self._send(200, data)
            return
        cmd = parse_qs(data).get("syscmd", [""])[0]
        m = re.fullmatch(r"echo NOCTIS\$\(\((\d+)\*(\d+)\)\)", cmd)
        if self.path == "/admin/runphpcmd.php" and MODE in ("vuln", "nolisting") and m:
            self._send(200, '["NOCTIS%d"]' % (int(m[1]) * int(m[2])), "application/json")
        else:
            self._send(403, "Forbidden")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
