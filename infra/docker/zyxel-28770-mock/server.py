#!/usr/bin/env python3
"""Zyxel zhttpd Export_Log mock (CVE-2023-28770).

ZYXEL_MODE:
  vuln     - /Export_Log?<absolute path> streams that file without authentication
             (pre-V5.17(ABYO.1)C0 zhttpd). Unknown files -> 404.
  patched  - /Export_Log needs a session: unauthenticated callers are redirected
             to the login page.
  blanket  - honeypot-like responder: every request returns the same passwd file
             (the feed's absent-file control must suppress the finding).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("ZYXEL_MODE", "patched")

# Shape of a ZCFG-based Zyxel CPE /etc/passwd: the admin accounts carry uid 0.
PASSWD = (
    "supervisor:$1$NoctisMk$Zm9vYmFyYmF6cXV4c2Vj:0:0:Administrator:/home/supervisor:/bin/sh\n"
    "admin:$1$NoctisMk$YWRtaW5hZG1pbmFkbWlu:0:0:Administrator:/home/admin:/bin/sh\n"
    "nobody:x:99:99:nobody:/nonexistent:/bin/false\n"
)
FILES = {
    "/etc/passwd": PASSWD,
    "/data/zcfg_config.json": '{"DeviceInfo":{"ModelName":"DX5401-B0"}}\n',
}
LOGIN_PAGE = "<html><head><title>Zyxel</title></head><body>Login</body></html>"


class Handler(BaseHTTPRequestHandler):
    server_version = "zhttpd"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if MODE == "blanket":
            self._send(200, PASSWD, "application/octet-stream")
            return
        if path == "/Export_Log":
            if MODE == "vuln":
                data = FILES.get(query)
                if data is None:
                    self._send(404, "Not Found")
                else:
                    self._send(200, data, "application/octet-stream",
                               {"Content-Disposition": "attachment; filename=\"log\""})
                return
            self._send(302, "", extra={"Location": "/login"})
            return
        if path in ("/", "/login"):
            self._send(200, LOGIN_PAGE)
            return
        self._send(404, "Not Found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
