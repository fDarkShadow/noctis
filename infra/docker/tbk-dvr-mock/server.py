#!/usr/bin/env python3
"""Mock for TBK DVR-4104 / DVR-4216: CVE-2024-3721 (device.rsp mdc command injection)
and CVE-2018-9995 (uid=admin cookie authentication bypass on the user list).
CVE-2024-3721 Ported from OpenVAS NASL 2024/tbk/gb_dvr_cmd_inj_vuln_apr24_active.nasl (GPL-2.0-only, Greenbone Community Feed)."""
import os, ssl, threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("TBK_MODE", "patched") == "vuln"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        return self.rfile.read(n).decode("utf-8", "replace") if n else ""

    def do_GET(self):
        if self.path == "/login.rsp":
            self._send(200, "<html><body>DVR Login</body></html>", ct="text/html")
        elif VULN_MODE and self.path.startswith("/device.rsp") and "mdc=" in self.path:
            self._send(200, "uid=0(root) gid=0(root) groups=0(root)\n")
        elif self.path.startswith("/device.rsp") and "opt=user" in self.path and "cmd=list" in self.path:
            # CVE-2018-9995: the vulnerable firmware trusts a client-set
            # `Cookie: uid=admin` as an admin session and lists every account
            # with its clear-text password. Patched firmware (and any request
            # without the forged cookie) is refused with an error code.
            cookie = self.headers.get("Cookie", "") or ""
            if VULN_MODE and "uid=admin" in cookie:
                self._send(
                    200,
                    '{"result":0,"list":[{"uid":"admin","pwd":"NoctisMockPw1","role":2,'
                    '"enmac":0,"mac":"00:00:00:00:00:00","playback":4294967295,'
                    '"view":4294967295,"rview":4294967295,"ptz":4294967295,"backup":4294967295,'
                    '"opt":4294967295},{"uid":"user1","pwd":"","role":1,"enmac":0,'
                    '"mac":"00:00:00:00:00:00","playback":0,"view":1,"rview":0,"ptz":0,'
                    '"backup":0,"opt":0}]}',
                    ct="text/plain",
                )
            else:
                self._send(200, '{"result":-1}', ct="text/plain")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
