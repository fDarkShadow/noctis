#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("KERBEROS_AGENT_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/bash\n"
READ = "/file/../../../../proc/self/cwd/../../etc/passwd"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json", extra=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in extra:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/api/dashboard":
            realm = "other" if MODE == "other" else "kerberosio"
            self._send(401, '{"code":401,"message":"cookie token is empty"}', extra=[("Www-Authenticate", "JWT realm=" + realm)])
        elif self.path.startswith("/file/") and (MODE == "catchall" or (MODE in ("vuln", "other") and self.path == READ)):
            # "catchall": returns the account list whatever is asked; not reported.
            self._send(200, PASSWD, "video/mp4")
        else:
            self._send(404, '{"error":"File not found"}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
