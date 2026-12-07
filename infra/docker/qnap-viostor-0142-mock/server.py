#!/usr/bin/env python3
# QNAP VioStor mock: create_user.cgi behind Basic auth.
# Vuln: guest:guest accepted (hard-coded account). Patched: only an unknown admin password works.
# VIOSTOR_MODE=openall serves 200 to anything (negative: control login must not be refused).
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("VIOSTOR_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Server", "http server")
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.split("?")[0] != "/cgi-bin/create_user.cgi":
            return self._send(404, "Not found")
        if MODE == "openall":
            return self._send(200, "<html>create user</html>")
        auth = self.headers.get("Authorization", "")
        ok = False
        if auth.startswith("Basic "):
            try:
                ok = base64.b64decode(auth[6:]).decode() == "guest:guest"
            except Exception:
                ok = False
        if MODE == "vuln" and ok:
            return self._send(200, "<html>create user</html>")
        self._send(401, "Unauthorized", {"WWW-Authenticate": 'Basic realm="VioStor"'})

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
