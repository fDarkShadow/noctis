#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("TESTLINK_MODE", "patched")
VARIANT = os.environ.get("MOCK_VARIANT", "")

LOGIN = ('<html><head><title>Login</title></head><body><form action="login.php?viewer=" method="post">'
         '<input name="tl_login" id="tl_login" type="text"><input name="tl_password" id="tl_password" type="password">'
         '</form><span>%s </span></body></html>')
INSTALLER = ('<!DOCTYPE html><head>\n  <title>Testlink %s  Installation procedure</title></head><body>'
             '<a href="installIntro.php?type=new">New installation</a></body>')
LOCKED = '<html><head><title>TestLink Installer - Locked</title></head><body><h1>Locked</h1></body></html>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        version = "1.9.20 [DEV]" if MODE == "vuln" else "1.9.20 [fixed]"
        if VARIANT == "other":
            # Catch-all: the same page, with every marker, on any path.
            return self._send(200, LOGIN % "x" + INSTALLER % "1.9.20")
        if self.path == "/login.php":
            return self._send(200, LOGIN % version)
        if self.path == "/install/index.php":
            if VARIANT == "removed":
                return self._send(404, "Not found")
            if MODE == "vuln":
                return self._send(200, INSTALLER % version)
            return self._send(403, LOCKED)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
