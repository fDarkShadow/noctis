#!/usr/bin/env python3
"""Electrolink transmitter web login script."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("ELECTROLINK_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html", headers=()):
        data = body.encode()
        self.send_response(code)
        for key, value in headers:
            self.send_header(key, value)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        head = ("function verifica() {\n var user = document.getElementById('user').value;\n"
                " var password = document.getElementById('password').value;\n")
        tail = (" SetCookie('Login','OK',exp);\n window.location.replace(\"FrameSetCore.html\");\n }\n}\n")
        written_in = head + " if(user=='mockuser' && password=='mockpass'){\n" + tail
        server_side = head + " if(checkOnServer(user, password)){\n" + tail
        form = ('<html><body style="margin:100px"><form method=post action="/upload" '
                'enctype="multipart/form-data"><b>MPFS Image Upload</b><p><input type=file name=i size=40> '
                '&nbsp; <input type=submit value="Upload"></form></body></html>')
        if MODE == "catchall_form" and self.path != "/controlloLogin.js":
            self._send(200, form)
        elif MODE == "catchall":
            self._send(200, written_in, "application/javascript")
        elif self.path == "/upload" and MODE in ("vuln", "generic"):
            self._send(200, form)
        elif self.path == "/upload":
            self._send(401, "Unauthorized")
        elif self.path != "/controlloLogin.js" or MODE == "generic":
            self._send(404, "Not found")
        else:
            self._send(200, written_in if MODE == "vuln" else server_side, "application/javascript")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
