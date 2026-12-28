#!/usr/bin/env python3
import os
import base64
from urllib.parse import parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("BROOK_WEB_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/login":
            name = "brook-web" if MODE != "other" else "proxy-panel"
            self._send(200, '<html><head><meta name="description" content="%s"></head></html>' % name)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode())
        if self.path != "/api/addport":
            return self._send(404, "Not found")
        if MODE == "patched":
            return self._send(401, '{"code": -1, "data": null, "msg": "Login Failed"}', "application/json")
        try:
            values = {}
            for key in ("type", "port", "password", "username", "info"):
                outer = base64.urlsafe_b64decode(form.get(key, [""])[0]).decode()
                salt, raw = outer.split("---YnJvb2std2Vi---")
                assert base64.urlsafe_b64decode(salt) == b"brook-web"
                values[key] = base64.urlsafe_b64decode(raw).decode()
            # like the real handler, port -1 is rejected before anything is written
            assert values["port"] == "-1"
        except Exception:
            return self._send(500, '{"message": "Internal Server Error"}', "application/json")
        self._send(200, '{\n  "code": -1, \n  "data": null, \n  "msg": "Add Port Failed!"\n}\n', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
