#!/usr/bin/env python3
# Mock of the Axel Technology gstFcgi control interface. MODE: vuln | patched | other.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("AXEL_MODE", "patched")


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

    def _other(self):
        # Another product that answers 200 to every path.
        self._send(200, "<html><title>Router</title><form><input name='PSW' type='password'></form>Welcome</html>")

    def do_GET(self):
        if MODE == "other":
            return self._other()
        self._send(200, "<html><title>Wolf2MS</title></html>")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if MODE == "other":
            return self._other()
        if self.path != "/cgi-bin/gstFcgi.fcgi":
            return self._send(404, "Not found")
        if MODE != "vuln":
            return self._send(401, '{"ERROR": "LOGIN REQUIRED"}', "application/json")
        if body != b'{"LIST":"USERS"}':
            return self._send(500, "unexpected command")
        self._send(200, '{"USERS": [ {"USER":"admin", "SETUP":1, "ADMIN":1, "TUNER1":1, "TUNER2":1, "AUDIO":1} ]}',
                   "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)  # HTTP:80 + HTTPS:443
