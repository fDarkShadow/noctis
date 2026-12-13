#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# BRICK_MODE: vuln (config export served), patched (401), reflect (echoes the path in a page
# that never carries the markers), honeypot (answers every path with the config markers).
MODE = os.environ.get("BRICK_MODE", "patched")

CONFIG = "AVI_SERVER_ADDRESS=10.0.0.5\nAVI_USER_ID=admin\nAVI_USER_PASSWORD=x\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = self.path.split("?")[0]
        if MODE == "vuln":
            if p == "/getConfigExportFile.cgi":
                return self._send(200, CONFIG)
        elif MODE == "reflect":
            return self._send(200, "<html>you asked for %s</html>" % p, "text/html")
        elif MODE == "honeypot":
            return self._send(200, CONFIG)
        elif MODE == "patched":
            return self._send(401, "Unauthorized")
        self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
