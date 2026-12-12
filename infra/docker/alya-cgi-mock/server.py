#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        mode = os.environ.get("ALYA_MODE", "patched")
        p = self.path.split("?")[0]
        if mode == "always":
            # catch-all server: 200 for every path
            self._send(200, "<html>welcome</html>")
        elif mode == "vuln" and p == "/cgi-bin/alya.cgi":
            self._send(200, "<html>alya</html>")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
