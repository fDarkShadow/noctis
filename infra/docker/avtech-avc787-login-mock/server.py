#!/usr/bin/env python3
"""AVTech AVC 787 DVR mock — login form posted to /home.cgi (Video Web Server) or /home.htm (SQ_Webcam).

AVC787_MODE:
  vuln     admin/admin accepted on /home.cgi, any other login gets the login page
  patched  default password changed (every login the scanner sends is refused)
  always   every POST returns the Video Web Server page (must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("AVC787_MODE", "patched")
OK = "<html><head><title>--- Video Web Server ---</title></head><body>live</body></html>"
LOGIN = "<html><body><form>login</form></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(200, LOGIN)

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        q = parse_qs(self.rfile.read(n).decode())
        if self.path not in ("/home.cgi", "/home.htm"):
            return self._send(404, "Not found")
        if MODE == "always":
            return self._send(200, OK)
        good = q.get("username") == ["admin"] and q.get("password") == ["admin"]
        if MODE == "vuln" and good and self.path == "/home.cgi" and "url" in q:
            return self._send(200, OK)
        self._send(200, LOGIN)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
