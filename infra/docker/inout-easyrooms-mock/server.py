#!/usr/bin/env python3
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("EASYROOMS_MODE", "patched")
HOME = '<html><head><title>Inout EasyRooms</title></head><body><form method="post" action="search/searchdetailed"><input name="location"><input name="numguest"></form></body></html>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if urlsplit(self.path).path in ("/", "/index.php"):
            self._send(200, HOME)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        value = parse_qs(data).get("numguest", [""])[0]
        if urlsplit(self.path).path != "/search/searchdetailed":
            self._send(404, "Not found")
            return
        found = False
        m = re.fullmatch(r"\d+' OR (\d+)=(\d+) -- -", value)
        if MODE == "vuln" and m:
            found = m.group(1) == m.group(2)
        cards = '<img src="uploads/room1.jpg"><img src="uploads/room2.jpg">' if found else "<p>No rooms found</p>"
        self._send(200, "<html><body>" + cards + "</body></html>")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
