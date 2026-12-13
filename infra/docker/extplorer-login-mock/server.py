#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

PAGE = "<html><head><title>My Site - eXtplorer</title></head><body>eXtplorer</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, cookies=()):
        body = body.encode()
        self.send_response(code)
        for c in cookies:
            self.send_header("Set-Cookie", c)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.split("?")[0] == "/index.php":
            self._send(200, PAGE, ["eXtplorer=abc123def; path=/"])
        else:
            self._send(404, "Not found")

    def do_POST(self):
        mode = os.environ.get("EXTPLORER_MODE", "patched")
        n = int(self.headers.get("Content-Length", "0"))
        q = parse_qs(self.rfile.read(n).decode(), keep_blank_values=True)
        if self.path.split("?")[0] != "/index.php" or q.get("action") != ["login"]:
            self._send(404, "Not found")
            return
        arr = "password[]" in q
        ok = mode == "always" or (mode == "vuln" and q.get("username") == ["admin"] and arr)
        if ok:
            self._send(200, "{success:true, message:'Login successful!'}")
        else:
            self._send(200, "{success:false, message:'Login failed'}")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
