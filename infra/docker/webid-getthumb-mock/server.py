#!/usr/bin/env python3
"""WeBid getthumb.php w file disclosure mock. WG_MODE: vuln (w=../ path read, NUL ends it), patched (w checked),
echo (canned passwd line for every name -> absent-file control suppresses)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, unquote
from mocklib import serve

MODE = os.environ.get("WG_MODE", "patched")
FILES = {"/etc/passwd": b"root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n",
         "/windows/win.ini": b"; for 16-bit app support\n[fonts]\n[extensions]\n"}
HOME = b"<html><head><title>WeBid</title></head><body>WeBid auctions</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body=b""):
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path == "/webid/index.php":
            return self._send(200, HOME)
        if u.path != "/webid/getthumb.php":
            return self._send(404, b"Not found")
        name = ""
        for kv in u.query.split("&"):
            if kv.startswith("w="):
                name = unquote(kv[2:])
        if not name:
            return self._send(200, HOME)
        name = name.split("\x00")[0]
        target = "/" + name.replace("../", "").lstrip("/")
        if MODE == "echo":
            return self._send(200, FILES["/etc/passwd"])
        if MODE == "vuln" and target in FILES:
            return self._send(200, FILES[target])
        self._send(200, b"")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
