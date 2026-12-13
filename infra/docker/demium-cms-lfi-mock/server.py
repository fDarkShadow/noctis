#!/usr/bin/env python3
"""Demium CMS urheber.php LFI mock. DM_MODE: vuln (name=../ path read, NUL ends it), patched (name checked),
echo (canned passwd line for every name -> absent-file control suppresses)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, unquote
from mocklib import serve

MODE = os.environ.get("DM_MODE", "patched")
FILES = {"/etc/passwd": b"root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n",
         "/windows/win.ini": b"; for 16-bit app support\n[fonts]\n[extensions]\n"}
HOME = b"<html><head><title>Demium CMS</title></head><body>Demium CMS home</body></html>"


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
        if u.path in ("/demium/", "/demium/index.php"):
            return self._send(200, HOME)
        if u.path != "/demium/urheber.php":
            return self._send(404, b"Not found")
        name = ""
        for kv in u.query.split("&"):
            if kv.startswith("name="):
                name = unquote(kv[5:])
        name = name.split("\x00")[0]
        target = "/" + name.replace("../", "").lstrip("/")
        if MODE == "echo":
            return self._send(200, FILES["/etc/passwd"])
        if MODE == "vuln" and target in FILES:
            return self._send(200, FILES[target])
        self._send(200, b"<html><body>Demium CMS</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
