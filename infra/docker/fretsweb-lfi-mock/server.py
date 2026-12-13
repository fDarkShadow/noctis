#!/usr/bin/env python3
"""Fretsweb charts.php mock. FRETS_MODE: vuln (language param includes files, %00 cuts the suffix), patched
(language checked), honeypot (any traversal returns a passwd line)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, unquote_to_bytes
from mocklib import serve

MODE = os.environ.get("FRETS_MODE", "patched")
FILES = {"etc/passwd": b"root:x:0:0:root:/root:/bin/bash\nbin:x:1:1:bin:/bin:/sbin/nologin\n",
         "windows/win.ini": b"; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path != "/fretsweb/charts.php":
            return self._send(404, b"Not found")
        lang = b""
        for kv in u.query.split("&"):
            if kv.startswith("language="):
                lang = unquote_to_bytes(kv[len("language="):])
        page = b"<html><body>Frets on Fire charts</body></html>"
        if MODE == "honeypot" and b"../" in lang:
            return self._send(200, FILES["etc/passwd"])
        if MODE == "vuln" and b"../" in lang:
            path = lang.split(b"\0")[0].decode("latin-1")
            key = path.replace("../", "")
            if key in FILES:
                return self._send(200, FILES[key])
            return self._send(200, page + b"<b>Warning</b>: include(" + key.encode() + b"): failed to open stream")
        self._send(200, page)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
