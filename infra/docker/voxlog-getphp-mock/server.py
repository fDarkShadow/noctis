#!/usr/bin/env python3
"""VOXTRONIC Voxlog GET.PHP v parameter file disclosure mock (no CVE).

VX_MODE
  vuln      /voxlog/GET.PHP?v=base64("file=C:/windows/win.ini" | "file=C:/boot.ini") returns the Windows file
  patched   GET.PHP ignores the parameter
  catchall  every path answers 200 with win.ini content (oben.php also carries the title, so the control request is exercised)
"""
import base64
import os
from urllib.parse import urlsplit, parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("VX_MODE", "patched")
FILES = {
    "file=C:/windows/win.ini": "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[files]\r\n",
    "file=C:/boot.ini": "[boot loader]\r\ntimeout=30\r\n",
}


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
        u = urlsplit(self.path)
        if MODE == "catchall":
            title = "<title>voxLog Professional</title>" if u.path.endswith("oben.php") else ""
            self._send(200, title + FILES["file=C:/windows/win.ini"])
        elif u.path == "/voxlog/oben.php":
            self._send(200, "<html><head><title>voxLog Professional</title></head></html>")
        elif u.path == "/voxlog/GET.PHP":
            v = parse_qs(u.query).get("v", [""])[0]
            try:
                want = base64.b64decode(v).decode("latin-1")
            except Exception:
                want = ""
            self._send(200, FILES.get(want, "") if MODE == "vuln" else "")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
