#!/usr/bin/env python3
"""Mock of LandChat web/utb_res.php (CVE-2025-29662).

LANDCHAT_MODE  "vuln" runs the command (only "echo X$((a*b))Y" is emulated), "patched" just prints it back
LANDCHAT_DIR   directory LandChat lives under (default "")
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LANDCHAT_MODE", "patched") == "vuln"
DIR = os.environ.get("LANDCHAT_DIR", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path != DIR + "/web/utb_res.php":
            self._send(404, "Not found")
            return
        cmd = parse_qs(url.query).get("c", [""])[0]
        out = cmd
        m = re.fullmatch(r"echo (\w*)\$\(\((\d+)\*(\d+)\)\)(\w*)", cmd)
        if VULN and m:
            out = "%s%d%s\n" % (m[1], int(m[2]) * int(m[3]), m[4])
        self._send(200, "<h2>上传成功!</h2><p>图片url: <a href='%s' target='_blank'>%s</a></p>" % (out, out))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
