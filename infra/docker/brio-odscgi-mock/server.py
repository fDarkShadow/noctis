#!/usr/bin/env python3
"""Brio ods-cgi/odscgi HTMLFile traversal mock (no CVE).

GET <dir>/ods-cgi/odscgi?HTMLFile=../../../<file>   (dir: "", /cgi-bin)

BRIO_MODE
  vuln     /etc/passwd, /boot.ini and /windows/win.ini are printed, other files give a blank page
  patched  HTMLFile is ignored: blank page
  blanket  honeypot: every request prints the files
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("BRIO_MODE", "patched")
FILES = {
    "/etc/passwd": "root:x:0:0:root:/root:/bin/sh\ndaemon:x:1:1:daemon:/usr/sbin:/bin/false\n",
    "/boot.ini": "[boot loader]\ntimeout=30\n",
    "/windows/win.ini": "; for 16-bit app support\n[fonts]\n",
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        path = u.path
        for b in ("/cgi-bin",):
            if path.startswith(b + "/"):
                path = path[len(b):]
        if path != "/ods-cgi/odscgi":
            return self._send(404, "Not found")
        cp = unquote((parse_qs(u.query, keep_blank_values=True).get("HTMLFile") or [""])[0])
        out = ""
        up = cp.startswith("../")
        cp = "/" + cp.lstrip("./")
        if MODE == "blanket":
            out = "".join(FILES.values())
        elif MODE == "vuln" and up:
            out = FILES.get(cp, "")
        self._send(200, "<html>" + out + "</html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
