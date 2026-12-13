#!/usr/bin/env python3
"""Plesk Server Administrator help servlet mock (no CVE).

PLH_MODE
  vuln      /servlet/Help?...&locale=/../../../../../../<file>/00 returns passwd / win.ini / boot.ini content; absent files give 404
  patched   the locale value is rejected (404)
  catchall  every path returns passwd content (the absent-file control must keep it clean)
"""
import os
from urllib.parse import urlsplit, parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("PLH_MODE", "patched")
FILES = {
    "etc/passwd": "root:x:0:0:root:/root:/bin/bash\n",
    "windows/win.ini": "[fonts]\n[extensions]\n",
    "boot.ini": "[boot loader]\ntimeout=30\n",
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "catchall":
            return self._send(200, FILES["etc/passwd"])
        u = urlsplit(self.path)
        if u.path == "/servlet/Help" and MODE == "vuln":
            loc = parse_qs(u.query).get("locale", [""])[0]
            pre = "/../../../../../../"
            if loc.startswith(pre) and loc.endswith("/00"):
                f = loc[len(pre):-3]
                if f in FILES:
                    return self._send(200, FILES[f])
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
