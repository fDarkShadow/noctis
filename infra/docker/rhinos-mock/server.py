#!/usr/bin/env python3
"""RhinOS gradient.php tam directory traversal mock (no CVE).

GET <dir>/admin/lib/gradient/gradient.php?tam=..%2f..%2f..%2f<file>%00   (dir: "", /rhinos, /rhinos-es-3.0)

RHINOS_MODE
  vuln     /etc/passwd and boot.ini are printed, other files give a blank page
  patched  the tam value is ignored: blank page
  blanket  honeypot: every gradient.php request prints both files
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("RHINOS_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/sh\ndaemon:x:1:1:daemon:/usr/sbin:/bin/false\n"
BOOT = "[boot loader]\ntimeout=30\ndefault=multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS\n"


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
        for b in ("/rhinos-es-3.0", "/rhinos"):
            if path.startswith(b + "/"):
                path = path[len(b):]
        if path != "/admin/lib/gradient/gradient.php":
            return self._send(404, "Not found")
        module = unquote((parse_qs(u.query, keep_blank_values=True).get("tam") or [""])[0])
        module = module.split("\x00")[0]
        out = ""
        if MODE == "blanket":
            out = PASSWD + BOOT
        elif MODE == "vuln" and module.startswith("../"):
            if module.endswith("etc/passwd"):
                out = PASSWD
            elif module.endswith("boot.ini"):
                out = BOOT
        self._send(200, "<pre>" + out + "</pre>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
