#!/usr/bin/env python3
# Uebimiau Webmail mock for CVE-2009-3199 (admin.ucf credential file disclosure).
# vuln: serves inc/database/system_admin/admin.ucf ("admin:<md5>") under UEBI_DIR.
# patched: the database directory is denied (403).
# blanket (UEBI_MODE=blanket): answers every path with a hash-looking line (honeypot).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("UEBI_MODE", "patched")
DIR = os.environ.get("UEBI_DIR", "/uebimiau")
LINE = "admin:5f4dcc3b5aa765d61d8327deb882cf99\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = self.path.split("?")[0]
        if MODE == "blanket":
            self._send(200, LINE)
        elif MODE == "vuln" and p == DIR + "/inc/database/system_admin/admin.ucf":
            self._send(200, LINE)
        elif "/inc/database/" in p:
            self._send(403, "Forbidden")
        else:
            self._send(404, "Not found")

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
