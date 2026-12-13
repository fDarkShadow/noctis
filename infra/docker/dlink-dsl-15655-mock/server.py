#!/usr/bin/env python3
# Mock for D-Link DSL-2875AL — CVE-2019-15655 unauthenticated /romfile.cfg disclosure.
#   vuln     — /romfile.cfg returns the config (fake credentials)
#   patched  — /romfile.cfg → 404
#   catchall — same config for ANY .cfg path (negative control must reject it)
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("DLINK_DSL_MODE", "patched")
CFG = ("<Entry0>\n<Account>\nusername=admin\nweb_passwd=NoctisFakePw123\n</Account>\n</Entry0>\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = self.path.split("?", 1)[0]
        if p == "/romfile.cfg" and MODE == "vuln":
            self._send(200, CFG, "text/plain")
        elif p.endswith(".cfg") and MODE == "catchall":
            self._send(200, CFG, "text/plain")
        elif p in ("/", "/index.html"):
            self._send(200, "<html><title>DSL-2875AL</title></html>")
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
