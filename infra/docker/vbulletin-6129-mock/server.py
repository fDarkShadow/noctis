#!/usr/bin/env python3
"""Mock for CVE-2013-6129 (vBulletin install/upgrade.php left reachable)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("VBULLETIN_6129_MODE", "patched")
# vuln: upgrade script served under /install/ (4.x); vuln_core: under /core/install/ (5.x);
# decoy: vBulletin page without the customer number form; patched: install dir removed.
UPGRADE = ('<html><head><title>vBulletin 4.1.12 Upgrade System</title></head><body>'
           '<form action="upgrade.php" method="post"><label>Customer Number<'
           '/label><input name="customerid"></form></body></html>')
DECOY = '<html><head><title>vBulletin Forum</title></head><body>Welcome to the forum.</body></html>'
PATHS = {"vuln": "/install/upgrade.php", "vuln_core": "/core/install/upgrade.php"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = self.path.split("?")[0]
        if MODE in PATHS and p == PATHS[MODE]:
            self._send(200, UPGRADE)
        elif MODE == "decoy" and p == "/install/upgrade.php":
            self._send(200, DECOY)
        elif MODE == "catchall":
            self._send(200, UPGRADE.replace("Customer Number", "Customer Name"))
        else:
            self._send(404, "Not found")

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
