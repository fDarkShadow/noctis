#!/usr/bin/env python3
"""WordPress Paid Memberships Pro memberslist-csv.php disclosure mock (no CVE).

PMP_MODE
  vuln      /wp-content/plugins/paid-memberships-pro/adminpages/memberslist-csv.php returns the members CSV header
  patched   the script answers 403
  catchall  every path returns the CSV columns (the absent-script control must keep it clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("PMP_MODE", "patched")
CSV = "id,username,firstname,lastname,address1,city,zipcode\n1,alice,Alice,Smith,1 Main St,Town,12345\n"
PATH = "/wp-content/plugins/paid-memberships-pro/adminpages/memberslist-csv.php"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/csv")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "catchall":
            return self._send(200, CSV)
        if self.path == PATH:
            return self._send(200, CSV) if MODE == "vuln" else self._send(403, "Forbidden")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
