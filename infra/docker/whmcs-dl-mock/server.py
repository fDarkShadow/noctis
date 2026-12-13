#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote
from mocklib import serve

# WHMCS_MODE: vuln (UNION row in id builds the invoice PDF), patched (id is cast to an integer),
# echo (every dl.php request returns a PDF)
MODE = os.environ.get("WHMCS_MODE", "patched")
DIR = os.environ.get("WHMCS_DIR", "").rstrip("/")
PDF = b"%PDF-1.4\n/CreationDate (D:20131201)\n/ViewerPreferences << >>\n%%EOF\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def _send(self, code, body, ct="text/html", extra=None):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = unquote(self.path)
        if p.startswith(DIR + "/dl.php?"):
            q = p.lower()
            if MODE == "echo" or (MODE == "vuln" and "union select" in q):
                return self._send(200, PDF, "application/pdf",
                                  {"Content-Disposition": 'attachment; filename="Invoice-1.pdf"'})
            return self._send(200, b"Invoice not found")
        self._send(404, b"Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
