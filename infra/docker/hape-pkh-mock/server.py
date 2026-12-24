#!/usr/bin/env python3
"""HaPe PKH 1.1 mock: lap-peserta-perdesa-pdf.php (CVE-2018-25390), reconstructed from the advisory.

HAPE_MODE=vuln sleeps as asked by SLEEP(n); patched answers at once. MODE=slow delays every request
(a slow server must not be reported), MODE=other answers a non-PDF page.
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from mocklib import serve

VULN = os.environ.get("HAPE_MODE", "patched") == "vuln"
MODE = os.environ.get("MODE", "")
PDF = b"%PDF-1.3\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, data, ct):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        if self.path != "/lap-peserta-perdesa-pdf.php":
            return self._send(404, b"Not found", "text/plain")
        desa = parse_qs(body).get("desa", [""])[0]
        if MODE == "slow":
            time.sleep(6)
        elif VULN:
            m = re.search(r"SLEEP\((\d+)\)", desa)
            if m:
                time.sleep(min(int(m.group(1)), 10))
        if MODE == "other":
            return self._send(200, b"<html>Welcome</html>", "text/html")
        self._send(200, PDF, "application/pdf")

    def do_GET(self):
        self._send(404, b"Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
