#!/usr/bin/env python3
# Mock of MedDream PACS downloadZip.php (CVE-2025-53516, TALOS-2025-2254). MOCK_MODE: vuln, patched (escaped),
# plain (raw reflection served as text/plain), other (catch-all echoing the query). MOCK_DIR: directory of the script.
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")
DIR = os.environ.get("MOCK_DIR", "/Pacs")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        seq = parse_qs(url.query).get("seq", [""])[0]
        if MODE == "other":
            return self._send(200, "<html><body>You asked for " + seq + "</body></html>")
        if url.path != DIR + "/downloadZip.php":
            return self._send(404, "Not found")
        if MODE == "patched":
            seq = html.escape(seq)
        ct = "text/plain" if MODE == "plain" else "text/html; charset=UTF-8"
        return self._send(200, f"Download sequence [{seq}] not found!", ct)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
