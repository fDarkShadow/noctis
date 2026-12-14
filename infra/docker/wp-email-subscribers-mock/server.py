#!/usr/bin/env python3
"""Email Subscribers mock — POST /wordpress/?es=export with option=view_all_subscribers returns a CSV attachment.

WES_MODE:
  vuln     the export is served to anyone
  patched  the export requires login (302 to wp-login.php)
  always   every request returns the CSV attachment (honeypot, must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("WES_MODE", "patched")
CSV = '"Email","Name","Status","Created","EmailGroup"\r\n"a@example.com","Alice","Confirmed","2018-01-01","Public"\r\n'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _csv(self):
        body = CSV.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/csv")
        self.send_header("Content-Disposition", "attachment; filename=email-subscribers-2018.csv")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _plain(self, code, text):
        body = text.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "always":
            return self._csv()
        self._plain(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        data = self.rfile.read(n).decode("utf-8", "replace")
        if MODE == "always":
            return self._csv()
        if self.path == "/wordpress/?es=export":
            if MODE == "vuln" and "option=view_all_subscribers" in data:
                return self._csv()
            return self._plain(200, "<html><body>Home</body></html>")
        self._plain(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
