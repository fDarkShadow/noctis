#!/usr/bin/env python3
"""PHPAuctions viewfaqs.php mock. AUC_MODE: vuln (the 1-column UNION gives the MySQL error), patched (cat cast),
alwayserror (every viewfaqs.php request prints the error -> control suppresses)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("AUC_MODE", "patched")
ERR = b"<html><body>The used SELECT statements have a different number of columns</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path == "/phpauctions/viewfaqs.php":
            v = (parse_qs(u.query).get("cat") or [""])[0]
            if MODE == "alwayserror" or (MODE == "vuln" and "union select" in v.lower()):
                return self._send(200, ERR)
            return self._send(200, b"<html><body>FAQ</body></html>")
        self._send(404, b"Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
