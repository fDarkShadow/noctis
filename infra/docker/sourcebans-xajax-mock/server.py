#!/usr/bin/env python3
"""SourceBans xajax RefreshServer mock. SB_MODE: vuln (a quote in xajaxargs[] gives the MySQL error), patched (argument cast),
alwayserror (every RefreshServer call prints the error -> control suppresses)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("SB_MODE", "patched")
HOME = b"<html><body>Powered by >SourceBans<</body></html>"
ERR = (b"<html><body>You have an error in your SQL syntax; check the manual that "
       b"corresponds to your MySQL server version for the right syntax to use near ''1''' at line 1<br>SQL Query type: SELECT</body></html>")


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
        if u.path == "/index.php" and (parse_qs(u.query).get("xajax") or [""])[0] == "RefreshServer":
            v = (parse_qs(u.query).get("xajaxargs[]") or [""])[0]
            if MODE == "alwayserror" or (MODE == "vuln" and "'" in v):
                return self._send(200, ERR)
            return self._send(200, b"<html><body>Server refreshed</body></html>")
        if u.path == "/index.php":
            return self._send(200, HOME)
        self._send(404, b"Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
