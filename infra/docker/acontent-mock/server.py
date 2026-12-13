#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

# ACONTENT_MODE: vuln (XSS + SQLi), vuln_sqli (SQLi only), vuln_xss (XSS only), patched,
# echo (reflects the whole query string everywhere and always prints the SQL error), nogate
MODE = os.environ.get("ACONTENT_MODE", "patched")
DIR = os.environ.get("ACONTENT_DIR", "").rstrip("/")
XSS = MODE in ("vuln", "vuln_xss")
SQLI = MODE in ("vuln", "vuln_sqli")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        q = parse_qs(u.query, keep_blank_values=True)
        if u.path == DIR + "/home/index.php":
            return self._send(200, "<html><a>x</a>" + ("" if MODE == "nogate" else ">AContent Handbook< >AContent</") + "</html>")
        if MODE == "echo" and u.path.startswith(DIR + "/documentation/"):
            raw = "&".join(v for vs in q.values() for v in vs)
            return self._send(200, "<html>" + raw + " You have an error in your SQL syntax; </html>")
        if u.path == DIR + "/documentation/frame_header.php":
            p = (q.get("p") or [""])[0]
            return self._send(200, "<html>" + (p if XSS else p.replace("<", "&lt;").replace(">", "&gt;")) + "</html>")
        if u.path == DIR + "/documentation/search.php":
            v = (q.get("query") or [""])[0]
            if SQLI and "'" in v:
                return self._send(200, "<html>You have an error in your SQL syntax; check the manual</html>")
            return self._send(200, "<html>No results</html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
