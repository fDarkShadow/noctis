#!/usr/bin/env python3
import os
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

# ARTICLE_MODE: vuln (XSS + SQLi), vuln_sqli (SQLi only), vuln_xss (XSS only), patched,
# echo (reflects the whole query string and always prints the SQL error), nogate
MODE = os.environ.get("ARTICLE_MODE", "patched")
DIR = os.environ.get("ARTICLE_DIR", "").rstrip("/")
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
        if u.path == DIR + "/upload/index.php":
            return self._send(200, "<html><title>x</title></html>" if MODE == "nogate" else
                              "<html>>Article Script</ >Most Viewed >All Categories< >Submit Articles<</html>")
        if u.path == DIR + "/upload/search.php":
            if MODE == "echo":
                raw = "&".join(v for vs in q.values() for v in vs)
                return self._send(200, "<html>" + raw + " You have an error in your SQL syntax; </html>")
            s = (q.get("s") or [""])[0]
            if SQLI and "'" in s:
                return self._send(200, "<html>You have an error in your SQL syntax; check the manual</html>")
            return self._send(200, "<html>Results for: " + (s if XSS else escape(s)) + "</html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
