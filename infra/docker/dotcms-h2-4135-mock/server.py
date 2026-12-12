#!/usr/bin/env python3
"""dotCMS categoriesServlet reorder/inode SQL injection mock (H2 database).

The mock never touches a database: it recognises the CASE WHEN (a=b) ... 1/0 expression the feed sends and raises
the division-by-zero error (HTTP 500) only when the condition is false, as an injectable H2 statement would.

DOTCMSH2_MODE:
  vuln     inode is concatenated into the SQL: a false condition raises (500), a true one answers normally
  patched  the value is bound as a parameter: every request answers the same
  echo     honeypot: the reply depends on the query string for every path but the login page is not dotCMS
  other    like vuln but the login page lacks the dotCMS marker
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("DOTCMSH2_MODE", "patched")

COND = re.compile(r"CASE\s+WHEN\s*\(\s*(\d+)\s*=\s*(\d+)\s*\)\s*THEN\s*1\s*ELSE\s*1/0\s*END", re.I)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        qs = parse_qs(parts.query, keep_blank_values=True)
        inode = unquote(qs.get("inode", [""])[0])
        if parts.path == "/application/login/login.html":
            marker = "" if MODE in ("other", "echo") else '<link href="/dotCMS/css/login.css">'
            self._send(200, "<html><head>%s</head><body>Login</body></html>" % marker)
            return
        if parts.path == "/categoriesServlet":
            if MODE in ("vuln", "other"):
                m = COND.search(inode)
                if m and m.group(1) != m.group(2):
                    self._send(500, "<html><body>Division by zero</body></html>")
                    return
            elif MODE == "echo":
                self._send(200, "<html><body>%s</body></html>" % inode)
                return
            self._send(200, "")
            return
        self._send(404, "<html><body>Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
