#!/usr/bin/env python3
"""phpMyAdmin 3.4.0-beta2 index.php mock — 'db' written into an inline script block.

PMA_DB_MODE:
  vuln     — db is placed raw inside the script's JSON (< 3.4.0 beta 3).
  patched  — quotes are backslash-escaped, markup HTML-encoded.
  noform   — not phpMyAdmin (no pma_username field): echoes db raw anywhere.
"""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("PMA_DB_MODE", "patched")


def esc(s):
    return (s.replace("\\", "\\\\").replace("'", "\\'").replace('"', '\\"')
             .replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        path = url.path
        if path.startswith("/phpmyadmin/"):
            path = path[len("/phpmyadmin"):]
        db = parse_qs(url.query, keep_blank_values=True).get("db", [""])[0]
        if MODE == "noform":
            return self._send(200, "<html><body>%s</body></html>" % db)
        if path == "/index.php":
            shown = db if MODE == "vuln" else esc(db)
            return self._send(200, (
                "<html><head><title>phpMyAdmin</title>"
                "<script>PMA_commonParams.setAll({db:\"%s\",token:\"abc\"});</script></head>"
                "<body><form action=\"index.php\" method=\"post\">"
                "<input type=\"text\" name=\"pma_username\" id=\"input_username\"/>"
                "<input type=\"password\" name=\"pma_password\"/></form></body></html>") % shown)
        return self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
