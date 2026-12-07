#!/usr/bin/env python3
"""Mock for CVE-2006-6048 — Etomite CMS index.php 'id' SQL injection (error echo).

Etomite builds "... WHERE etomite_site_content.id = '<id>'" and, when the query
fails, prints the statement in the page.

ET_MODE:
  vuln     — id spliced raw; a stray quote breaks the SQL and the statement is printed
  patched  — id escaped (quote -> \\'): the query succeeds, no SQL error printed
  escaped  — TN: statement echoed with the quote escaped by backslash
  escape2  — TN: statement echoed with the quote doubled ('')
  reflect  — TN: reflects the query string only (never prints a site_content statement)
ET_DIR   — serve the application under a sub-directory (e.g. /etomite)
"""
import os
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("ET_MODE", "patched")
BASE = os.environ.get("ET_DIR", "").rstrip("/")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        if url.path not in (BASE + "/index.php", BASE + "/"):
            return self._send(404, "Not found")
        q = urllib.parse.parse_qs(url.query, keep_blank_values=True)
        pid = q.get("id", ["1"])[0]
        if MODE == "reflect":
            return self._send(200, "<html><body>You asked for: " + url.query + "</body></html>")
        if MODE == "vuln" and "'" in pid:
            sql = "SELECT sc.* FROM etomite_site_content sc WHERE etomite_site_content.id = '" + pid + "'"
            return self._send(200, "<html><body><b>Etomite parse error</b><br>"
                              "<span id='sqlHolder'>" + sql + "</span></b></body></html>")
        if MODE in ("escaped", "escape2"):
            esc = pid.replace("'", "\\'" if MODE == "escaped" else "''")
            return self._send(200, "<html><body><b>Etomite parse error</b><br>"
                              "<span id='sqlHolder'>SELECT 1 FROM etomite_site_content WHERE etomite_site_content.id = '" + esc + "'</span></body></html>")
        if MODE == "patched":
            pid = pid.replace("'", "\\'")
        return self._send(200, "<html><body><h1>Etomite</h1><p>Page " + ("1" if pid == "1" else "not found") + "</p></body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
