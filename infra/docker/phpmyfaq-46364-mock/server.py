#!/usr/bin/env python3
"""phpMyFAQ captcha mock (CVE-2026-46364). vuln / vuln_pgsql run the User-Agent as SQL, patched escapes it, echo reflects it."""
import os
import html
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

MODE = os.environ.get("PMF46364_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.headers.get("User-Agent") is None:
            # Real phpMyFAQ 3.1+ fails with a TypeError on such a request.
            return self._send(500, "Internal Server Error")
        ua = self.headers.get("User-Agent", "")
        if self.path != "/api/captcha":
            return self._send(404, "Not found")
        if MODE == "echo":
            return self._send(200, "<p>You have an error near '" + html.escape(ua, quote=False) + "'</p>")
        my = re.search(r"EXTRACTVALUE\(1,CONCAT\(0x7e,(\d+)\*(\d+)\)\)", ua)
        pg = re.search(r"CAST\('~'\|\|CAST\((\d+)\*(\d+) AS TEXT\) AS INTEGER\)", ua)
        if MODE == "vuln" and "'" in ua:
            if my:
                return self._send(200, "XPATH syntax error: '~%d'" % (int(my[1]) * int(my[2])))
            return self._send(200, "You have an error in your SQL syntax")
        if MODE == "vuln_pgsql" and "'" in ua:
            if pg:
                msg = 'Warning: pg_query(): Query failed: ERROR:  invalid input syntax for type integer: "~%d"'
                return self._send(200, msg % (int(pg[1]) * int(pg[2])))
            return self._send(500, "Warning: pg_query(): Query failed: ERROR:  syntax error")
        self._send(200, b"\xff\xd8\xff\xe0noctis-mock-jpeg\xff\xd9", "image/jpeg")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
