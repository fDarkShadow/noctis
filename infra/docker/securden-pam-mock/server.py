#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

VULN_MODE = os.environ.get("SECURDEN_MODE", "patched") == "vuln"
DATE = '{"current_date":"24/12/2026","date_format":"dd/mm/yyyy"}'
# the product suffixes its cookie names with digits
SESSION = "securdensession3343397054341963=noctismocksession"
POST = "securdenpost5247733551422291=mockpost"
# MOCK_VARIANT=catch_all: every path answers like the date helper
CATCH_ALL = os.environ.get("MOCK_VARIANT") == "catch_all"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _form(self):
        length = int(self.headers.get("Content-Length") or 0)
        return parse_qs(self.rfile.read(length).decode("latin-1"))

    def do_GET(self):
        cookie = self.headers.get("Cookie") or ""
        if CATCH_ALL:
            self._send(200, DATE, "application/json", [("Set-Cookie", "securdensession1=x; Path=/")])
        elif self.path == "/thirdparty-access":
            headers = [("Location", "/")]
            if VULN_MODE:
                headers.append(("Set-Cookie", SESSION + "; HttpOnly; Path=/"))
            self._send(302, "", headers=headers)
        elif self.path == "/get_csrf_token" and VULN_MODE and SESSION in cookie:
            self._send(200, '{"token":"mocktoken"}', "application/json",
                       [("Set-Cookie", POST + "; Path=/")])
        elif self.path == "/get_date_picker_format" and VULN_MODE and POST in cookie:
            self._send(200, DATE, "application/json")
        elif self.path == "/":
            self._send(200, "<html><head><title>Securden Unified PAM</title></head><body>Login</body></html>")
        else:
            self._send(401, "Unauthorized", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
