#!/usr/bin/env python3
"""WSO2 Identity Server registration completion page (CVE-2025-0209).

WSO2_MODE: vuln (value written as sent), patched (quotes escaped as in fixed releases), echo (a server reflecting
the query in any page, outside the maskEmail() script).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("WSO2_MODE", "patched")
PAGE = "/accountrecoveryendpoint/self-registration-complete.jsp"


def js_string(value):
    return value.replace("\\", "\\\\").replace("'", "\\x27").replace('"', "\\x22")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html;charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        email = parse_qs(url.query).get("http://wso2.org/claims/emailaddress", [""])[0]
        if MODE == "echo":
            self._send(200, "<html><body>" + email + html.escape(self.path) + "</body></html>")
        elif url.path == PAGE:
            value = email if MODE == "vuln" else js_string(email)
            self._send(200, "<html><head><title>WSO2 Identity Server</title><script>function maskEmail(email) {}"
                       "</script></head><body><script>maskEmail('" + value + "');</script></body></html>")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
