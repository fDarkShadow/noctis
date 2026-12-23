#!/usr/bin/env python3
"""ShareFile Storage Zones Controller /ConfigService/Admin.aspx mock (CVE-2026-2699)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("SHAREFILE_MODE", "patched")
STUB = ('<html><head><title>Object moved</title></head><body>\r\n'
        '<h2>Object moved to <a href="/ConfigService/Login.aspx?callerpage=Admin">here</a>.</h2>\r\n'
        '</body></html>\r\n')
PAGE = ('<!DOCTYPE html>\r\n<html xmlns="http://www.w3.org/1999/xhtml"><head><title>\r\n\tShareFile - Where Companies Connect\r\n'
        '</title></head><body><form method="post" action="./Admin.aspx">\r\n'
        + '<div class="setting"><input type="text" name="noctis_mock" value=""></div>\r\n' * 160
        + '</form></body></html>\r\n')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, location=None):
        body = body.encode()
        self.send_response(code)
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.lower() != "/configservice/admin.aspx" or MODE == "other":
            return self._send(404, "Not Found")
        login = "/ConfigService/Login.aspx?callerpage=Admin"
        if MODE == "vuln":
            return self._send(302, STUB + PAGE, login)
        if MODE == "redirect":
            # A build that ends the response at the redirect: only the stub.
            return self._send(302, STUB, login)
        return self._send(403, "Forbidden")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
