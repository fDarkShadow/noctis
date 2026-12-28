#!/usr/bin/env python3
"""ZZCMS login page (CVE-2024-43009) and message form handler (CVE-2024-43005). ZZCMS_MODE: vuln, patched
(Referer encoded), subdir (installed under /zzcms), echo (a server that echoes the Referer), other."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("ZZCMS_MODE", "patched")
PREFIX = "/zzcms" if MODE == "subdir" else ""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _referer(self):
        ref = self.headers.get("Referer", "")
        return html.escape(ref) if MODE == "patched" else ref

    def do_GET(self):
        if MODE == "echo":
            return self._send(200, "<p>You came from " + self._referer() + "</p>")
        if MODE == "other" or self.path != PREFIX + "/user/login.php":
            return self._send(404, "Not found")
        self._send(200, f'''<!DOCTYPE html><html><body>
<form action="logincheck.php" method="post" name="UserLogin">
<input name="fromurl" type="hidden" value="{self._referer()}" />
</form></body></html>''')

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("utf-8", "replace")
        if MODE == "echo":
            return self.do_GET()
        if MODE == "other" or self.path != PREFIX + "/zhaoshang/dl_liuyan_save.php" or body != "yzm=&name=noctis":
            return self._send(404, "Not found")
        self._send(200, f'''<!DOCTYPE html><div class="main" ><!DOCTYPE html><meta http-equiv='Content-Type' content='text/html; charset=utf-8'><script>alert('联系人只能用中文');parent.location="{self._referer()}";</script>''')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
