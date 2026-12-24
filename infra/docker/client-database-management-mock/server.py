#!/usr/bin/env python3
"""Client Database Management System mock — CVE-2025-46191 (upload in user_payment_update.php).

CDMS_MODE: vuln (the .php upload is saved and "run": the product is computed and the file deletes
itself), patched (login required: the upload redirects and nothing is stored), echo (the upload is
stored and served as raw source, never run), passwd (catch-all answering every request with the same
page). CDMS_PREFIX: folder the application lives under.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("CDMS_MODE", "patched")
PREFIX = os.environ.get("CDMS_PREFIX", "")
FILES = {}
LOGIN = ("<!DOCTYPE html><html><head><title>Login | Client Database Management</title></head>"
         "<body class=\"hold-transition login-page\"><form></form></body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", location=None):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if MODE == "passwd":
            return self._send(200, "root:x:0:0:root:/root:/bin/bash\n", "text/plain")
        if path == PREFIX + "/index.php":
            return self._send(200, LOGIN)
        name = path[len(PREFIX + "/files/"):] if path.startswith(PREFIX + "/files/") else ""
        if name in FILES:
            src = FILES[name]
            m = re.search(rb"echo 'NOCTIS'\.\((\d+)\*(\d+)\)\.'END'; @unlink\(__FILE__\);", src)
            if MODE == "vuln" and m:
                del FILES[name]
                return self._send(200, "NOCTIS%dEND" % (int(m.group(1)) * int(m.group(2))))
            return self._send(200, src, "text/plain")
        self._send(404, "Not found", "text/plain")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if MODE == "passwd":
            return self.do_GET()
        if self.path.split("?", 1)[0] != PREFIX + "/user_payment_update.php":
            return self._send(404, "Not found", "text/plain")
        if MODE == "patched":
            return self._send(302, "", location=PREFIX + "/index.php")
        m = re.search(rb'name="uploaded_file_cancelled"; filename="([^"/]+)"\r\n[^\r]*\r\n\r\n(.*?)\r\n--',
                      body, re.S)
        if m and b'name="order_status"\r\n\r\nCancelled\r\n' in body:
            FILES[m.group(1).decode()] = m.group(2)
        self._send(200, '{"status":"success"}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
