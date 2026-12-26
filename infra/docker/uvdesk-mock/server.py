#!/usr/bin/env python3
"""UVdesk Community mock: anonymous ticket form and attachment storage (CVE-2024-0916).

UVDESK_MODE=vuln keeps the client file name under /assets/threads/<id>/ and "runs" the
test payload (prints the product, deletes itself); UVDESK_MODE=patched refuses the .php
attachment with a 500, as core-framework 1.1.7 does.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("UVDESK_MODE", "patched")
THREAD_ID = 7
FILES = {}

PAGE = """<!DOCTYPE html>
<html><head><title>Create Ticket</title>
<link rel="stylesheet" href="/bundles/uvdesksupportcenter/css/knowledgebase.css"></head><body>
<form action="/en/customer/create-ticket/" method="post" id="create-ticket-form" enctype="multipart/form-data">
<input name="name"><input name="from">
<select name="type" class="uv-select create-ticket" id="type">
<option value="">Select type</option>
<option value="1" >support</option>
</select>
<input name="subject"><textarea name="reply"></textarea>
<input type="file" name="attachments[]" multiple="multiple">
</form></body></html>
"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, location=None):
        body = body.encode()
        self.send_response(code)
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/en/customer/create-ticket/":
            self._send(200, PAGE)
            return
        out = FILES.pop(self.path, None)
        if out is None:
            self._send(404, "Not Found")
        else:
            self._send(200, out)

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")
        if self.path != "/en/customer/create-ticket/":
            self._send(404, "Not Found")
            return
        name = re.search(r'name="attachments\[\]"; filename="([^"/]+)"', data)
        code = re.search(r"'NOCTIS'\.\((\d+)\*(\d+)\)", data)
        if MODE != "vuln":
            self._send(500, "Invalid file type")
            return
        if name and code:
            product = int(code.group(1)) * int(code.group(2))
            FILES[f"/assets/threads/{THREAD_ID}/{name.group(1)}"] = f"noctis security test\nNOCTIS{product}"
        self._send(302, "", location="/en/")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
