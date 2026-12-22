#!/usr/bin/env python3
"""Grav + Form plugin mock — CVE-2026-42845, markup and replies copied from a
real Grav 1.7.49.5 with Form 9.0.3 / 9.1.0. GRAV_MODE: vuln | patched |
restricted (old plugin, field accepts images only) | random (old plugin,
field with random_name) | noform."""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("GRAV_MODE", "patched")
NONCE = "4a2ec9fe5092fabefd337a06bbc4928f"
HOME = '<html><head><meta name="generator" content="GravCMS" /></head><body><a href="/upload">Upload</a></body></html>'
FORM = """<html><head><meta name="generator" content="GravCMS" /></head><body>
<form name="upload-form" action="/upload" method="POST" enctype="multipart/form-data">
<div class="form-input-wrapper dropzone files-upload form-input-file"
 data-grav-file-settings="&#x7B;&quot;name&quot;&#x3A;&quot;attachment&quot;&#x7D;"
 data-file-field-name="attachment"
 data-file-url-add="&#x2F;upload.json&#x2F;task&#x3A;file-upload" data-file-url-remove="&#x2F;upload.json&#x2F;task&#x3A;file-remove">
<input type="file" multiple="multiple" accept="*" name="data[attachment][]" /></div>
<input type="hidden" name="__form-name__" value="upload-form" />
<input type="hidden" name="__unique_form_id__" value="pumanvfmxps7rczjbt5n" />
<input type="hidden" name="form-nonce" value="%s" class="form-nonce-field" data-nonce-action="form" />
</form></body></html>""" % NONCE


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html;charset=UTF-8", cookie=False):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        if cookie:
            self.send_header("Set-Cookie", "grav-site-aa9f0d9=abc123; path=/; HttpOnly")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, obj):
        self._send(200, json.dumps(obj, separators=(",", ":")), "application/json")

    def do_GET(self):
        if self.path == "/":
            return self._send(200, HOME)
        if self.path == "/upload" and MODE != "noform":
            return self._send(200, FORM, cookie=True)
        self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        if MODE == "noform" or "upload-form" not in body:
            return self._send(404, "Not found")
        if self.path == "/upload.json/task:file-remove":
            return self._json({"status": "success"})
        m = re.search(r'name="data\[attachment\]\[\]"; filename="([^"]+)"', body)
        if self.path != "/upload.json/task:file-upload" or not m:
            return self._send(404, "Not found")
        name = m.group(1)
        if MODE == "patched" and name.endswith(".md"):
            return self._json({"status": "error", "message": f"Unable to upload file {name}: File type not allowed"})
        if MODE == "restricted":
            return self._json({"status": "error", "message": f"Invalid MIME type text/markdown for {name}"})
        if MODE == "random":
            name = "Xk3pQ9aLm2TzB7w.md"
        self._json({"status": "success", "session": json.dumps({
            "sessionField": "aHR0cDovL2xvY2FsaG9zdC91cGxvYWQ=",
            "path": f"user/pages/02.upload/{name}", "field": "attachment",
            "uniqueid": "pumanvfmxps7rczjbt5n"})})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
