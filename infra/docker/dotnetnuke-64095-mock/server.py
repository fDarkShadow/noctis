#!/usr/bin/env python3
# Mock for the DNN CKEditor FileUploader.ashx handler (CVE-2025-64095).
#
# Modes (DNN_MODE env):
#   vuln     — before 10.1.1: the handler runs for anonymous visitors.
#   patched  — 10.1.1: web.config denies anonymous users, redirect to the login.
#   catchall — every path answers an empty 200 with no-cache headers; must stay
#              clean (the random handler name answers 200 too).
#   plain    — the handler path answers an empty 200 without the handler's
#              headers; must stay clean.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("DNN_MODE", "patched")
HANDLER = "/Providers/HtmlEditorProviders/DNNConnect.CKE/Browser/FileUploader.ashx"
NOCACHE = [("Pragma", "no-cache"), ("Cache-Control", "private, no-cache")]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", headers=()):
        data = body.encode()
        self.send_response(code)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "catchall":
            return self._send(200, "", NOCACHE)
        if path != HANDLER:
            return self._send(404, "Not found")
        if MODE == "vuln":
            return self._send(200, "", NOCACHE)
        if MODE == "plain":
            return self._send(200, "")
        self._send(302, "", [("Location", "/Login?ReturnUrl=" + HANDLER)])


if __name__ == "__main__":
    serve(Handler, HTTPServer)
