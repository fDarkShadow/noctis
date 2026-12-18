#!/usr/bin/env python3
"""FCKeditor uploadtest.html mock.

FCKUT_MODE:
  vuln     /fckeditor/editor/filemanager/connectors/uploadtest.html serves the uploader test page
  patched  the file was removed: 404
  echo     catch-all: every .html path serves the test page (must stay clean thanks to the control)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("FCKUT_MODE", "patched")
PAGE = ("<html><head><title>FCKeditor - Uploaders Tests</title></head><body><form>"
        "Custom Uploader URL:<BR><input type=\"text\" name=\"CustomUploadorUrl\">"
        "<input type=\"submit\" value=\"Send it to the Server\"></form></body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = urlsplit(self.path).path
        if MODE == "echo" and p.endswith(".html"):
            return self._send(200, PAGE)
        if MODE == "vuln" and p == "/fckeditor/editor/filemanager/connectors/uploadtest.html":
            return self._send(200, PAGE)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
