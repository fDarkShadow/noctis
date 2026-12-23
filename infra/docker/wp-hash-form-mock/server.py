#!/usr/bin/env python3
"""WordPress + Hash Form: public form preview and upload handler (CVE-2026-81780)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("HASHFORM_MODE", "patched")
PREFIX = os.environ.get("HASHFORM_PREFIX", "")
NONCE = "a1b2c3d4e5"
ALLOWED = {"pdf", "jpg", "jpeg", "png", "txt", "zip"}
VERSION = "1.4.2" if MODE.startswith("vuln") else "1.4.3"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "catchall":
            self._send(200, "<html><body>File is empty</body></html>")
            return
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if url.path == PREFIX + "/wp-content/plugins/hash-form/readme.txt":
            self._send(200, "=== Hash Form - Drag & Drop Form Builder ===\nStable tag: %s\n\n== Changelog ==\n\n= %s =\n* Release.\n" % (VERSION, VERSION), "text/plain")
            return
        if url.path != PREFIX + "/wp-admin/admin-ajax.php":
            self._send(404, "Not found")
            return
        action = query.get("action", [""])[0]
        if action == "hashform_preview":
            if MODE != "vuln_noform" and MODE in ("vuln", "patched") and query.get("form") == ["2"]:
                self._send(200, '<script>var hashform_vars = {"ajaxurl":"x","ajax_nounce":"%s"};</script>' % NONCE)
            else:
                self._send(200, "<p>Please select a valid form</p>")
        elif action == "hashform_file_upload_action":
            self._upload(query)
        else:
            self._send(400, "0")

    def _upload(self, query):
        if query.get("file_uploader_nonce") != [NONCE]:
            self._send(200, "")
            return
        if not query.get("qqfile"):
            self._send(200, '{"error":"No files were uploaded."}', "application/json")
            return
        wanted = query.get("allowedExtensions[]", [])
        if not wanted:
            self._send(200, "")
            return
        if MODE == "patched" and not ALLOWED.intersection(wanted):
            self._send(200, '{"error":"This type of file is not allowed."}', "application/json")
        else:
            self._send(200, '{"error":"File is empty"}', "application/json")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(length)
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
