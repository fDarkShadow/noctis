#!/usr/bin/env python3
"""WordPress + Hash Form upload/remove handlers (CVE-2024-9417).

HASHFORM_MODE    vuln (1.1.9) or patched (1.2.0: types outside allowedExtensions are refused)
HASHFORM_VARIANT "" default; "nononce" no form on the front page; "newer" the front page announces 1.5.3
                 scripts, no readme, upload still open (must not be attempted); "moved" "/" serves the page
                 of a WordPress living under HASHFORM_PREFIX; "echo" a catch-all echoing every request
HASHFORM_PREFIX  directory WordPress lives under (default "")
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("HASHFORM_MODE", "patched") == "vuln"
VARIANT = os.environ.get("HASHFORM_VARIANT", "")
PREFIX = os.environ.get("HASHFORM_PREFIX", "")
NONCE = "a1b2c3d4e5"
VERSION = "1.1.9" if VULN else "1.2.0"
UPLOADS = "/wp-content/uploads/hashform/temp/"
FILES = {}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body if isinstance(body, bytes) else body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if VARIANT == "echo":
            return self._send(200, "You asked for " + unquote(self.path))
        path = urlsplit(self.path).path
        front = [PREFIX + "/", "/"] if VARIANT == "moved" else [PREFIX + "/"]
        if path in front and VARIANT != "nononce":
            shown = "1.5.3" if VARIANT == "newer" else VERSION
            return self._send(200, '<script src="%s/wp-content/plugins/hash-form/js/frontend.js?ver=%s"></script>\n'
                              '<script>var hashform_vars = {"ajaxurl":"http:\\/\\/localhost%s\\/wp-admin\\/admin-ajax.php","ajax_nounce":"%s","preview_img":""};</script>\n'
                              % (PREFIX, shown, PREFIX.replace("/", "\\/"), NONCE))
        if path == PREFIX + "/wp-content/plugins/hash-form/readme.txt" and VARIANT != "newer":
            return self._send(200, "=== Hash Form - Drag & Drop Form Builder ===\nStable tag: %s\n" % VERSION, "text/plain")
        name = path[len(PREFIX + UPLOADS):] if path.startswith(PREFIX + UPLOADS) else ""
        if name in FILES:
            return self._send(200, FILES[name])
        self._send(404, "Not found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if VARIANT == "echo":
            return self._send(200, b"You sent " + raw)
        url = urlsplit(self.path)
        if url.path != PREFIX + "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        query = parse_qs(url.query)
        form = parse_qs(raw.decode("latin-1")) if not query else {}
        if query.get("action") == ["hashform_file_upload_action"]:
            return self._upload(query, raw)
        if form.get("action") == ["hashform_file_delete_action"] and form.get("_wpnonce") == [NONCE]:
            gone = FILES.pop(form.get("path", [""])[0].removesuffix("=="), None)
            return self._send(200, "error" if gone is None else "success")
        self._send(400, "0")

    def _upload(self, query, raw):
        if query.get("file_uploader_nonce") != [NONCE] or not query.get("allowedExtensions[]"):
            return self._send(200, "")
        name = query.get("qqfile", [""])[0]
        if not name or "/" in name or not raw:
            return self._send(200, '{"error":"File is empty"}', "application/json")
        ext = name.rsplit(".", 1)[-1].lower()
        if not VULN and ext not in query["allowedExtensions[]"]:
            return self._send(200, '{"error":"File has an invalid extension, it should be one of txt."}', "application/json")
        FILES[name] = raw
        self._send(200, '{"success":true,"url":"http:\\/\\/localhost%s%s%s","path":"%s=="}'
                   % (PREFIX.replace("/", "\\/"), UPLOADS.replace("/", "\\/"), name, name), "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
