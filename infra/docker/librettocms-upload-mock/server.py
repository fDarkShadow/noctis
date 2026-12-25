#!/usr/bin/env python3
"""LibrettoCMS pgrfilemanager mock (CVE-2013-10054).

LB_MODE:
  vuln     the file manager accepts uploads and renames without a login, PHP files in userfiles/ run
  noexec   uploads and renames work but userfiles/ serves files as text
  patched  the file manager requires a login
  other    another CMS shipping the same file manager"""
import os
import re
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("LB_MODE", "patched")

def part(raw, field):
    """(file name, content) of one multipart file field, or None."""
    m = re.search(rb'name="' + re.escape(field) + rb'"; filename="([^"]+)"\r\n[^\r]*\r\n\r\n(.*?)\r\n--', raw, re.S)
    return (m.group(1).decode(), m.group(2)) if m else None


def run_php(data):
    """What the uploaded test script would print."""
    return b"NOCTIS21993" if b"echo 'NOCTIS'.(7331*3)" in data else b""

BASE = "/adm/ui/js/ckeditor/plugins/pgrfilemanager/php/"
FILES = {}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0))

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/":
            product = "Another CMS" if MODE == "other" else "Libretto CMS"
            return self._send(200, "<html><body><footer>Powered by <a href=\"http://libretto.example\">"
                              + product + "</a></footer></body></html>")
        name = path.rsplit("/", 1)[-1]
        if path.startswith("/userfiles/") and name in FILES:
            if MODE == "vuln" and name.endswith(".php"):
                return self._send(200, run_php(FILES.pop(name)))
            return self._send(200, FILES[name], "text/plain")
        self._send(404, "Not found")

    def do_POST(self):
        path = urlsplit(self.path).path
        raw = self._body()
        if not path.startswith(BASE):
            return self._send(404, "Not found")
        if MODE == "patched":
            return self._send(200, "<html><body><form action='login.php'>Login</form></body></html>")
        if path == BASE + "upload.php":
            upload = part(raw, b"Filedata")
            if not upload or not upload[0].endswith(".pdf"):
                return self._send(200, "Invalid file type")
            FILES[upload[0]] = upload[1]
            return self._send(200, "OK")
        if path != BASE + "files.php":
            return self._send(404, "Not found")
        fields = parse_qs(raw.decode(errors="replace"))
        fun = fields.get("fun", [""])[0]
        if fun == "renameFile":
            old, new = fields.get("filename", [""])[0], fields.get("newFilename", [""])[0]
            if old in FILES:
                FILES[new] = FILES.pop(old)
        elif fun == "deleteFiles":
            for name in json.loads(fields.get("files", ["[]"])[0]):
                FILES.pop(name, None)
        self._send(200, "{}", "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
