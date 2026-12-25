#!/usr/bin/env python3
"""ReQuest Serious Play F3 (CVE-2020-36877): vuln stores and runs the upload, patched asks for a login, noexec serves the source."""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("F3_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    files = {}

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "patched":
            self._send(401, "Login required")
        elif MODE == "other":
            self._send(200, "<h1>Quick File Uploader</h1>") if path == "/tools/upload.html" else self._send(404, "no")
        elif path == "/tools/":
            self._send(200, "<title>ReQuest Internal Utilities</title>")
        elif path == "/tools/upload.html":
            self._send(200, "<h1>Quick File Uploader</h1><form action='/shared/upload.php'></form>")
        elif path == "/MP3/" and MODE != "nolisting":
            self._send(200, '<a href="?C=N">Name</a> <a href="/">up</a> <a href="Albums/">Albums/</a> <a href="a1b2c3/">a1b2c3/</a>')
        elif path == "/MP3/Albums/":
            self._send(200, "<a href='x.mp3'>x.mp3</a>")
        elif path == "/MP3/a1b2c3/":
            self._send(200, "".join('<a href="%s">%s</a>' % (n, n) for n in self.files))
        elif path.startswith("/MP3/a1b2c3/") and path[12:] in self.files:
            src = self.files[path[12:]]
            m = re.search(r"\((\d+)\*(\d+)\)", src)
            if MODE == "noexec" or not m:
                self._send(200, src, "text/plain")
            else:
                del self.files[path[12:]]
                self._send(200, "NX%dXN" % (int(m.group(1)) * int(m.group(2))))
        else:
            self._send(404, "Not found")

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")
        if MODE in ("patched", "other") or urlsplit(self.path).path != "/shared/upload.php":
            self._send(401, "Login required")
            return
        name = re.search(r'name="uploadedfile"; filename="([^"]+)"', data)
        php = re.search(r"(<\?php.*?\?>)", data, re.S)
        if name and php and 'name="location"' in data:
            self.files[name.group(1)] = php.group(1)
        self._send(200, "done")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
