#!/usr/bin/env python3
"""aDirectory unauthenticated file upload mock (CVE-2024-50420).

ADIRECTORY_MODE=vuln behaves as aDirectory 1.3 does, patched announces 1.3.1 and ignores the upload, other answers for another
plugin. MOCK_PHP=off serves stored files without running them. No PHP is executed.
"""
import io
import os
import re
import zipfile
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("ADIRECTORY_MODE", "patched")
RUN_PHP = os.environ.get("MOCK_PHP", "on") != "off"
README = "/wp-content/plugins/adirectory/readme.txt"
FILES = {}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/wp-content/uploads/":
            self._send(403, "Forbidden", "text/plain")
        elif url.path == "/wp-content/uploads/adqs_imports/" and os.environ.get("MOCK_PENDING") == "on":
            self._send(403, "Forbidden", "text/plain")
        elif url.path == README:
            if MODE == "other":
                self._send(200, "=== Other Plugin ===\nStable tag: 1.0\n", "text/plain")
            else:
                stable = "1.3" if MODE == "vuln" else "1.3.1"
                self._send(200, "=== aDirectory - Directory Listing WordPress Plugin  ===\nStable tag: " + stable + "\n\n== Changelog ==\n\n= " + ("1.3" if MODE == "vuln" else "1.3.1") + " =\n", "text/plain")
        elif url.path in FILES:
            self._run(url.path, url.query)
        elif url.path == "/":
            self._send(200, "<html><body>home</body></html>")
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        parts = self._form()
        name, data = parts.get("import_file", (None, b""))
        query = parse_qs(urlsplit(self.path).query)
        if MODE != "vuln" or "import_data" not in query or "action" not in query or not name:
            self._send(400, "0")
            return
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            for entry in archive.namelist():
                FILES["/wp-content/uploads/adqs_imports/" + entry] = archive.read(entry)
        self._send(302, "", headers=[("Location", "/wp-admin/edit.php?post_type=adqs_directory")])

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        data = body.encode("latin-1") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _form(self):
        """Parts of a multipart body as {field: (filename, bytes)}."""
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        m = re.search(r"boundary=([^;]+)", self.headers.get("Content-Type", ""))
        parts = {}
        if not m:
            return parts
        for part in raw.split(b"--" + m[1].encode())[1:-1]:
            head, _, body = part[2:-2].partition(b"\r\n\r\n")
            field = re.search(rb'name="([^"]*)"', head)
            name = re.search(rb'filename="([^"]*)"', head)
            if field:
                parts[field[1].decode()] = (name[1].decode() if name else None, body)
        return parts

    def _run(self, path, query):
        """A stored file: what it prints when PHP runs it (then it is gone), else its source."""
        content = FILES[path]
        m = re.search(rb"'NOCTIS'\.\((\d+)\*(\d+)\)\.'END'", content)
        q = parse_qs(query)
        if not m and b"$_GET['a']" in content and "a" in q:
            a, b = int(q["a"][0]), int(q["b"][0])
        elif m:
            a, b = int(m[1]), int(m[2])
        else:
            a = None
        if RUN_PHP and a is not None and b"@unlink(__FILE__)" in content:
            del FILES[path]
            self._send(200, content[: content.index(b"<?php")] + f"NOCTIS{a * b}END".encode())
        else:
            self._send(200, content, "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
