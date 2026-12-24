#!/usr/bin/env python3
"""Ajar in5 Embed archive upload mock (CVE-2025-47642).

IN5_MODE=vuln handles admin-ajax.php?in5=upload without login as 3.1.5 does: files outside the folder that holds
index.html are kept, that folder is refused. patched ignores the upload. IN5_PHP=off serves files without running them.
No PHP is executed.
"""
import io
import zipfile
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("IN5_MODE", "patched") == "vuln"
RUN_PHP = os.environ.get("IN5_PHP", "on") != "off"
FILES = {}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/wp-content/plugins/ajar-productions-in5-embed/readme.txt":
            self._send(200, "=== Ajar in5 Embed ===\nStable tag: /trunk\n\n== Changelog ==\n\n= 3.1.5 =\n", "text/plain")
        elif url.path in FILES:
            self._run(url.path, url.query)
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        parts = self._form()
        name, data = parts.get("files[]", (None, b""))
        if not VULN or "in5=upload" not in self.path or "action=" not in self.path or not name:
            self._send(400, "0")
            return
        root = "/" + parts.get("customPath", (None, b"wp-content/uploads"))[1].decode() + "/" + name[:-4] + "/"
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            names = archive.namelist()
            if any(n == "index.html" for n in names) or not any(n.endswith("/index.html") for n in names):
                self._send(200, "The archive " + name + " does not contain an index.html!")
                return
            folder = next(n for n in names if n.endswith("/index.html"))[: -len("index.html")]
            if not any(n.startswith(folder) and ".php" in n for n in names):
                self._send(200, '{"files":[]}', "application/json")
                return
            for n in names:
                if not n.startswith(folder):
                    FILES[root + n] = archive.read(n)
        self._send(200, "The archive " + name + " contains PHP or some other file format that is not allowed, so cannot be used.")

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode("latin-1") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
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
        """Answer for a stored PHP file: the product it prints, then it is gone."""
        content = FILES[path]
        if RUN_PHP and b"'NOCTIS'.((int)$_GET['a']*(int)$_GET['b']).'END'" in content and b"@unlink(__FILE__)" in content:
            del FILES[path]
            q = parse_qs(query)
            product = int(q["a"][0]) * int(q["b"][0])
            self._send(200, content[: content.index(b"<?php")] + f"NOCTIS{product}END".encode())
        else:
            self._send(200, content, "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
