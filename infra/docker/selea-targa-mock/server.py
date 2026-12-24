#!/usr/bin/env python3
"""Selea Targa ANPR camera mock (CVE-2025-34022).

vuln       get_file.php archives any file named in files_list.
patched    get_file.php requires a login (403).
catchall   every request gets a passwd-looking body (honeypot: must stay clean).
filevector only /common/get_file.php?file= reads files.
otherpath  same flaw shape on a non-Selea server (must stay clean).
"""
import os
import tarfile
import io
from urllib.parse import parse_qs, urlsplit
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("SELEA_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")

    PASSWD = b"root:x:0:0:root:/root:/bin/sh\nnobody:x:99:99:nobody:/:/bin/false\n"

    def version_string(self):
        return "Apache" if MODE == "otherpath" else "selea_httpd"

    def do_GET(self):
        if MODE == "catchall":
            return self._send(200, self.PASSWD, "application/octet-stream")
        title = "Login" if MODE == "otherpath" else "Selea Targa"
        self._send(200, "<html><head><title>%s</title></head></html>" % title)

    def do_POST(self):
        form = parse_qs(self._body())
        if MODE == "catchall":
            return self._send(200, self.PASSWD, "application/octet-stream")
        url = urlsplit(self.path)
        if MODE in ("filevector", "vuln") and url.path == "/common/get_file.php" and url.query:
            if parse_qs(url.query).get("file", [""])[0].endswith("/etc/passwd"):
                return self._send(200, self.PASSWD, "application/octet-stream")
            return self._send(404, "Not found")
        if self.path not in ("/cgi-bin/get_file.php", "/common/get_file.php"):
            return self._send(404, "Not found")
        if MODE == "filevector":
            return self._send(404, "Not found")
        if MODE == "patched":
            return self._send(403, "Forbidden")
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tar:
            if form.get("files_list", [""])[0] == "/etc/passwd":
                info = tarfile.TarInfo("etc/passwd")
                info.size = len(self.PASSWD)
                tar.addfile(info, io.BytesIO(self.PASSWD))
        self._send(200, buf.getvalue(), "application/octet-stream",
                   [("Content-disposition", 'attachment; filename="x.tar"')])


if __name__ == "__main__":
    serve(Handler, HTTPServer)
