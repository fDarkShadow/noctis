#!/usr/bin/env python3
# Mock for the RPi Cam Control preview.php arbitrary file read.
#
# RPI_MODE
#   vuln     : POST <dir>/preview.php, field download1=<path>.v0000.t returns the file the ../ path reaches.
#   patched  : the script refuses the path (403, no file content).
#   blanket  : prints /etc/passwd for every POST of preview.php — the absent-file control must keep it from being reported.
#   honeypot : fake /etc/passwd for any file ENDING in etc/passwd — the control path ends with the same file.
# RPI_DIR : install folder, default "" (web root); other paths answer 404.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl

from mocklib import serve

MODE = os.environ.get("RPI_MODE", "patched")
DIR = os.environ.get("RPI_DIR", "")

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "www-data:x:33:33:www-data:/var/www:/bin/sh\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/bin/sh\n"
)
FILES = {"/etc/passwd": PASSWD}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")

    def do_POST(self):
        if self.path.split("?")[0] != DIR + "/preview.php":
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        n = int(self.headers.get("Content-Length") or 0)
        form = dict(parse_qsl(self.rfile.read(n).decode(errors="replace"), keep_blank_values=True))
        f = form.get("download1")
        if f is not None and f.endswith(".v0000.t"):
            f = f[: -len(".v0000.t")]
        if MODE == "blanket":
            self._send(200, PASSWD, "application/octet-stream")
        elif MODE == "honeypot" and f is not None and f.endswith("etc/passwd"):
            self._send(200, PASSWD, "application/octet-stream")
        elif MODE in ("vuln", "honeypot") and f is not None:
            content = FILES.get(posixpath.normpath("/" + f))
            if content is None:
                self._send(404, "File not found")
            else:
                self._send(200, content, "application/octet-stream")
        else:
            self._send(403, "Forbidden")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
