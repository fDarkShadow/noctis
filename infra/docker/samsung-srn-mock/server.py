#!/usr/bin/env python3
"""Samsung SRN-1670D Web Viewer mock — cslog_export.php arbitrary file read
(CVE-2015-8279, VU#913000).

Web Viewer 1.0.0.193 serves the file named by `path` from the undocumented
page /cslog_export.php without authentication:
    GET /cslog_export.php?path=/etc/passwd&file=passwd
The mock serves canned files only — the host's files are never read. An absent
file answers "File not found" (the error text the Metasploit module checks).

Modes (SRN_MODE):
  vuln     returns the named file (file read).
  patched  newer Hanwha firmware: no cslog_export.php, 404.
  blanket  honeypot: returns the fake passwd for ANY `path` containing
           "passwd", even an absent file (control FP trap).
"""
import os
import posixpath
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("SRN_MODE", "patched")

FAKE_PASSWD = (
    "root:x:0:0:root:/root:/bin/sh\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "bin:x:2:2:bin:/bin:/bin/sh\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/bin/sh\n"
)
FAKE_FILES = {"/etc/passwd": FAKE_PASSWD}
INDEX = """<html><head><title>Web Viewer for Samsung NVR</title></head>
<body><h1>Web Viewer for Samsung NVR</h1><p>File Version 1.0.0.193</p></body></html>
"""
NOT_FOUND = "<html><head><title>404 Not Found</title></head><body><h1>404 - Not Found</h1></body></html>\n"


def export(path):
    if MODE == "blanket":
        return FAKE_PASSWD if "passwd" in path else "File not found"
    norm = posixpath.normpath("/" + path.lstrip("/")) if path else ""
    return FAKE_FILES.get(norm, "File not found")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Server", "lighttpd/1.4.32")
        self.send_header("Content-Type", ct)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        if parts.path in ("/", "/index"):
            self._send(200, INDEX)
            return
        if parts.path == "/cslog_export.php" and MODE in ("vuln", "blanket"):
            q = {k: v[0] for k, v in parse_qs(parts.query, keep_blank_values=True).items()}
            path = q.get("path", "")
            name = posixpath.basename(path) or "log"
            self._send(200, export(path), "application/octet-stream",
                       {"Content-Disposition": 'attachment; filename="%s"' % name})
            return
        self._send(404, NOT_FOUND)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)  # HTTP:80 + HTTPS:443 (cert from the base image)
