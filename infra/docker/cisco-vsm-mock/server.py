#!/usr/bin/env python3
"""Cisco Video Surveillance Manager mock — read_log.jsp directory traversal
(CVE-2013-3429, cisco-sa-20130724-vsm).

VSM before 7.0.0 ships the Cisco_VSBWT (Broadware sample code) package whose
log viewer /BWT/utils/logs/read_log.jsp opens the file named by `log` without
any check or authentication:
    GET /BWT/utils/logs/read_log.jsp?filter=&log=../../../../../../../../../etc/passwd
The mock resolves `log` against a fake log directory and serves canned files
inside an HTML <pre> block — the host's files are never read.

Modes (VSM_MODE):
  vuln     follows ../ in `log` (file read).
  patched  VSM 7.x: the Cisco_VSBWT package is gone, /BWT/* answers 404.
  blanket  honeypot: returns the fake passwd for ANY `log` containing
           "passwd", even an absent file (control FP trap).
"""
import os
import posixpath
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("VSM_MODE", "patched")

LOG_DIR = "/usr/BWhttpd/logs"
FAKE_PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "bin:x:1:1:bin:/bin:/sbin/nologin\n"
    "daemon:x:2:2:daemon:/sbin:/sbin/nologin\n"
    "nobody:x:99:99:Nobody:/:/sbin/nologin\n"
)
FAKE_FILES = {
    "/etc/passwd": FAKE_PASSWD,
    LOG_DIR + "/access_log": "127.0.0.1 - - [24/Jul/2013:10:00:00 +0000] \"GET / HTTP/1.1\" 200 512\n",
}
INDEX = """<html><head><title>Cisco Video Surveillance Manager</title></head>
<body><h1>Cisco Video Surveillance Manager</h1><a href="/vsmc.html">Operations Manager</a></body></html>
"""
NOT_FOUND = "<html><head><title>404 Not Found</title></head><body><h1>Not Found</h1></body></html>\n"


def page(content):
    return ("<html><head><title>Log Viewer</title></head><body><pre>" + content
            + "</pre></body></html>\n")


def read_log(log):
    if MODE == "blanket":
        return 200, page(FAKE_PASSWD if "passwd" in log else FAKE_FILES[LOG_DIR + "/access_log"])
    path = posixpath.normpath(LOG_DIR + "/" + (log or "access_log"))
    if path in FAKE_FILES:
        return 200, page(FAKE_FILES[path])
    return 200, page("Unable to open log file " + log)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Server", "Apache")
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        if parts.path in ("/", "/index.html"):
            self._send(200, INDEX)
            return
        if parts.path == "/BWT/utils/logs/read_log.jsp" and MODE in ("vuln", "blanket"):
            q = {k: v[0] for k, v in parse_qs(parts.query, keep_blank_values=True).items()}
            code, body = read_log(q.get("log", ""))
            self._send(code, body)
            return
        self._send(404, NOT_FOUND)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)  # HTTP:80 + HTTPS:443 (cert from the base image)
