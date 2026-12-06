#!/usr/bin/env python3
"""Xceedium Xsuite mock — read_sessionlog.php directory traversal
(CVE-2015-4666, modzero MZ-15-02 §3.3).

Xsuite 2.4.4.5 and earlier serve /opm/read_sessionlog.php without
authentication. The script prefixes logFile with /opt/rpath/, removes "../"
in a single preg_replace pass (so "....//" turns back into "../"), runs
stripslashes, answers "File (<logFile>) does not exist." when is_file() fails
and otherwise streams the file as a VT100LogA.txt download:
    GET /opm/read_sessionlog.php?logFile=....//....//....//....//etc/passwd
The mock resolves the path against canned files — the host's files are never
read.

Modes (XSUITE_MODE):
  vuln     single-pass "../" strip (file read).
  patched  strips "../" until none is left, so the path stays under
           /opt/rpath and the traversal ends in "does not exist".
  blanket  honeypot: returns the fake passwd for ANY logFile containing
           "passwd", even an absent file (control FP trap).
"""
import os
import posixpath
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("XSUITE_MODE", "patched")

BASE = "/opt/rpath"
FAKE_PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "bin:x:2:2:bin:/bin:/bin/sh\n"
    "www-data:x:33:33:www-data:/var/www:/bin/sh\n"
)
FAKE_FILES = {
    "/etc/passwd": FAKE_PASSWD,
    BASE + "/sessions/1/VT100LogA.txt": "login: admin\r\n$ ls\r\n",
}
INDEX = """<html><head><title>Xceedium Xsuite</title></head>
<body><form method="post" action="/login.php">
User: <input type="text" name="id"><br>
Password: <input type="password" name="pass"><br>
<input type="submit" value="Login"></form></body></html>
"""
NOT_FOUND = "<html><head><title>404 Not Found</title></head><body><h1>Not Found</h1></body></html>\n"


def resolve(log_file):
    path = log_file
    if not path.startswith(BASE):
        path = BASE + "/" + path
    if MODE == "patched":
        while "../" in path:
            path = path.replace("../", "")
    else:
        path = re.sub(r"\.\./", "", path)  # one pass, like preg_replace
    path = path.replace("\\", "")  # stripslashes
    return posixpath.normpath(path)


def read_sessionlog(log_file):
    if MODE == "blanket":
        if "passwd" in log_file:
            return FAKE_PASSWD, True
        return "File (" + log_file + ") does not exist.", False
    path = resolve(log_file)
    if path in FAKE_FILES:
        return FAKE_FILES[path], True
    return "File (" + log_file + ") does not exist.", False


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Server", "Apache")
        self.send_header("Content-Type", ct)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        if parts.path in ("/", "/index.php"):
            self._send(200, INDEX)
            return
        if parts.path == "/opm/read_sessionlog.php":
            q = {k: v[0] for k, v in parse_qs(parts.query, keep_blank_values=True).items()}
            body, found = read_sessionlog(q.get("logFile", ""))
            if found:
                self._send(200, body, "application/octet-stream",
                           {"Content-Disposition": 'attachment; filename="VT100LogA.txt"'})
            else:
                self._send(200, body)
            return
        self._send(404, NOT_FOUND)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)  # HTTP:80 + HTTPS:443 (cert from the base image)
