#!/usr/bin/env python3
# Mock for CVE-2020-24219 — HiSilicon-based (URayTech) video encoder web
# server path traversal.
#
# The real "box" web server serves a request as a static file, without
# authentication, when the resource name CONTAINS a static-file substring
# anywhere (find(), not an extension check), and appends the name to the web
# root without removing "../". /sys/devices/media/13070000.jpgd contains
# ".jpg", so /../../sys/devices/media/13070000.jpgd/../../../../etc/passwd
# reads /etc/passwd. Everything else needs Digest authentication (401).
#
# ENCODER_MODE
#   vuln    : the flawed substring check + unsanitised path join described above.
#   patched : static files only when the name ENDS with a static extension and
#             holds no "..": the traversal gets 404, nothing outside the web
#             root is readable.
#   blanket : a tarpit returning the same fake /etc/passwd for every request
#             whose path contains "passwd" — the feed's absent-file control
#             must keep it from being reported.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("ENCODER_MODE", "patched")
WEBROOT = "/box/www"
STATIC = (".jpg", ".png", ".gif", ".ico", ".js", ".css", ".htm")

PASSWD = (
    "root:qiYX370VaJ3u.:0:0::/root:/bin/sh\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/false\n"
)
FILES = {
    "/etc/passwd": PASSWD,
    WEBROOT + "/index.htm": "<html><head><title>Encoder</title></head><body>Encoder</body></html>\n",
    WEBROOT + "/logo.jpg": "\xff\xd8\xff\xe0JFIF",
}
DIRS = {"/sys/devices/media/13070000.jpgd"}


def _ancestors(path):
    out = set()
    while path not in ("", "/"):
        path = posixpath.dirname(path)
        out.add(path or "/")
    return out


EXISTING_DIRS = set(DIRS) | {"/"}
for _p in list(FILES) + list(DIRS):
    EXISTING_DIRS |= _ancestors(_p)


def walk(name):
    """Resolve name under the web root like a kernel path walk: "../" is
    honoured, but only through directories that exist (so the traversal has
    to go through /sys/devices/media/13070000.jpgd, as on the real boards)."""
    cur = WEBROOT
    for comp in name.split("/"):
        if comp in ("", "."):
            continue
        if comp == "..":
            if cur not in EXISTING_DIRS:
                return None
            cur = posixpath.dirname(cur) or "/"
        else:
            cur = posixpath.join(cur, comp)
    return cur


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def version_string(self):
        return "box"

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode("latin-1")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def _auth(self):
        self._send(401, "", extra={
            "WWW-Authenticate": 'Digest qop="auth", realm="pbox", nonce="tick"'})

    def do_GET(self):
        name = unquote(urlsplit(self.path).path)
        if MODE == "blanket":
            if "passwd" in name:
                self._send(200, PASSWD, "text/plain")
            else:
                self._auth()
            return
        if MODE == "vuln":
            static = any(s in name for s in STATIC)  # find() anywhere
            target = walk(name)                      # "../" not removed
        else:
            static = name.lower().endswith(STATIC) and ".." not in name
            target = posixpath.normpath(WEBROOT + "/" + name)
        if not static:
            self._auth()
            return
        content = FILES.get(target) if target else None
        if content is None:
            self._send(404, "<html><body>404 Not Found</body></html>\n")
        else:
            self._send(200, content, "application/octet-stream")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        self.rfile.read(length)
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
