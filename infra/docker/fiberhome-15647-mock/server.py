#!/usr/bin/env python3
"""FiberHome home router mock — CVE-2017-15647 (webproc getpage directory
traversal that works with a crafted var:page value, e.g. wizardfifth).

FH_MODE=vuln      the setup page hands out a `sessionid` cookie; with that
                   session, webproc returns the file named by `getpage`
                   (absolute path) without confining it to the web root, but only
                   when var:page is the crafted value `wizardfifth`.
                   Without a valid session the CGI answers the login page.
FH_MODE=nocookie  same traversal, but no cookie is ever set and none is
                   checked (firmwares the reference check skips).
FH_MODE=blanket   answers every getpage with a passwd file (honeypot /
                   blanket responder) — must give no finding.
FH_MODE=patched   getpage confined to the web root; anything outside falls
                   back to the login page.
"""
import os
import posixpath
import secrets
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, unquote

from mocklib import serve

MODE = os.environ.get("FH_MODE", "patched")
WEBROOT = "/usr/www"
SESSIONS = set()

LOGIN = (
    "<html><head><title>FiberHome AN5506</title></head><body>"
    "<form action=\"/cgi-bin/webproc\" method=\"post\">"
    "<input type=\"hidden\" name=\"getpage\" value=\"html/index.html\">"
    "Username <input name=\"var:username\"> Password "
    "<input type=\"password\" name=\"var:password\"></form></body></html>"
)
PASSWD = ("root:$1$Xg2JnYQS$0K6sN1g2Uo0v9mYyGm6Qn/:0:0:root:/:/bin/sh\n"
          "support:$1$Xg2JnYQS$Ex8qBvK1kXHn3Xh8xQd6b/:0:0:support:/:/bin/sh\n"
          "nobody:*:65534:65534:nobody:/:/bin/false\n")
FILES = {
    "/etc/passwd": PASSWD,
    WEBROOT + "/html/index.html": LOGIN,
    WEBROOT + "/html/main.html": "<html><body>main</body></html>",
}


def parse_qs_raw(query):
    out = {}
    for part in query.split("&"):
        k, _, v = part.partition("=")
        out.setdefault(unquote(k), unquote(v))
    return out


class Handler(BaseHTTPRequestHandler):
    def version_string(self):
        return "mini_httpd/1.19 19dec2003"

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", cookie=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        if cookie:
            self.send_header("Set-Cookie", "sessionid=%s; path=/" % cookie)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _session_ok(self):
        if MODE in ("nocookie", "blanket"):
            return True
        for part in self.headers.get("Cookie", "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == "sessionid" and v in SESSIONS:
                return True
        return False

    def _resolve(self, page, vpage=""):
        if MODE in ("vuln", "nocookie") and vpage == "wizardfifth":
            if page.startswith("/"):
                return posixpath.normpath(page)
            return posixpath.normpath(posixpath.join(WEBROOT, page))
        path = posixpath.normpath(posixpath.join(WEBROOT, page.lstrip("/")))
        if not path.startswith(WEBROOT + "/"):
            return WEBROOT + "/html/index.html"
        return path

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path != "/cgi-bin/webproc":
            if url.path in ("/", "/index.html"):
                self._send(200, LOGIN)
            else:
                self._send(404, "Not found")
            return
        q = parse_qs_raw(url.query)
        page = q.get("getpage", "html/index.html")
        if q.get("var:page") == "connected":
            # the unauthenticated setup page opens a session
            sid = None
            if MODE not in ("nocookie", "blanket"):
                sid = secrets.token_hex(8)
                SESSIONS.add(sid)
            self._send(200, FILES.get(self._resolve(page, q.get("var:page", "")), LOGIN), cookie=sid)
            return
        if MODE == "blanket":
            self._send(200, PASSWD, "text/plain")
            return
        if not self._session_ok():
            self._send(200, LOGIN)
            return
        body = FILES.get(self._resolve(page, q.get("var:page", "")))
        if body is None:
            self._send(404, "File not found")
        else:
            self._send(200, body, "text/html" if body.startswith("<") else "text/plain")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
