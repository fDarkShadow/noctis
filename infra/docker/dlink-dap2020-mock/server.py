#!/usr/bin/env python3
"""D-Link DAP-2020 access point mock — CVE-2021-27250 (webproc `errorpage`
external control of file name, unauthenticated file read).

DAP_MODE=vuln     a failed login on POST /cgi-bin/webproc renders the page
                  named by `errorpage`, absolute paths included.
DAP_MODE=blanket  answers every webproc request with a passwd file
                  (honeypot / blanket responder) — must give no finding.
DAP_MODE=patched  errorpage confined to the web root; anything outside falls
                  back to the login page.
"""
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, unquote_plus

from mocklib import serve

MODE = os.environ.get("DAP_MODE", "patched")
WEBROOT = "/usr/www"

LOGIN = (
    "<html><head><title>D-LINK SYSTEMS, INC. | WIRELESS ACCESS POINT | DAP-2020</title></head><body>"
    "<form action=\"/cgi-bin/webproc\" method=\"post\">"
    "<input type=\"hidden\" name=\"getpage\" value=\"html/index.html\">"
    "<input type=\"hidden\" name=\"errorpage\" value=\"html/main.html\">"
    "<input type=\"hidden\" name=\"obj-action\" value=\"auth\">"
    "User Name <input name=\":username\"> Password "
    "<input type=\"password\" name=\":password\"></form></body></html>"
)
PASSWD = ("root:$1$Bf3q8kS1$Wv0T2nJb5yQ8cXr1mLp4E.:0:0:root:/:/bin/sh\n"
          "nobody:*:65534:65534:nobody:/:/bin/false\n")
FILES = {
    "/etc/passwd": PASSWD,
    WEBROOT + "/html/index.html": LOGIN,
    WEBROOT + "/html/main.html": LOGIN,
}


def parse_form(raw):
    out = {}
    for part in raw.split("&"):
        k, _, v = part.partition("=")
        out.setdefault(unquote_plus(k), unquote_plus(v))
    return out


class Handler(BaseHTTPRequestHandler):
    def version_string(self):
        return "mini_httpd/1.19 19dec2003"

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

    def _resolve(self, page):
        if MODE == "vuln" and page.startswith("/"):
            return posixpath.normpath(page)
        path = posixpath.normpath(posixpath.join(WEBROOT, page.lstrip("/")))
        if not path.startswith(WEBROOT + "/"):
            return WEBROOT + "/html/index.html"
        return path

    def _webproc(self, form):
        if MODE == "blanket":
            self._send(200, PASSWD, "text/plain")
            return
        if form.get("obj-action") == "auth" and form.get(":action") == "login":
            # only admin/admin logs in; any other pair shows the error page
            if form.get(":username") == "admin" and form.get(":password") == "admin":
                self._send(200, FILES[WEBROOT + "/html/index.html"])
                return
            body = FILES.get(self._resolve(form.get("errorpage", "html/main.html")))
            if body is None:
                self._send(404, "File not found")
            else:
                self._send(200, body, "text/html" if body.startswith("<") else "text/plain")
            return
        self._send(200, LOGIN)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/cgi-bin/webproc":
            self._webproc(parse_form(url.query))
        elif url.path in ("/", "/index.html"):
            self._send(200, LOGIN)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        url = urlsplit(self.path)
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode("latin-1") if n else ""
        if url.path == "/cgi-bin/webproc":
            self._webproc(parse_form(raw))
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
