#!/usr/bin/env python3
"""Belkin N300/N150 router mock — CVE-2014-2962 (webproc getpage traversal).

BELKIN_MODE=vuln            webproc resolves `getpage` against the web root
                            without confinement (relative ../ and absolute).
BELKIN_MODE=vuln_absolute   only the absolute form works (`../` stripped) —
                            exercises the feed's fallback probe.
BELKIN_MODE=patched         getpage confined to the web root; anything outside
                            falls back to the login page.
"""
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, unquote

from mocklib import serve

MODE = os.environ.get("BELKIN_MODE", "patched")
WEBROOT = "/usr/www"

LOGIN = (
    "<html><head><title>Belkin Router Setup</title></head><body>"
    "<form action=\"/cgi-bin/webproc\" method=\"post\">"
    "<input type=\"hidden\" name=\"getpage\" value=\"html/index.html\">"
    "Password <input type=\"password\" name=\"var:password\"></form></body></html>"
)
FILES = {
    "/etc/passwd": "root:$1$BOYmzSKq$ePjEPSpkQGeBcZjlEeLqI.:0:0:root:/root:/bin/sh\n"
                   "nobody:*:65534:65534:nobody:/var:/bin/false\n",
    WEBROOT + "/html/index.html": LOGIN,
}


def parse_qs_raw(query):
    # webproc does not URL-decode the separators; keep the raw `&` split.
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

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _resolve(self, page):
        if MODE == "vuln":
            return posixpath.normpath(posixpath.join(WEBROOT, page))
        if MODE == "vuln_absolute":
            page = page.replace("../", "")
            return posixpath.normpath(posixpath.join(WEBROOT, page))
        # patched: relative to the web root, confined to it
        path = posixpath.normpath(posixpath.join(WEBROOT, page.lstrip("/")))
        if not path.startswith(WEBROOT + "/"):
            return WEBROOT + "/html/index.html"
        return path

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/cgi-bin/webproc":
            page = parse_qs_raw(url.query).get("getpage", "html/index.html")
            body = FILES.get(self._resolve(page))
            if body is None:
                self._send(404, "File not found")
            else:
                self._send(200, body, "text/plain" if not body.startswith("<") else "text/html")
        elif url.path in ("/", "/index.html"):
            self._send(200, LOGIN)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
