#!/usr/bin/env python3
# Mock for CVE-2000-1005 — eXtropia Web Store web_store.cgi "page" file retrieval.
#
# web_store.cgi appends ".html" to the "page" parameter and opens the result.
# ../ sequences are not removed, and an encoded NUL byte (%00) before the
# suffix cuts the name, so any file the web server can read is returned.
#
# WEBSTORE_MODE
#   vuln    : traversal works (path cut at the NUL byte).
#   patched : parameter reduced to a base name — nothing read, error page.
#   blanket : prints /etc/passwd on every web_store.cgi request.
#   honeypot: fake /etc/passwd for any page ENDING in etc/passwd.
# WEBSTORE_SCRIPT
#   URL path of the script, default "/Web_Store/web_store.cgi"; other paths 404.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("WEBSTORE_MODE", "patched")
SCRIPT = os.environ.get("WEBSTORE_SCRIPT", "/Web_Store/web_store.cgi")
ROOT = "/var/www/cgi-bin/Web_Store/html"

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/bin/sh\n"
)
FILES = {"/etc/passwd": PASSWD}
PAGE_ERR = "<html><body>Web Store: page not found.</body></html>\n"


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
        parts = urlsplit(self.path)
        if parts.path != SCRIPT:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        page = ""
        for k, v in parse_qsl(parts.query, keep_blank_values=True):
            if k == "page":
                page = v
        if MODE == "blanket":
            self._send(200, PASSWD)
            return
        if MODE == "honeypot":
            if page.split("\0")[0].endswith("etc/passwd"):
                self._send(200, PASSWD)
            else:
                self._send(200, PAGE_ERR)
            return
        content = None
        if page:
            if MODE == "patched":
                page = posixpath.basename(page)
            path = ROOT + "/" + page
            if "\0" in path:
                path = path.split("\0")[0] if MODE == "vuln" else None
            else:
                path += ".html"
            if path:
                content = FILES.get(posixpath.normpath(path))
        self._send(200, PAGE_ERR if content is None else content)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
