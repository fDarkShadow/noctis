#!/usr/bin/env python3
# Mock for CVE-2005-2179 — Jaws gadgets/Blog/BlogModel.php 'path' file inclusion.
# The path parameter is included as is; a NUL byte (PHP < 5.3.4, magic_quotes_gpc off)
# cuts the appended suffix, so any readable file is printed.
# JAWS_MODE: vuln | patched (parameter ignored) | blanket (prints /etc/passwd on every request)
# JAWS_DIR : install folder, default "/jaws"; every other path answers 404.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("JAWS_MODE", "patched")
DIR = os.environ.get("JAWS_DIR", "/jaws")
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
FILES = {"/etc/passwd": PASSWD}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path != DIR + "/gadgets/Blog/BlogModel.php":
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        if MODE == "blanket":
            self._send(200, PASSWD)
        elif MODE == "vuln":
            raw = unquote(parse_qs(u.query, keep_blank_values=True).get("path", [""])[0])
            p = raw.split("\x00", 1)[0] if "\x00" in raw else raw + "/Blog.php"
            content = FILES.get(posixpath.normpath("/" + p.lstrip("/")))
            if content is None:
                self._send(200, "<br />\n<b>Warning</b>:  main(%s): failed to open stream: "
                                "No such file or directory\n" % p)
            else:
                self._send(200, content)
        else:
            self._send(200, "")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
