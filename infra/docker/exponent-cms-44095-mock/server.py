#!/usr/bin/env python3
"""Exponent CMS 0.97 rss.php module local file inclusion mock (no CVE).

EXP_MODE
  vuln      /rss.php?module=<traversal>/<file>%00 returns the file (etc/passwd, windows/win.ini); a missing file returns the PHP include warning
  patched   the module name is sanitised: the generic RSS error page
  catchall  every path returns a passwd entry and win.ini sections (the feed's absent-file control must keep it clean)
"""
import os
from urllib.parse import urlsplit, unquote
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("EXP_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/bash\n"
WININI = "[fonts]\n[extensions]\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        raw = self.path
        if MODE == "catchall":
            return self._send(200, PASSWD + WININI)
        u = urlsplit(raw)
        if u.path != "/rss.php" or not u.query.startswith("module="):
            return self._send(404, "Not found")
        mod = unquote(u.query[len("module="):])
        if MODE == "vuln" and mod.endswith("\x00") and mod.startswith("../"):
            f = mod[:-1].replace("../", "").strip("/")
            if f == "etc/passwd":
                return self._send(200, PASSWD)
            if f == "windows/win.ini":
                return self._send(200, WININI)
            return self._send(200, "<b>Warning</b>: include(%s): failed to open stream: No such file" % f)
        self._send(200, "<rss></rss>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
