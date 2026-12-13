#!/usr/bin/env python3
"""Web File Browser webFileBrowser.php file download mock (CVE-2011-4831).

WFB4831_MODE:
  vuln     act=download resolves file=../../etc/passwd (NUL cut) against a virtual file system
  patched  traversal sequences are rejected
  echo     honeypot: every download request answers with passwd + win.ini content (the control must discard it)
"""
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("WFB4831_MODE", "patched")
FILES = {
    "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n",
    "/windows/win.ini": "; for 16-bit app support\n[fonts]\n[extensions]\n[mci extensions]\n",
}
PAGE = "<html><head><title>Web File Browser 0.4b14</title></head><body>Files</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        if parts.path != "/webFileBrowser.php":
            return self._send(404, "<html><body>Not found</body></html>")
        q = dict(parse_qsl(parts.query, keep_blank_values=True))
        if q.get("act") != "download":
            return self._send(200, PAGE)
        if MODE == "echo":
            return self._send(200, FILES["/etc/passwd"] + FILES["/windows/win.ini"], "application/octet-stream")
        f = unquote(q.get("file", "")).split("\x00")[0]
        if MODE == "vuln":
            target = posixpath.normpath("/" + f)
            if target in FILES:
                return self._send(200, FILES[target], "application/octet-stream")
        self._send(404, "<html><body>File not found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
