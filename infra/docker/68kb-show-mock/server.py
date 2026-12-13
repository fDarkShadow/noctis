#!/usr/bin/env python3
"""68kb show.php file disclosure mock (no CVE).

K68_MODE
  vuln      /68k/themes/admin/default/modules/show.php?file=/etc/passwd returns the file; other names return nothing
  patched   file is ignored, no file content
  catchall  every path answers 200 with the passwd content
"""
import os
from urllib.parse import urlsplit, parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("K68_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"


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
        u = urlsplit(self.path)
        q = parse_qs(u.query)
        if MODE == "catchall":
            self._send(200, PASSWD)
        elif u.path == "/68k/themes/admin/default/modules/show.php":
            mod = q.get("file", [""])[0]
            if MODE == "vuln" and mod == "/etc/passwd":
                self._send(200, "<html><pre>" + PASSWD + "</pre></html>")
            else:
                self._send(200, "<html>68kb</html>")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
