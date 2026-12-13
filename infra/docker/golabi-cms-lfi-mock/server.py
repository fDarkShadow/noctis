#!/usr/bin/env python3
"""Golabi CMS index_logged.php cur_module file inclusion mock (no CVE).

GOLABI_MODE
  vuln      /cms/Templates/default/index_logged.php?cur_module=/etc/passwd includes the file; other names produce an include() warning
  patched   cur_module is ignored, no file content
  catchall  every path answers 200 with the passwd content
"""
import os
from urllib.parse import urlsplit, parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("GOLABI_MODE", "patched")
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
        elif u.path == "/cms/Templates/default/index_logged.php":
            mod = q.get("cur_module", [""])[0]
            if MODE == "vuln" and mod == "/etc/passwd":
                self._send(200, "<html><pre>" + PASSWD + "</pre></html>")
            elif MODE == "vuln" and mod:
                self._send(200, "<b>Warning</b>: include(%s) [function.include]: failed to open stream: No such file or directory" % mod)
            else:
                self._send(200, "<html>Golabi</html>")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
