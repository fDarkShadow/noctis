#!/usr/bin/env python3
"""XtreamerPRO Media Server download.php directory traversal mock (no CVE).

XTP_MODE
  vuln      login_form.php has the Xtreamer footer; download.php?dir=/%2f../%2f../etc/&file=passwd returns passwd content
  patched   the traversal is rejected (404)
  catchall  every path returns the footer and passwd content (the absent-file control must keep it clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("XTP_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/bash\n"
PAGE = "<html>Copyright 2010 Xtreamer.net</html>"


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
        if MODE == "catchall":
            return self._send(200, PAGE + PASSWD)
        if self.path == "/login_form.php":
            return self._send(200, PAGE)
        if MODE == "vuln" and self.path == "/download.php?dir=/%2f../%2f../etc/&file=passwd":
            return self._send(200, PASSWD)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
