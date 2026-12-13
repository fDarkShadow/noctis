#!/usr/bin/env python3
"""CMS Lokomedia downlot.php arbitrary file download mock (no CVE).

LKM_MODE
  vuln      /lokomedia/downlot.php?file=../ x9 + etc/passwd or windows/win.ini returns the file; absent files give 404
  patched   the file parameter is confined (404 for any traversal)
  catchall  every path returns passwd content (the absent-file control must keep it clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("LKM_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/bash\n"
WININI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "catchall":
            return self._send(200, PASSWD)
        path, _, query = self.path.partition("?")
        if path != "/lokomedia/downlot.php":
            return self._send(404, "Not found")
        if not query:
            return self._send(200, "<html>download</html>")
        pre = "file=" + "../" * 9
        if MODE == "vuln" and query.startswith(pre):
            f = query[len(pre):]
            if f == "etc/passwd":
                return self._send(200, PASSWD)
            if f == "windows/win.ini":
                return self._send(200, WININI)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
