#!/usr/bin/env python3
"""WordPress DesignFolio Plus theme upload script mock (no CVE).

DFPLUS_MODE
  vuln      theme style.css and /admin/upload-file.php answer 200
  patched   theme present, upload.php removed (404)
  catchall  every path answers 200 (the nonexistent-path control must keep it clean)
DFPLUS_BASE  WordPress folder, default "" (web root)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("DFPLUS_MODE", "patched")
BASE = os.environ.get("DFPLUS_BASE", "").rstrip("/")
THEME = BASE + "/wp-content/themes/designfolio-plus"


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
        path = self.path.split("?")[0]
        if MODE == "catchall":
            if path == THEME + "/style.css":
                self._send(200, "/*\nTheme Name: DesignFolio Plus\n*/", "text/css")
            else:
                self._send(200, "<html>ok</html>")
            return
        if path == THEME + "/style.css":
            self._send(200, "/*\nTheme Name: DesignFolio Plus\nVersion: 1.0\n*/", "text/css")
        elif path == THEME + "/admin/upload-file.php" and MODE == "vuln":
            self._send(200, "<br /><b>Notice</b>: Undefined index: f4a9e0c2b1d7 in <b>/var/www/admin/upload-file.php</b> on line 8")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self._send(405, "no")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
