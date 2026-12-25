#!/usr/bin/env python3
"""GI-Media Library download.php mock (CVE-2015-10136). No file of the container is read.

GIMEDIA_MODE:
  vuln      2.2.2: base64 `fileid` is followed
  patched   3.0: download.php no longer exists
  catchall  every request returns the same PHP text (must stay clean)
GIMEDIA_DIR  install folder ("" = web root)
"""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("GIMEDIA_MODE", "patched")
SCRIPT = os.environ.get("GIMEDIA_DIR", "") + "/wp-content/plugins/gi-media-library/download.php"
VERSION_PHP = "<?php\n$wp_version = '6.0';\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, name=None):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/x-msdownload" if name else "text/html")
        if name:
            self.send_header("Content-Disposition", "attachment; filename=%s" % name)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if MODE == "catchall":
            return self._send(200, VERSION_PHP, "version.php")
        if MODE != "vuln" or path != SCRIPT or not query.startswith("fileid="):
            return self._send(404, "Not found")
        target = base64.b64decode(unquote(query[7:])).decode()
        body = VERSION_PHP if target == "../../../wp-includes/version.php" else ""
        self._send(200, body, os.path.basename(target))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
