#!/usr/bin/env python3
"""ownCloud versions.js mock — reflected filename XSS (CVE-2012-5606, ownCloud < 4.0.9 / 4.5.x < 4.5.2).

Environment:
  OWNCLOUD_MODE   vuln | patched (default)
                    vuln:    the filename query value is echoed raw into versions.js
                    patched: the value is not reflected (static script)
  OWNCLOUD_DIR    install path ("" = web root, or "/owncloud")
  OWNCLOUD_PAGE   default | reflector
                    reflector: not ownCloud — any path echoes every query value raw
                    (no revertFile function)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("OWNCLOUD_MODE", "patched")
DIR = os.environ.get("OWNCLOUD_DIR", "").rstrip("/")
PAGE = os.environ.get("OWNCLOUD_PAGE", "default")

SCRIPT = "function revertFile(file, revision) {\n  $.ajax({url: OC.filePath('files_versions','ajax','rollbackVersion.php')});\n}\n"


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
        u = urlsplit(self.path)
        q = parse_qs(u.query)
        name = q.get("filename", [""])[0]
        if PAGE == "reflector":
            self._send(200, "<html><body>%s</body></html>" % name)
        elif u.path == DIR + "/apps/files_versions/js/versions.js":
            body = SCRIPT
            if MODE == "vuln":
                body += "// file: %s\n" % name
            self._send(200, body, "text/html")
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
