#!/usr/bin/env python3
"""ownCloud versions.js mock — filename reflected into the script (CVE-2012-5606, ownCloud < 4.0.9 / 4.5.x < 4.5.2).

Environment:
  OWNCLOUD_MODE   vuln | patched (default)
                    vuln:    the filename value is echoed raw into the script
                    patched: the value is escaped (quotes and angle brackets)
  OWNCLOUD_DIR    install path ("" = web root, or "/owncloud")
  OWNCLOUD_PAGE   default | reflector
                    reflector: not ownCloud — echoes every query value raw but
                    the script has no revertFile function
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("OWNCLOUD_MODE", "patched")
DIR = os.environ.get("OWNCLOUD_DIR", "").rstrip("/")
PAGE = os.environ.get("OWNCLOUD_PAGE", "default")


def versions_js(filename):
    val = filename if MODE == "vuln" else html.escape(filename, quote=True)
    if PAGE == "reflector":
        return "/* echo */ var v = '%s';" % val
    return ("function revertFile(file, revision) { return file + revision; }\n"
            "$(document).ready(function () {\n"
            "  var title = '<h3>Versions of %s</h3>';\n"
            "});\n" % val)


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
        if u.path == DIR + "/apps/files_versions/js/versions.js":
            self._send(200, versions_js(q.get("filename", [""])[0]), "application/javascript")
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
