#!/usr/bin/env python3
"""SPIP publishing its plugin list in /local/config.txt (Crayons, CVE-2026-104070).

CRAYONS_VERSION: version of the listed crayons plugin, empty for a site without it.
SPIP_DIR (e.g. /spip) serves the site under a sub-directory.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VERSION = os.environ.get("CRAYONS_VERSION", "3.5.0")
BASE = os.environ.get("SPIP_DIR", "").rstrip("/")
PLUGINS = "spip(4.3.5),forum(3.1.11)," + ("crayons(%s)," % VERSION if VERSION else "") + "medias(4.3.4)"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path.split("?")[0] == BASE + "/local/config.txt":
            code, body = 200, "Composed-By: SPIP 4.3.5 @ www.spip.net + " + PLUGINS
        else:
            code, body = 404, "Not found"
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
