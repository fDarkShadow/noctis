#!/usr/bin/env python3
"""Mock of the uDraw WordPress plugin (CVE-2026-128857): readme.txt and the unauthenticated download_image action.

UDRAW_MODE: vuln (3.4.0, writes and runs the file), patched (later release, action not registered),
noexec (3.4.0, the written .php file is served as text). UDRAW_PREFIX: WordPress sub-directory.
UDRAW_VARIANT=other: the readme belongs to another plugin."""
import base64
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("UDRAW_MODE", "patched")
PREFIX = os.environ.get("UDRAW_PREFIX", "")
STORAGE = PREFIX + "/wp-content/udraw/storage/"
FILES = {}


def readme():
    title, version = "Web To Print Shop : uDraw", "3.4.1" if MODE == "patched" else "3.4.0"
    if os.environ.get("UDRAW_VARIANT") == "other":
        title, version = "Some Other Plugin", "1.0.0"
    return "=== %s ===\nContributors: noctis\nStable tag: %s\n\n== Changelog ==\n\n= %s =\n* Release.\n" % (
        title, version, version)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ctype="text/plain; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == PREFIX + "/wp-content/plugins/udraw/readme.txt":
            return self._send(200, readme())
        if path.startswith(STORAGE) and path[len(STORAGE):] in FILES:
            content = FILES[path[len(STORAGE):]]
            product = re.search(r"'NOCTIS'\.\((\d+)\*(\d+)\)", content)
            if MODE == "vuln" and product:
                del FILES[path[len(STORAGE):]]
                return self._send(200, "NOCTIS%d" % (int(product.group(1)) * int(product.group(2))), "text/html")
            return self._send(200, content)
        self._send(404, "Not found")

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1"))
        arg = lambda name: form.get(name, [""])[0]
        if (urlsplit(self.path).path != PREFIX + "/wp-admin/admin-ajax.php" or MODE == "patched"
                or arg("action") != "udraw_SVGDesigner_download_image"):
            return self._send(400, "0")
        source, name = arg("source"), arg("image_name")
        if source.startswith("data://text/plain;base64,") and arg("upload_path") == STORAGE and name:
            FILES[name] = base64.b64decode(source.split(",", 1)[1]).decode("latin-1")
            return self._send(200, json.dumps(name), "text/html")
        self._send(200, "false", "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
