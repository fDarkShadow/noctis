#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("FILEBROWSER_MODE", "patched")
AUTH = os.environ.get("FILEBROWSER_AUTH", "hook")
VERSION = os.environ.get("FILEBROWSER_VERSION", "2.63.5" if MODE == "vuln" else "2.63.6")
BASE = os.environ.get("FILEBROWSER_BASE", "")
LEGACY = os.environ.get("FILEBROWSER_LEGACY", "") == "1"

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
        if self.path != BASE + "/":
            return self._send(404, "404 page not found\n", "text/plain")
        if MODE == "other":
            return self._send(200, "<html><head><title>File Browser</title></head><body>Version 2.0.0</body></html>")
        conf = ('{"AuthMethod":"%s","BaseURL":"%s","DisableExternal":false,"LoginPage":true,"Name":"",'
                '"NoAuth":false,"StaticURL":"/static","Version":"%s"}') % (AUTH, BASE, VERSION)
        if LEGACY:
            conf = "JSON.parse('%s')" % conf
        if VERSION == "2.0.0":
            conf = 'JSON.parse(`{\n  "BaseURL": "%s",\n  "NoAuth": false,\n  "Version": "v2.0.0"\n}`)' % BASE
        self._send(200, "<!DOCTYPE html><html><head><title>\n      File Browser\n    </title></head><body>"
                        "<script>window.FileBrowser = %s;</script></body></html>" % conf)

if __name__ == "__main__":
    serve(Handler, HTTPServer)
