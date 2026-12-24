#!/usr/bin/env python3
"""Ace Editor static server shipped with Cloudera Hue (CVE-2025-3884)."""
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

# vuln | patched (stays inside its directory) | catchall (passwd for every path)
MODE = os.environ.get("HUE_ACE_MODE", "patched")

STATIC_JS = """var allowSave = process.argv.indexOf("--allow-save") != -1;
if (allowSave)
    console.warn("writing files from browser is enabled");
"""
FILES = {
    "/srv/ace/static.js": STATIC_JS,
    "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\nhue:x:1000:1000::/home/hue:/bin/sh\n",
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        # http.server collapses a leading "//" only; "../" reaches this handler as sent.
        uri = unquote(self.path.split("?")[0])
        if MODE == "catchall" and uri != "/static.js":
            return self._send(200, FILES["/etc/passwd"])
        if MODE != "vuln":
            uri = posixpath.normpath(uri)
        name = posixpath.normpath("/srv/ace/" + uri)
        if name in FILES:
            return self._send(200, FILES[name])
        return self._send(404, "404 Not Found\n" + name)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
