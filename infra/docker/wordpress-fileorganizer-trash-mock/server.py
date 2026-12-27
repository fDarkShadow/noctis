#!/usr/bin/env python3
"""FileOrganizer - Manage WordPress and Website Files trash folder. Listing shape copied from Apache 2.4 on a real WordPress.

FO_TRASH_MODE: vuln | patched | version (old release, no listing) | empty (empty listing, fixed release)
| catchall (every folder lists entries).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("FO_TRASH_MODE", "patched")
SLUG = "fileorganizer"
TRASH = "/wp-content/uploads/fileorganizer/.trash/"


def listing(path, entries):
    rows = "".join('<tr><td><a href="%s">%s</a></td></tr>\n' % (e, e) for e in entries)
    name = path.rstrip("/")
    return ("<html><head><title>Index of %s</title></head><body><h1>Index of %s</h1><table>\n"
            '<tr><th><a href="?C=N;O=D">Name</a></th></tr>\n'
            '<tr><td><a href="%s/">Parent Directory</a></td></tr>\n%s</table></body></html>'
            % (name, name, name.rsplit("/", 1)[0], rows))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "catchall" and self.path.endswith("/"):
            return self._send(200, listing(self.path, ["backup.zip"]))
        if self.path == "/wp-content/plugins/%s/readme.txt" % SLUG:
            v = "1.0.7" if MODE in ("vuln", "version") else "1.0.8"
            return self._send(200, "=== FileOrganizer - Manage WordPress and Website Files ===\nStable tag: %s\n\n== Changelog ==\n= %s =\n" % (v, v), "text/plain")
        if self.path == TRASH and MODE == "vuln":
            return self._send(200, listing(self.path, ["backup.zip", "olddir/"]))
        if self.path == TRASH and MODE == "empty":
            return self._send(200, listing(self.path, []))
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
