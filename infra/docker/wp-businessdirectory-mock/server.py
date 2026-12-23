#!/usr/bin/env python3
"""WP-BusinessDirectory upload.remove mock (CVE-2026-6070): vuln = 4.0.x without a
session check (echoes the joined path), patched = 4.0.2 "Unauthorized", other = a
WordPress without the plugin (home page)."""
import os
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("WPBD_MODE", "patched")

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def do_GET(self):
        q = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
        body, ct = "<html><head><title>Blog</title></head><body></body></html>", "text/html"
        if MODE != "other" and q.get("directory") and q.get("task") == ["upload.remove"]:
            ct = "text/xml"
            if MODE == "vuln":
                p = "/var/www/html/wp-content/uploads/wp-businessdirectory/pictures/" + q["_filename"][0]
                attrs = 'filename="%s" info="" name="%s" error=""' % (p, p)
            else:
                attrs = 'filename="" info="Unauthorized" name="" error="403"'
            body = '<?xml version="1.0" encoding="utf-8" ?><remove><picture %s pos="" /></remove></xml>' % attrs
        data = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
