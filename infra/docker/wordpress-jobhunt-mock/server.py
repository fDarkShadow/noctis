#!/usr/bin/env python3
"""Version files of the WP JobHunt WordPress plugin and its JobCareer theme (static pages only).

JOBHUNT_VERSION: announced version
JOBHUNT_VARIANT: "" (plugin readme and theme) | theme (no plugin readme) | other (another plugin and theme)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VERSION = os.environ.get("JOBHUNT_VERSION", "9.9.9")
VARIANT = os.environ.get("JOBHUNT_VARIANT", "")
PLUGIN, THEME = ("Another Plugin", "Another Theme") if VARIANT == "other" else ("WP JobHunt", "JobCareer")
FILES = {
    "/": "<html><meta name=\"generator\" content=\"WordPress 6.7.1\" /></html>",
    "/wp-content/themes/jobcareer/style.css": "/*\nTheme Name: %s\nVersion: %s\n*/\n" % (THEME, VERSION),
}
if VARIANT != "theme":
    FILES["/wp-content/plugins/wp-jobhunt/readme.txt"] = "=== %s ===\nStable tag: %s\n" % (PLUGIN, VERSION)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        body = FILES.get(self.path.split("?", 1)[0])
        data = (body if body is not None else "Not found").encode()
        self.send_response(200 if body is not None else 404)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
