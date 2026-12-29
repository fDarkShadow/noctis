#!/usr/bin/env python3
"""WordPress with the myshouts-shoutbox plugin (CVE-2025-58916).

MYSHOUTS_MODE: vuln (raw path in the inline script), patched (path HTML-escaped), subdir (vuln under
/wordpress), nopathinfo (server ignores PATH_INFO; only the readme tells), other (no such plugin).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("MYSHOUTS_MODE", "patched")
PREFIX = "/wordpress" if MODE == "subdir" else ""
BASE = PREFIX + "/wp-content/plugins/myshouts-shoutbox/"
README = ("=== Plugin Name ===\nAuthor: Munzir\nStable tag: 0.9\n\n"
          "A simple shoutbox with accordion option and customizable through admin panel.\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _page(self):
        path = self.path.split("?", 1)[0]
        if MODE == "other" or not path.startswith(PREFIX + "/index.php/"):
            return self._send(404, "<html>Not found</html>")
        info = unquote(path[len(PREFIX):])
        if MODE == "nopathinfo":
            info = "/index.php"
        elif MODE == "patched":
            info = html.escape(info)
        # WordPress magic quotes add slashes to $_SERVER
        info = info.replace("'", "\\'")
        self._send(404, "<html><head><script type=\"text/javascript\">\n\t\tvar post_file = '" + PREFIX + info +
                   "';\n\t</script>\n<script src=\"" + BASE + "shout.js\"></script></head><body></body></html>")

    def do_POST(self):
        self._page()

    def do_GET(self):
        if MODE in ("subdir", "nopathinfo", "vuln") and self.path.split("?", 1)[0] == BASE + "readme.txt":
            return self._send(200, README, "text/plain")
        self._send(404, "<html>Not found</html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
