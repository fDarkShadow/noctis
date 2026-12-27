#!/usr/bin/env python3
"""WP-Members registration form mock (CVE-2024-9231). WPM_MODE: vuln, patched (escaped link), echo (catch-all)."""
import html
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("WPM_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        address = unquote(self.path)
        code = 200
        if MODE == "echo":
            body = "<p>You asked for %s</p>" % address
        elif self.path.startswith("/wp-login.php?action=register"):
            link = address + "&tos=display"
            if MODE != "vuln":
                link = html.escape(link)
            body = """<input name="tos" type="checkbox" /> <a href="#" onClick="window.open('%s','tos');">Terms</a>""" % link
        else:
            code, body = 404, "Not found"
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
