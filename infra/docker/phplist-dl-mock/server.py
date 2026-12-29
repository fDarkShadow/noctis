#!/usr/bin/env python3
"""phpList /lists/dl.php error page. PHPLIST_MODE: vuln (request address written in the mail link) or patched.
PHPLIST_VERSION: version printed. PHPLIST_PREFIX: folder of dl.php. PHPLIST_VARIANT: other (another product
that echoes the address the same way)."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("PHPLIST_MODE", "patched")
VERSION = os.environ.get("PHPLIST_VERSION", "3.6.14" if MODE == "vuln" else "3.6.17")
PREFIX = os.environ.get("PHPLIST_PREFIX", "/lists")
VARIANT = os.environ.get("PHPLIST_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        subject = "File not Found"
        if MODE == "vuln":
            subject += ": " + re.sub(r"<[^>]*>", "", self.path)
        product = "OtherList" if VARIANT == "other" else "phpList"
        page = ""
        if self.path.split("?")[0] == PREFIX + "/dl.php":
            page = ('<html><head><title>404 Not Found</title></head><body><h1>Not Found</h1>The requested document '
                    'was not found on this server<br/><br/>Please contact the <a href="mailto:admin@example.com?subject='
                    + subject + '">Administrator</a><p><hr><address><a href="http://phplist.com" target="_phplist">'
                    + product + '</a> version ' + VERSION + '</address></body></html>')
        body = (page or "Not found").encode()
        self.send_response(404)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
