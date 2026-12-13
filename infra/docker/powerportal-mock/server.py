#!/usr/bin/env python3
# Mock for CVE-2004-0662 / CVE-2004-0664 — PowerPortal gallery path disclosure.
#
# PHP (display_errors=On, html_errors) prints, for modules.php?name=gallery
# with a nonexistent "files" directory:
#   <br />\n<b>Warning</b>:  opendir(<files>): failed to open dir: No such file
#   or directory in <b>/var/www/powerportal/modules/gallery/index.php</b> on line <b>N</b><br />
#
# POWERPORTAL_MODE
#   vuln    : the warning is shown (quoting the requested value).
#   patched : the parameter is validated — plain 200 page, no warning.
#   static  : a fixed page quoting the warning text without the requested value.
# POWERPORTAL_DIR
#   install path, default "/powerportal" (exercises the feed's dir loop).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("POWERPORTAL_MODE", "patched")
DIR = os.environ.get("POWERPORTAL_DIR", "/powerportal")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        q = parse_qs(u.query)
        if MODE == "static":
            self._send(200, "<html><body>Docs: <b>Warning</b>:  opendir(x): failed to open dir: "
                            "No such file or directory in <b>the manual</b></body></html>")
        elif u.path == DIR + "/modules.php" and q.get("name") == ["gallery"]:
            files = q.get("files", [""])[0]
            if MODE == "vuln":
                self._send(200, "<html><body>\n<br />\n<b>Warning</b>:  opendir(%s): failed to open dir: "
                                "No such file or directory in "
                                "<b>/var/www/powerportal/modules/gallery/index.php</b> on line <b>25</b><br />\n"
                                "</body></html>" % files)
            else:
                self._send(200, "<html><body>Gallery</body></html>")
        else:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
