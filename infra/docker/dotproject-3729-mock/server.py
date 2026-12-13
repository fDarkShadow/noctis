#!/usr/bin/env python3
"""dotProject <= 2.1.4 fileviewer.php path disclosure mock (CVE-2011-3729).

DOTPROJECT_MODE=vuln      fileviewer.php prints the PHP fatal error with the script path.
DOTPROJECT_MODE=patched   fileviewer.php answers 404.
DOTPROJECT_MODE=reflect   any path is echoed back (no real error text).
DOTPROJECT_DIR            install folder (default /dotproject; "" = web root).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("DOTPROJECT_MODE", "patched")
DIR = os.environ.get("DOTPROJECT_DIR", "/dotproject")
ERR = ("<br />\n<b>Fatal error</b>:  Call to undefined method CAppUI::getProjectSelections() "
       "in <b>/var/www/html%s/fileviewer.php</b> on line 54<br />\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if MODE == "reflect":
            self._send(200, "<html>you requested %s</html>" % path)
        elif MODE == "vuln" and path == DIR + "/fileviewer.php":
            self._send(200, ERR % DIR)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
