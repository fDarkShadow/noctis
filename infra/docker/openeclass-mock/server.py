#!/usr/bin/env python3
# Open eClass /info/about.php mock (CVE-2024-38530).
# ECLASS_MODE: vuln (3.15), patched (3.16), old (3.11, no H5P tool), other (another product quoting a version).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("ECLASS_MODE", "patched")
LINE = ("<div><label>Version:&nbsp;</label><a href='http://www.openeclass.org/' title='Open eClass Portal' "
        "target='_blank'>Open eClass %s&raquo;</a></div>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != "/info/about.php":
            return self._send(404, "Not found")
        if MODE == "other":
            return self._send(200, "<html><body>Moodle tutorial: migrating from Open eClass 3.15</body></html>")
        self._send(200, "<html><head><title>Campus | About</title></head><body>"
                   + LINE % {"vuln": "3.15", "old": "3.11"}.get(MODE, "3.16") + "</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
