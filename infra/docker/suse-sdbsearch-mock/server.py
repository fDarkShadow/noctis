#!/usr/bin/env python3
# Mock for CVE-2001-1130 — SuSE sdbsearch.cgi builds its keylist.txt path from the Referer.
#
# SDB_MODE
#   vuln    : /cgi-bin/sdbsearch.cgi answers with the path it built from the Referer.
#   patched : sdbsearch.cgi is absent (404).
#   blanket : answers the traversal text to every request, whatever the Referer
#             (tarpit the control request must reject).
from http.server import BaseHTTPRequestHandler, HTTPServer
import os
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("SDB_MODE", "patched")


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
        if urlsplit(self.path).path != "/cgi-bin/sdbsearch.cgi" or MODE == "patched":
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        if MODE == "blanket":
            ref_path = "/../../../../etc"
        else:
            ref_path = urlsplit(self.headers.get("Referer", "")).path
        self._send(200, "<html><body><h1>SDB search</h1><p>Can't open htdocs/%s/keylist.txt</p></body></html>" % ref_path)

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
