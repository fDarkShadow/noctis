#!/usr/bin/env python3
# Mock for Joomla! QContacts 1.0.6 index.php?option=com_qcontacts&filter_order=<value> SQL injection.
#
# QCONTACTS_MODE
#   vuln     : a stray quote in filter_order prints PHP's mysql_num_rows() warning.
#   patched  : filter_order is validated against the column list.
#   blanket  : prints the warning on every com_qcontacts request (the plain-column control must stop it).
# QCONTACTS_DIR  install folder, default "" (web root); other paths answer 404.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("QCONTACTS_MODE", "patched")
DIR = os.environ.get("QCONTACTS_DIR", "")
WARN = ("<br />\n<b>Warning</b>:  mysql_num_rows(): supplied argument is not a valid MySQL result resource "
        "in <b>/var/www/components/com_qcontacts/models/qcontacts.php</b> on line <b>128</b><br />\n")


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
        parts = urlsplit(self.path)
        q = dict(parse_qsl(parts.query, keep_blank_values=True))
        if parts.path != DIR + "/index.php" or q.get("option") != "com_qcontacts":
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        order = q.get("filter_order", "")
        broken = MODE == "blanket" or (MODE == "vuln" and "'" in order)
        self._send(200, "<html><body><h1>Contacts</h1>%s</body></html>" % (WARN if broken else ""))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
