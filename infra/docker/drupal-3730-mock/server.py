#!/usr/bin/env python3
"""Drupal 7.0 mock — CVE-2011-3730 (direct .php request discloses the install path).

DRUPAL_MODE:
  vuln     modules/simpletest/tests/upgrade/drupal-6.upload.database.php prints the PHP
           fatal error (undefined db_insert()) naming the script path (200).
  patched  the simpletest file is not reachable (404).
  other    a different PHP fatal error naming another function and file (must stay clean).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("DRUPAL_MODE", "patched")
DIRS = ("", "/drupal")
FILE = "/modules/simpletest/tests/upgrade/drupal-6.upload.database.php"
FATAL = ("<br />\n<b>Fatal error</b>:  Call to undefined function  db_insert() in "
         "<b>/var/www/html%s" + FILE + "</b> on line <b>9</b><br />\n")
OTHER = ("<br />\n<b>Fatal error</b>:  Call to undefined function  other_helper() in "
         "<b>/srv/app/lib/helper.php</b> on line <b>3</b><br />\n")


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
        path = urlsplit(self.path).path
        for d in DIRS:
            if path == d + FILE:
                if MODE == "vuln":
                    return self._send(200, FATAL % d)
                if MODE == "other":
                    return self._send(200, OTHER)
                return self._send(404, "Not found")
        return self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
