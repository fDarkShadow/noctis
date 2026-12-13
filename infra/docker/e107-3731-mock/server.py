#!/usr/bin/env python3
"""e107 PDF plugin mock — CVE-2011-3731 (e107pdf.php path disclosure).

E107_3731_MODE:
  vuln     e107_plugins/pdf/e107pdf.php prints the PHP fatal error "Class 'UFPDF' not found"
           with the script path.
  patched  the file is not reachable (404).
  other    the same URL prints an unrelated PHP fatal error (must stay clean).
E107_3731_DIR serves the install under a sub-directory (default: web root).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("E107_3731_MODE", "patched")
BASE = os.environ.get("E107_3731_DIR", "").rstrip("/")
PATH = BASE + "/e107_plugins/pdf/e107pdf.php"
FATAL = ("<br />\n<b>Fatal error</b>:  Class 'UFPDF' not found in "
         "<b>/var/www/html%s/e107_plugins/pdf/e107pdf.php</b> on line <b>25</b><br />\n")
OTHER = ("<br />\n<b>Fatal error</b>:  Call to undefined function  foo() in "
         "<b>/var/www/html/other.php</b> on line <b>3</b><br />\n")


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
        if self.path.split("?")[0] == PATH:
            if MODE == "vuln":
                return self._send(200, FATAL % BASE)
            if MODE == "other":
                return self._send(200, OTHER)
        self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
