#!/usr/bin/env python3
# Mock for CVE-2014-5107 — concrete5 < 5.6.3.
#
# Dashboard view files requested directly run outside the framework and the PHP
# error message prints the installation path; an array in cID reaches the SQL
# layer and the ADOdb error text is printed.
#
# CONCRETE5_MODE
#   vuln    : both flaws present.
#   sqlonly : only the cID array error (no path disclosure).
#   patched : view files answer "Access Denied.", cID array is ignored.
#   blanket : prints a PHP error naming the requested file on EVERY .php path
#             (the absent-file control must keep it from being reported).
#   sqlblanket : database error on every index.php request (scalar cID control).
# CONCRETE5_DIR
#   concrete5 folder, default "" (web root); other paths answer 404.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, unquote

from mocklib import serve

MODE = os.environ.get("CONCRETE5_MODE", "patched")
DIR = os.environ.get("CONCRETE5_DIR", "")
ROOT = "/var/www/html" + DIR
VIEWS = {
    DIR + "/concrete/single_pages/dashboard/system/basics/editor.php",
    DIR + "/concrete/single_pages/dashboard/system/mail/method.php",
}
SQL_ERR = (
    "<html><body><div>mysqlt error: [1054: Unknown column 'Array' in 'where clause'] "
    'in EXECUTE("select Pages.cID, Pages.cParentID from Pages where Pages.cID = Array")</div></body></html>'
)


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

    def _php_error(self, path):
        real = ROOT + path[len(DIR):]
        return (
            "<br />\n<b>Fatal error</b>:  Class 'Loader' not found in <b>%s</b> on line <b>1</b><br />\n" % real
        )

    def do_GET(self):
        parts = urlsplit(self.path)
        path = unquote(parts.path)
        query = parts.query
        if not path.startswith(DIR) or (DIR and path[len(DIR):][:1] not in ("/", "")):
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        rel = path[len(DIR):]
        if rel.startswith("/concrete/single_pages/dashboard/") and rel.endswith(".php"):
            if MODE == "blanket":
                self._send(200, self._php_error(path))
            elif path in VIEWS and MODE == "vuln":
                self._send(200, self._php_error(path))
            elif path in VIEWS and MODE in ("sqlonly", "patched"):
                self._send(200, "Access Denied." if MODE == "patched" else "")
            else:
                self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        if rel.startswith("/index.php"):
            if MODE == "sqlblanket" or (MODE in ("vuln", "sqlonly") and "cID[" in unquote(query)):
                self._send(200, SQL_ERR)
            else:
                self._send(200, "<html><body>concrete5</body></html>")
            return
        self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
