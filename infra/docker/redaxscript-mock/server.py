#!/usr/bin/env python3
"""Redaxscript mock — CVE-2011-5313 (password reset SQLi) and CVE-2011-5314 (path disclosure).

REDAXSCRIPT_MODE:
  vuln     id/password unescaped (odd quote -> MySQL error); templates/default/index.php
           prints a PHP fatal error with the script path.
  patched  parameters escaped, template file not reachable (404).
  other    not Redaxscript: any quote prints a bare MySQL error on every parameter and
           the template path prints an unrelated PHP notice (must stay clean for 5314).
  any      prints the SQL error for ANY quote, even a balanced pair (must stay clean).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("REDAXSCRIPT_MODE", "patched")
DIRS = ("", "/redaxscript")
ERR = ("You have an error in your SQL syntax; check the manual that corresponds to your "
       "MySQL server version for the right syntax to use near '%s' at line 1")
FATAL = ("<br />\n<b>Fatal error</b>:  Call to undefined function  "
         "redaxscript_init() in <b>/var/www/html%s/templates/default/index.php</b> "
         "on line <b>3</b><br />\n")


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
        u = urlsplit(self.path)
        for d in DIRS:
            if u.path == d + "/templates/default/index.php":
                if MODE == "vuln":
                    return self._send(200, FATAL % d)
                if MODE == "other":
                    return self._send(200, "<b>Notice</b>: Undefined variable: x in <b>/srv/app.php</b>")
                return self._send(404, "Not found")
            if u.path == d + "/index.php":
                q = parse_qs(u.query, keep_blank_values=True)
                if q.get("p", [""])[0] != "password_reset":
                    return self._send(200, "<html><body><h1>Redaxscript</h1></body></html>")
                for k in ("id", "password"):
                    v = q.get(k, [""])[0]
                    odd = v.count("'") % 2 == 1
                    if (MODE == "vuln" and odd) or (MODE in ("any", "other") and "'" in v):
                        return self._send(200, "<html><body>%s</body></html>" % (ERR % v))
                return self._send(200, "<html><body><h1>Redaxscript</h1></body></html>")
        return self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
