#!/usr/bin/env python3
# Mock for Event Horizon (EVH) 1.1.10 modfile.php (CVE-2010-2854 XSS in the
# forced SQL error message, CVE-2010-2855 SQL injection; magic_quotes_gpc off).
#
# No source of the affected release is reachable; the mock follows the NVD
# records: modfile.php builds an SQL query from YourEmail / VerificationNumber
# without escaping, and its SQL error message echoes the request values.
#
# EVH_MODE
#   vuln      : values go unescaped into the query; an unbalanced quote makes
#               MySQL fail and the error page prints the query as built.
#               A missing VerificationNumber also forces the error page.
#   patched   : values are escaped (addslashes + htmlspecialchars): no error,
#               nothing reflected raw (1.1.11).
#   reflector : not Event Horizon — every .php path, present or not, prints its
#               parameters unescaped and answers a quote with a MySQL error
#               (generic reflector, must be rejected by the feeds' controls).
# EVH_DIR  folder of modfile.php, default /eventhorizon ("" for the web root).
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("EVH_MODE", "patched")
DIR = os.environ.get("EVH_DIR", "/eventhorizon")
SCRIPT = DIR + "/modfile.php"

OK_PAGE = """<html><head><title>Event Horizon - Modify entry</title></head>
<body><h2>Modify your entry</h2>
<p>No entry matches the e-mail address and verification number you gave.</p>
<font size="1">Event Horizon</font></body></html>"""

ERR_PAGE = """<html><head><title>Event Horizon - Error</title></head>
<body><h2>Database error</h2>
<p>You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near '{near}' at line 1</p>
<p>Query: SELECT * FROM evh_entries WHERE email='{email}' AND verification='{vnum}'</p>
<font size="1">Event Horizon</font></body></html>"""

NOT_FOUND = "<html><head><title>404 Not Found</title></head><body><h1>Not Found</h1></body></html>"


def sql_breaks(email, vnum):
    # an odd number of quotes unbalances the query
    return (email + vnum).count("'") % 2 == 1


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache/2.2.15"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        path = parts.path
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        email = params.get("YourEmail", "")
        vnum = params.get("VerificationNumber", "")

        if MODE == "reflector":
            if path.endswith(".php"):
                body = "<html><body>Request: " + email + " " + vnum + "</body></html>"
                if "'" in email + vnum:
                    body += "<p>You have an error in your SQL syntax near '" + email + "'</p>"
                self._send(200, body)
            else:
                self._send(404, NOT_FOUND)
            return

        if path != SCRIPT:
            self._send(404, NOT_FOUND)
            return

        if MODE == "vuln":
            if "VerificationNumber" not in params or sql_breaks(email, vnum):
                self._send(200, ERR_PAGE.format(near=email, email=email, vnum=vnum))
            else:
                self._send(200, OK_PAGE)
        else:
            self._send(200, OK_PAGE)

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
